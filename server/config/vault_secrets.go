// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package config

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/config/secretref"
	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	pathRuntimeSecretsVault = "runtime.secrets.vault"

	// vaultStructNamespace is the validator namespace of the section inside the document.
	vaultStructNamespace = "FileSettings.Runtime.Secrets.Vault"

	// VaultAuthAppRole names the AppRole login of the Vault provider.
	VaultAuthAppRole = "approle"

	// VaultAuthKubernetes names the Kubernetes service account login of the Vault provider.
	VaultAuthKubernetes = "kubernetes"

	defaultVaultTimeout        = 10 * time.Second
	maxVaultTimeout            = time.Minute
	defaultKubernetesTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
)

// bootstrapSecretPrefixes are the parts of the document a networked secret provider never delivers: the Redis and
// etcd connections, the provider's own settings and the management API authentication. They take inline values,
// ${file:...} or ${env:...}.
var bootstrapSecretPrefixes = []string{"storage.redis.", "storage.etcd.", "runtime.secrets.", "auth.backchannel."}

var (
	errVaultNotConfigured            = errors.New("a vault reference needs runtime.secrets.vault.address")
	errVaultSettingsUndecodable      = errors.New("runtime.secrets.vault cannot be decoded")
	errNetworkedProviderForBootstrap = errors.New(
		"a vault reference cannot deliver a bootstrap value; use ${file:/path} or ${env:NAME} here")
	errVaultFileUnopenable = errors.New("the file cannot be opened")
)

// RuntimeSecretsVaultSection configures the built-in provider for ${vault:path#key} references, against the API
// that HashiCorp Vault and OpenBao share. It is read when the document is loaded, before anything else.
type RuntimeSecretsVaultSection struct {
	Auth      VaultAuthSection `mapstructure:"auth" validate:"omitempty"`
	TLS       HTTPClientTLS    `mapstructure:"tls" validate:"omitempty"`
	Address   string           `mapstructure:"address" validate:"omitempty,printascii,excludesall= "`
	Namespace string           `mapstructure:"namespace" validate:"omitempty,printascii,excludesall= "`
	Timeout   time.Duration    `mapstructure:"timeout" validate:"omitempty"`
}

// VaultAuthSection selects one auth method and holds its settings.
type VaultAuthSection struct {
	AppRole    VaultAppRoleSection    `mapstructure:"approle" validate:"omitempty"`
	Kubernetes VaultKubernetesSection `mapstructure:"kubernetes" validate:"omitempty"`
	Method     string                 `mapstructure:"method" validate:"omitempty,oneof=approle kubernetes"`
}

// VaultAppRoleSection configures the AppRole login.
type VaultAppRoleSection struct {
	SecretID secret.Value `mapstructure:"secret_id" validate:"omitempty"`
	Mount    string       `mapstructure:"mount" validate:"omitempty,printascii,excludesall= "`
	RoleID   string       `mapstructure:"role_id" validate:"omitempty,printascii,excludesall= "`
}

// VaultKubernetesSection configures the Kubernetes login with the service account token of the pod.
type VaultKubernetesSection struct {
	Mount     string `mapstructure:"mount" validate:"omitempty,printascii,excludesall= "`
	Role      string `mapstructure:"role" validate:"omitempty,printascii,excludesall= "`
	TokenFile string `mapstructure:"token_file" validate:"omitempty,printascii"`
}

// IsConfigured reports whether the section names a server.
func (s *RuntimeSecretsVaultSection) IsConfigured() bool {
	return s != nil && s.Address != ""
}

// GetTimeout returns the request timeout, 10 seconds by default.
func (s *RuntimeSecretsVaultSection) GetTimeout() time.Duration {
	if s == nil || s.Timeout <= 0 {
		return defaultVaultTimeout
	}

	return s.Timeout
}

// usesPlainHTTP reports whether the token and the secrets travel without TLS.
func (s *RuntimeSecretsVaultSection) usesPlainHTTP() bool {
	return s.IsConfigured() && strings.HasPrefix(strings.ToLower(s.Address), uriSchemeHTTP+"://")
}

// kubernetesTokenFile returns the service account token file of the Kubernetes login.
func (s *RuntimeSecretsVaultSection) kubernetesTokenFile() string {
	if s.Auth.Kubernetes.TokenFile != "" {
		return s.Auth.Kubernetes.TokenFile
	}

	return defaultKubernetesTokenFile
}

// validate checks the section when it names a server; an unused section is no error. The provider runs it before
// its first request and the loaded document runs it again, so both apply the same rules.
func (s *RuntimeSecretsVaultSection) validate() error {
	if !s.IsConfigured() {
		return nil
	}

	address, err := s.parsedAddress()
	if err != nil {
		return err
	}

	if s.Timeout < 0 || s.Timeout > maxVaultTimeout {
		return fmt.Errorf("%s.timeout must be between 0 and %s", pathRuntimeSecretsVault, maxVaultTimeout)
	}

	if err = ValidateTLSCipherSuites(pathRuntimeSecretsVault+".tls.cipher_suites", s.TLS.GetMinTLSVersion(),
		s.TLS.GetCipherSuites()); err != nil {
		return err
	}

	if address.Scheme == uriSchemeHTTP && s.TLS.hasCustomSettings() {
		return fmt.Errorf("%s.tls needs an https address", pathRuntimeSecretsVault)
	}

	return s.Auth.validate()
}

// validateFields applies the validation tags of the section, which the loaded document applies again, before the
// provider makes its first request.
func (s *RuntimeSecretsVaultSection) validateFields() error {
	validate, err := newConfigValidator()
	if err != nil {
		return err
	}

	return validateConfigStruct(validate, s, vaultStructNamespace)
}

// readVaultLocalFile reads one local file of the provider, such as a TLS file. The error leaves out the path,
// which the operating system's text names; the configuration path identifies the file.
func readVaultLocalFile(path string) ([]byte, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, errVaultFileUnopenable
	}

	return content, nil
}

// parsedAddress parses the server address and refuses one that is no plain http or https URL. The address is not
// repeated: a refused one can carry credentials.
func (s *RuntimeSecretsVaultSection) parsedAddress() (*url.URL, error) {
	address, err := url.Parse(s.Address)
	if err != nil || (address.Scheme != uriSchemeHTTPS && address.Scheme != uriSchemeHTTP) || address.Host == "" ||
		address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return nil, fmt.Errorf("%s.address must be an http or https URL without credentials and query", pathRuntimeSecretsVault)
	}

	return address, nil
}

// validate checks that the selected auth method has what its login needs.
func (a *VaultAuthSection) validate() error {
	prefix := pathRuntimeSecretsVault + ".auth"

	switch a.Method {
	case VaultAuthAppRole:
		if a.AppRole.RoleID == "" || a.AppRole.SecretID.IsZero() {
			return fmt.Errorf("%s.approle needs role_id and secret_id", prefix)
		}
	case VaultAuthKubernetes:
		if a.Kubernetes.Role == "" {
			return fmt.Errorf("%s.kubernetes needs role", prefix)
		}

		if a.Kubernetes.TokenFile != "" && !filepath.IsAbs(a.Kubernetes.TokenFile) {
			return fmt.Errorf("%s.kubernetes.token_file must be an absolute path", prefix)
		}
	default:
		return fmt.Errorf("%s.method must be %s or %s", prefix, VaultAuthAppRole, VaultAuthKubernetes)
	}

	return nil
}

// providerConfig builds the client settings of one load: TLS from the local files the section names, the timeout
// and the login of the selected method.
func (s *RuntimeSecretsVaultSection) providerConfig() (secretref.VaultConfig, error) {
	tlsConfig, err := buildClientTLSConfigFrom(&s.TLS, readVaultLocalFile)
	if err != nil {
		return secretref.VaultConfig{}, fmt.Errorf("%s.tls: %w", pathRuntimeSecretsVault, err)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig

	return secretref.VaultConfig{
		HTTPClient: &http.Client{Transport: transport, Timeout: s.GetTimeout()},
		Auth:       s.Auth.login(s.kubernetesTokenFile()),
		Address:    s.Address,
		Namespace:  s.Namespace,
	}, nil
}

// login returns the login of the selected auth method with its default mount.
func (a *VaultAuthSection) login(tokenFile string) secretref.VaultAuth {
	if a.Method == VaultAuthKubernetes {
		return secretref.KubernetesAuth{Mount: mountOrDefault(a.Kubernetes.Mount, VaultAuthKubernetes), Role: a.Kubernetes.Role, TokenFile: tokenFile}
	}

	return secretref.AppRoleAuth{Mount: mountOrDefault(a.AppRole.Mount, VaultAuthAppRole), RoleID: a.AppRole.RoleID, SecretID: a.AppRole.SecretID}
}

// mountOrDefault returns the configured mount of an auth method or the method name, which is its default mount.
func mountOrDefault(mount string, method string) string {
	mount = strings.Trim(mount, "/")
	if mount == "" {
		return method
	}

	return mount
}

// verifyLocalFiles reads the local files every Vault login reads, the service account token and the TLS files, so
// that a file only root can read fails the start after the privilege drop instead of every later load. Errors name
// the configuration path, not the file.
func (s *RuntimeSecretsVaultSection) verifyLocalFiles() error {
	const verified = "%s after dropping privileges: %w"

	if s.Auth.Method == VaultAuthKubernetes {
		if _, err := secretref.NewFileProvider().Resolve(s.kubernetesTokenFile()); err != nil {
			return fmt.Errorf(verified, pathRuntimeSecretsVault+".auth.kubernetes.token_file", err)
		}
	}

	for key, path := range map[string]string{"ca_file": s.TLS.CAFile, "cert": s.TLS.Cert, "key": s.TLS.Key} {
		if path == "" {
			continue
		}

		content, err := readVaultLocalFile(path)
		clear(content)

		if err != nil {
			return fmt.Errorf(verified, pathRuntimeSecretsVault+".tls."+key, err)
		}
	}

	return nil
}

// isBootstrapSecretPath reports whether a networked provider must not deliver the value at path.
func isBootstrapSecretPath(path string) bool {
	for _, prefix := range bootstrapSecretPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}

	return false
}

// vaultSettings returns the runtime.secrets.vault subtree of a decoded document, or nil.
func vaultSettings(settings map[string]any) (map[string]any, bool) {
	runtime, _ := settings["runtime"].(map[string]any)
	secrets, _ := runtime["secrets"].(map[string]any)
	vault, present := secrets["vault"].(map[string]any)

	return vault, present
}

// lazyVaultProvider builds the Vault provider at the first ${vault:...} reference of one load, from the
// runtime.secrets.vault subtree the expander resolved first; a document without such a reference never
// contacts the server.
type lazyVaultProvider struct {
	err      error                    `mapstructure:"-"`
	lookup   ExpansionLookup          `mapstructure:"-"`
	settings map[string]any           `mapstructure:"-"`
	provider *secretref.VaultProvider `mapstructure:"-"`
	built    bool                     `mapstructure:"-"`
}

// Origin reports that the provider delivers Vault references.
func (*lazyVaultProvider) Origin() secretref.Origin {
	return secretref.OriginVault
}

// Resolve builds the provider once and resolves one reference with it.
func (l *lazyVaultProvider) Resolve(target string) (string, error) {
	if !l.built {
		l.provider, l.err = newVaultProviderFromSettings(withVaultEnvOverrides(l.settings, l.lookup))
		l.built = true
	}

	if l.err != nil {
		return "", l.err
	}

	return l.provider.Resolve(target)
}

// Close revokes the token of the load, if the provider logged in, and warns when the server kept it.
func (l *lazyVaultProvider) Close() {
	if l == nil || l.provider == nil {
		return
	}

	if err := l.provider.Close(); err != nil {
		safeWarn("msg", "The Vault token of the load stays valid until the TTL of its role ends",
			"setting", pathRuntimeSecretsVault, "error", err)
	}
}

// isEnvOverridableNode reports whether one NAUTHILUS_ variable can set the field: a scalar, or a list given as
// comma-separated text.
func isEnvOverridableNode(n *configSchemaNode) bool {
	return n.kind == configSchemaScalar || n.kind == configSchemaList
}

// withVaultEnvOverrides returns a copy of the vault subtree with the NAUTHILUS_ variables of its fields
// applied, so that the provider sees the settings the configuration file gets. Maps on the way to an override are
// copied; the document is left as it is.
func withVaultEnvOverrides(settings map[string]any, lookup ExpansionLookup) map[string]any {
	schemaIndex, err := getConfigSchemaIndex()
	if err != nil || lookup == nil {
		return settings
	}

	var paths []string

	schemaIndex.root.objectAt(pathRuntimeSecretsVault).collectStructLeafPaths("", isEnvOverridableNode, &paths)

	merged := maps.Clone(settings)
	if merged == nil {
		merged = make(map[string]any)
	}

	for _, path := range paths {
		if value, set := lookup.Lookup(configEnvName(joinConfigPath(pathRuntimeSecretsVault, path))); set {
			setNestedConfigValue(merged, strings.Split(path, "."), value)
		}
	}

	return merged
}

// setNestedConfigValue sets one value below root and copies every map on the way, so that shared maps keep theirs.
func setNestedConfigValue(root map[string]any, keys []string, value any) {
	node := root

	for _, key := range keys[:len(keys)-1] {
		child, _ := node[key].(map[string]any)

		child = maps.Clone(child)
		if child == nil {
			child = make(map[string]any)
		}

		node[key] = child
		node = child
	}

	node[keys[len(keys)-1]] = value
}

// newVaultProviderFromSettings decodes and checks the resolved vault subtree and returns a provider for it. A
// decode error is not repeated, because it can quote the value that failed.
func newVaultProviderFromSettings(settings map[string]any) (*secretref.VaultProvider, error) {
	var section RuntimeSecretsVaultSection

	if settings != nil {
		if err := decodeTypedConfigValue(settings, &section); err != nil {
			return nil, errVaultSettingsUndecodable
		}
	}

	if !section.IsConfigured() {
		return nil, errVaultNotConfigured
	}

	if err := section.validateFields(); err != nil {
		return nil, err
	}

	if err := section.validate(); err != nil {
		return nil, err
	}

	config, err := section.providerConfig()
	if err != nil {
		return nil, err
	}

	return secretref.NewVaultProvider(config), nil
}

// getVault returns the Vault provider section of the loaded document.
func (f *FileSettings) getVault() *RuntimeSecretsVaultSection {
	if f == nil || f.Runtime == nil {
		return &RuntimeSecretsVaultSection{}
	}

	return &f.Runtime.Secrets.Vault
}

// validateSecretsVault checks the Vault provider section of the loaded document.
func (f *FileSettings) validateSecretsVault() error {
	return f.getVault().validate()
}

// warnInsecureVaultTransport warns when the Vault token and the secrets travel without TLS.
func (f *FileSettings) warnInsecureVaultTransport() {
	if f.getVault().usesPlainHTTP() {
		safeWarn("msg", "The Vault token and the secrets it delivers travel over a connection without TLS",
			"setting", pathRuntimeSecretsVault+".address")
	}
}
