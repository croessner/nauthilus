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
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/croessner/nauthilus/v4/server/config/secretref"
)

const runtimeSecretsStrictPath = "runtime.secrets.strict"

// RuntimeSecretsSection configures how secret values may be written in the configuration document.
type RuntimeSecretsSection struct {
	// Vault configures the provider of ${vault:path#key} references.
	Vault RuntimeSecretsVaultSection `mapstructure:"vault" validate:"omitempty"`

	// Strict refuses every inline secret: a secret field is empty or holds one whole reference.
	Strict bool `mapstructure:"strict"`
}

// SecretSourceStatus summarizes where the secret values of one configuration come from. It never carries a
// value; InlinePaths names configuration paths only.
type SecretSourceStatus struct {
	InlinePaths []string `mapstructure:"-"`
	Inline      int      `mapstructure:"-"`
	Env         int      `mapstructure:"-"`
	File        int      `mapstructure:"-"`
	Vault       int      `mapstructure:"-"`
	Strict      bool     `mapstructure:"-"`
}

// SecretSourceStatusSource reports the secret sources of the active configuration; false when there is none.
type SecretSourceStatusSource func() (SecretSourceStatus, bool)

// SecretSourceReporter is implemented by configurations that know the origin of their secret values.
type SecretSourceReporter interface {
	SecretSources() SecretSourceStatus
}

var (
	structSecretPathsOnce sync.Once
	structSecretPathsRef  []string
)

// SecretSources reports strict mode and the number of secret values by origin.
func (f *FileSettings) SecretSources() SecretSourceStatus {
	if f == nil {
		return SecretSourceStatus{}
	}

	counts := f.secretSources.Counts()

	return SecretSourceStatus{
		InlinePaths: f.secretSources.Paths(secretref.OriginInline),
		Inline:      counts[secretref.OriginInline],
		Env:         counts[secretref.OriginEnv],
		File:        counts[secretref.OriginFile],
		Vault:       counts[secretref.OriginVault],
		Strict:      f.secretsStrict(),
	}
}

// VerifySecretFiles reads every file reference of the document again, also one whose value a NAUTHILUS_
// override replaced, since every load opens the file first. It runs after privileges were dropped, so a file the
// unprivileged user or the chroot cannot reach fails the start instead of every later reload.
func (f *FileSettings) VerifySecretFiles() error {
	if f == nil {
		return nil
	}

	provider := secretref.NewFileProvider()

	for _, reference := range f.secretSources.FileReferences() {
		if _, err := provider.Resolve(reference.Target); err != nil {
			return fmt.Errorf("secret file of %s after dropping privileges: %w", reference.Path, err)
		}
	}

	if f.secretSources.Loaded(secretref.OriginVault) {
		return f.getVault().verifyLocalFiles()
	}

	return nil
}

// deprecatedSecretFileWarnings names every secret *_file key in use, together with the field that replaces it.
func (f *FileSettings) deprecatedSecretFileWarnings() []string {
	warnings := identitySecretFileWarnings("", f.GetIDP())

	tenants := f.GetTenantSet()
	for _, name := range tenants.Names() {
		tenant, _ := tenants.Lookup(name)
		warnings = append(warnings, identitySecretFileWarnings(tenantsPath+"."+name+".", tenant.IDP())...)
	}

	authorities := f.GetNauthilusAuthorityClients()
	for _, name := range slices.Sorted(maps.Keys(authorities)) {
		bearer := &authorities[name].GetCallerAuth().OIDCBearer
		prefix := "runtime.clients.grpc.nauthilus_authorities." + name + ".caller_auth.oidc_bearer."

		warnings = appendSecretFileWarning(warnings, prefix+"static_token", bearer.StaticTokenFile)
		warnings = appendSecretFileWarning(warnings, prefix+"client_private_key", bearer.ClientPrivateKeyFile)
	}

	return warnings
}

// identitySecretFileWarnings names the key_file keys of the OIDC signing keys and the SAML IdP key.
func identitySecretFileWarnings(prefix string, identity *IDPSection) []string {
	if identity == nil {
		return nil
	}

	var warnings []string

	for index, key := range identity.OIDC.SigningKeys {
		warnings = appendSecretFileWarning(warnings, fmt.Sprintf("%sidentity.oidc.signing_keys[%d].key", prefix, index), key.KeyFile)
	}

	return appendSecretFileWarning(warnings, prefix+"identity.saml.key", identity.SAML2.KeyFile)
}

// appendSecretFileWarning adds the deprecation warning of field_file when it is set.
func appendSecretFileWarning(warnings []string, field string, file string) []string {
	if strings.TrimSpace(file) == "" {
		return warnings
	}

	return append(warnings, fmt.Sprintf(
		"%s_file is deprecated; set %s: \"${file:<path>}\" instead, it is removed in a major release", field, field,
	))
}

// secretsStrict reports whether runtime.secrets.strict is on.
func (f *FileSettings) secretsStrict() bool {
	return f.Runtime != nil && f.Runtime.Secrets.Strict
}

// bindSecretSources stores the provenance of the loaded document, applies NAUTHILUS_ variable overrides to it
// and enforces strict mode.
func (f *FileSettings) bindSecretSources(provenance *secretref.Provenance) error {
	if provenance == nil {
		provenance = secretref.NewProvenance()
	}

	effective, err := secretConfigPaths(f.rawSettings)
	if err != nil {
		return err
	}

	applySecretEnvOverrides(provenance, slices.Collect(maps.Keys(effective)), os.LookupEnv)
	f.secretSources = provenance

	if !f.secretsStrict() {
		return nil
	}

	if inline := provenance.Paths(secretref.OriginInline); len(inline) > 0 {
		return fmt.Errorf(
			"%s refuses inline secrets; use ${file:/path}, ${env:NAME} or, outside bootstrap values, "+
				"${vault:path#key} as the whole value at: %s",
			runtimeSecretsStrictPath, strings.Join(inline, ", "),
		)
	}

	return nil
}

// applySecretEnvOverrides records a NAUTHILUS_ variable that overrides a secret field as an environment
// source. Candidates are the secret fields reachable through objects only, the recorded fields, and the
// effective secret fields, which carry the dynamic map entries the environment binder added; fields inside
// lists are skipped, since list elements cannot be overridden through the environment.
func applySecretEnvOverrides(provenance *secretref.Provenance, effective []string, lookup func(string) (string, bool)) {
	candidates := append(structSecretPaths(), effective...)
	candidates = append(candidates, provenance.Paths(secretref.OriginInline)...)
	candidates = append(candidates, provenance.Paths(secretref.OriginEnv)...)
	candidates = append(candidates, provenance.Paths(secretref.OriginFile)...)

	for _, path := range candidates {
		if strings.Contains(path, "[") {
			continue
		}

		name := configEnvName(path)

		value, set := lookup(name)
		if !set {
			continue
		}

		if value == "" {
			provenance.Remove(path)

			continue
		}

		provenance.Record(path, secretref.Source{Origin: secretref.OriginEnv, Target: name})
	}
}

// structSecretPaths returns the secret-typed fields reachable from the root through objects only.
func structSecretPaths() []string {
	structSecretPathsOnce.Do(func() {
		schemaIndex, err := getConfigSchemaIndex()
		if err != nil {
			return
		}

		schemaIndex.root.collectStructLeafPaths("", isSecretSchemaNode, &structSecretPathsRef)
	})

	return append([]string(nil), structSecretPathsRef...)
}

// isSecretSchemaNode reports whether a scalar field holds a secret.
func isSecretSchemaNode(n *configSchemaNode) bool {
	return n.kind == configSchemaScalar && n.typeInfo == secretValueType
}

// collectStructLeafPaths records the fields below objects that keep accepts; it descends into objects only, so a
// list or a map is a leaf that keep may take as a whole.
func (n *configSchemaNode) collectStructLeafPaths(prefix string, keep func(*configSchemaNode) bool, out *[]string) {
	if n == nil || n.opaque {
		return
	}

	if n.kind != configSchemaObject {
		if keep(n) {
			*out = append(*out, prefix)
		}

		return
	}

	for key, child := range n.fieldByConfigName {
		child.collectStructLeafPaths(joinConfigPath(prefix, key), keep, out)
	}
}
