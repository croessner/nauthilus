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
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config/secretref"
	"github.com/croessner/nauthilus/v4/server/config/secretref/vaulttest"
)

const (
	vaultRefPath      = "secret/data/nauthilus/oidc"
	vaultRefValue     = "vault-delivered-client-secret"
	vaultRefReference = "${vault:" + vaultRefPath + "#client_secret}"
)

// vaultRefTree returns secretRefTree with a Vault section for address and the client secret given.
func vaultRefTree(address string, secretID string, clientSecret string) map[string]any {
	tree := secretRefTree("nonce-nonce-nonce-1234", "encryption-secret-1234", clientSecret)
	runtime := tree["runtime"].(map[string]any)
	runtime["secrets"] = map[string]any{"vault": map[string]any{
		"address": address,
		"auth": map[string]any{
			"method":  VaultAuthAppRole,
			"approle": map[string]any{"role_id": vaulttest.RoleID, "secret_id": secretID},
		},
	}}

	return tree
}

// newVaultRefServer starts a fake Vault with the client secret of vaultRefTree.
func newVaultRefServer(t *testing.T) *vaulttest.Server {
	t.Helper()

	fake := vaulttest.New(t)
	fake.Put(vaultRefPath, map[string]any{"client_secret": vaultRefValue})

	return fake
}

func TestVaultReferencesResolveWithASecretIDFromAFile(t *testing.T) {
	fake := newVaultRefServer(t)
	secretIDFile := writeSecretRefFile(t, vaulttest.SecretID)

	merged, provenance, err := loadSecretRefTree(t, vaultRefTree(fake.URL, "${file:"+secretIDFile+"}", vaultRefReference))
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	client := requireMapValue(t, merged, "identity")["oidc"].(map[string]any)["clients"].([]any)[0].(map[string]any)
	if client["client_secret"] != vaultRefValue {
		t.Fatalf("client_secret = %v, want the Vault value", client["client_secret"])
	}

	if source, _ := provenance.Lookup(secretRefClientPath); source.Origin != secretref.OriginVault {
		t.Fatalf("origin of the client secret = %v, want vault", source.Origin)
	}

	if source, _ := provenance.Lookup(pathRuntimeSecretsVault + ".auth.approle.secret_id"); source.Origin != secretref.OriginFile {
		t.Fatalf("origin of the secret ID = %v, want file", source.Origin)
	}

	if !fake.Revoked() {
		t.Fatal("the load did not revoke its Vault token")
	}
}

func TestVaultSettingsTakeNauthilusOverrides(t *testing.T) {
	fake := newVaultRefServer(t)
	t.Setenv("NAUTHILUS_RUNTIME_SECRETS_VAULT_AUTH_APPROLE_SECRET_ID", vaulttest.SecretID)

	if _, _, err := loadSecretRefTree(t, vaultRefTree(fake.URL, "wrong-secret-id", vaultRefReference)); err != nil {
		t.Fatalf("load: %v", err)
	}
}

func TestDocumentWithoutVaultReferencesNeverContactsTheServer(t *testing.T) {
	fake := newVaultRefServer(t)

	if _, _, err := loadSecretRefTree(t, vaultRefTree(fake.URL, vaulttest.SecretID, "inline-client-secret")); err != nil {
		t.Fatalf("load: %v", err)
	}

	if fake.Count("POST auth/approle/login") != 0 {
		t.Fatal("a document without Vault references logged in")
	}
}

func TestVaultReferencesAreRefusedForBootstrapValues(t *testing.T) {
	fake := newVaultRefServer(t)

	for _, path := range []string{
		"storage.redis.password_nonce",
		"storage.etcd.password",
		"auth.backchannel.basic_auth.password",
		pathRuntimeSecretsVault + ".auth.approle.secret_id",
	} {
		t.Run(path, func(t *testing.T) {
			tree := vaultRefTree(fake.URL, vaulttest.SecretID, "inline-client-secret")
			setNestedConfigValue(tree, strings.Split(path, "."), vaultRefReference)

			_, _, err := loadSecretRefTree(t, tree)
			if !errors.Is(err, errNetworkedProviderForBootstrap) || !strings.Contains(err.Error(), path) {
				t.Fatalf("load error = %v, want the bootstrap refusal for %s", err, path)
			}
		})
	}

	if fake.Count("POST auth/approle/login") != 0 {
		t.Fatal("a refused bootstrap reference logged in")
	}
}

func TestVaultReferenceFailuresNameTheConfigPathOnly(t *testing.T) {
	fake := newVaultRefServer(t)

	tests := []struct {
		want error
		tree map[string]any
		name string
	}{
		{name: "no vault section", want: errVaultNotConfigured, tree: secretRefTree("nonce-nonce-nonce-1234", "encryption-secret-1234", vaultRefReference)},
		{name: "refused login", want: secretref.ErrVaultLoginRefused, tree: vaultRefTree(fake.URL, "wrong-secret-id", vaultRefReference)},
		{name: "missing key", want: secretref.ErrVaultKeyMissing, tree: vaultRefTree(fake.URL, vaulttest.SecretID, "${vault:"+vaultRefPath+"#absent}")},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := loadSecretRefTree(t, test.tree)
			if !errors.Is(err, test.want) || !strings.Contains(err.Error(), secretRefClientPath) {
				t.Fatalf("load error = %v, want %v at %s", err, test.want, secretRefClientPath)
			}

			for _, withheld := range []string{vaultRefPath, "absent", "wrong-secret-id", fake.URL} {
				if strings.Contains(err.Error(), withheld) {
					t.Fatalf("load error %q repeats %q", err, withheld)
				}
			}
		})
	}
}

// vaultSectionDocument returns a document whose Vault section carries the given lines below auth.
func vaultSectionDocument(address string, auth string) string {
	return fmt.Sprintf(`runtime:
  secrets:
    vault:
      address: %q
      auth:
%s
storage:
  redis:
    primary:
      address: redis.example.test:6379
    password_nonce: nonce-nonce-nonce-1234
    encryption_secret: encryption-secret-1234
`, address, auth)
}

func TestVaultSectionValidation(t *testing.T) {
	tests := []struct {
		name    string
		address string
		auth    string
		want    string
	}{
		{name: "unknown method", address: "https://vault.example.test", auth: "        method: token", want: "method"},
		{name: "approle without secret id", address: "https://vault.example.test", auth: "        method: approle\n        approle:\n          role_id: app", want: "role_id and secret_id"},
		{name: "kubernetes without role", address: "https://vault.example.test", auth: "        method: kubernetes", want: "needs role"},
		{name: "relative token file", address: "https://vault.example.test", auth: "        method: kubernetes\n        kubernetes:\n          role: app\n          token_file: token", want: "absolute path"},
		{name: "address without scheme", address: "vault.example.test:8200", auth: "        method: kubernetes\n        kubernetes:\n          role: app", want: "http or https URL"},
		{name: "address with credentials", address: "https://operator:password@vault.example.test", auth: "        method: kubernetes\n        kubernetes:\n          role: app", want: "without credentials"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := handleFileFromContent(t, vaultSectionDocument(test.address, test.auth))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("HandleFile() error = %v, want one naming %q", err, test.want)
			}
		})
	}

	cfg, err := handleFileFromContent(t, vaultSectionDocument("http://openbao:8200",
		"        method: kubernetes\n        kubernetes:\n          role: app"))
	if err != nil {
		t.Fatalf("HandleFile() error = %v for a valid section", err)
	}

	if vault := cfg.getVault(); !vault.usesPlainHTTP() || vault.GetTimeout() != defaultVaultTimeout ||
		vault.kubernetesTokenFile() != defaultKubernetesTokenFile {
		t.Fatalf("vault section = %+v, want plain http, the default timeout and the default token file", vault)
	}
}

func TestSecretSourcesCountVaultReferences(t *testing.T) {
	fake := newVaultRefServer(t)

	cfg, err := handleFileFromContent(t, fmt.Sprintf(`runtime:
  secrets:
    strict: true
    vault:
      address: %q
      auth:
        method: approle
        approle:
          role_id: %s
          secret_id: ${file:%s}
storage:
  redis:
    primary:
      address: redis.example.test:6379
    password_nonce: ${file:%s}
    encryption_secret: ${file:%s}
identity:
  oidc:
    clients:
      - client_id: app
        client_secret: %s
        redirect_uris: [https://app.example.test/cb]
`, fake.URL, vaulttest.RoleID, writeSecretRefFile(t, vaulttest.SecretID), writeSecretRefFile(t, "nonce-nonce-nonce-1234"),
		writeSecretRefFile(t, "encryption-secret-1234"), vaultRefReference))
	if err != nil {
		t.Fatalf("HandleFile() error = %v; strict mode must accept a Vault reference", err)
	}

	if status := cfg.SecretSources(); status.Vault != 1 || status.File != 3 || status.Inline != 0 {
		t.Fatalf("SecretSources() = %+v, want one vault and three file references", status)
	}
}

func TestVaultSettingsAreCheckedBeforeTheFirstRequest(t *testing.T) {
	fake := newVaultRefServer(t)

	missing := filepath.Join(t.TempDir(), "missing-ca.pem")

	tests := []struct {
		settings map[string]any
		name     string
		want     string
	}{
		{name: "timeout above the bound", want: "timeout", settings: map[string]any{"timeout": "24h"}},
		{name: "unknown minimum TLS version", want: "tls.min_tls_version", settings: map[string]any{"tls": map[string]any{
			"min_tls_version": "TLS1.3.0"}}},
		{name: "missing trust bundle", want: "tls.ca_file", settings: map[string]any{"tls": map[string]any{
			"ca_file": missing}}},
		{name: "unknown cipher suite", want: "cipher_suites", settings: map[string]any{"tls": map[string]any{
			"cipher_suites": []any{"TLS_NO_SUCH_SUITE"}}}},
		{name: "credentials in the address", want: "without credentials", settings: map[string]any{
			"address": strings.Replace(fake.URL, "http://", "http://operator:password@", 1)}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tree := vaultRefTree(fake.URL, vaulttest.SecretID, vaultRefReference)
			vault := tree["runtime"].(map[string]any)["secrets"].(map[string]any)["vault"].(map[string]any)
			maps.Copy(vault, test.settings)

			_, _, err := loadSecretRefTree(t, tree)
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), "password@") ||
				strings.Contains(err.Error(), missing) {
				t.Fatalf("load error = %v, want one naming %q", err, test.want)
			}
		})
	}

	if fake.Count("POST auth/approle/login") != 0 {
		t.Fatal("refused Vault settings reached the server")
	}
}

func TestVaultSettingsTakeAListOverride(t *testing.T) {
	t.Setenv("NAUTHILUS_RUNTIME_SECRETS_VAULT_TLS_CIPHER_SUITES", "TLS_NO_SUCH_SUITE")

	settings := withVaultEnvOverrides(map[string]any{"address": "https://vault.example.test"}, OSExpansionLookup{})

	if _, err := newVaultProviderFromSettings(settings); err == nil || !strings.Contains(err.Error(), "cipher_suites") {
		t.Fatalf("newVaultProviderFromSettings() error = %v, want the overridden cipher suite refused", err)
	}
}

func TestVerifySecretFilesReadsTheLocalFilesOfTheVaultProvider(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")

	tests := []struct {
		vault RuntimeSecretsVaultSection
		name  string
		want  string
	}{
		{name: "kubernetes token file", want: "auth.kubernetes", vault: RuntimeSecretsVaultSection{
			Auth: VaultAuthSection{Method: VaultAuthKubernetes, Kubernetes: VaultKubernetesSection{Role: "app", TokenFile: missing}}}},
		{name: "trust bundle", want: "tls.ca_file", vault: RuntimeSecretsVaultSection{TLS: HTTPClientTLS{CAFile: missing}}},
		{name: "client key", want: "tls.key", vault: RuntimeSecretsVaultSection{TLS: HTTPClientTLS{Key: missing}}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provenance := secretref.NewProvenance()
			provenance.Record(secretRefClientPath, secretref.Source{Origin: secretref.OriginVault, Target: vaultRefPath + "#k"})

			test.vault.Address = "https://vault.example.test"
			cfg := &FileSettings{Runtime: &RuntimeSection{Secrets: RuntimeSecretsSection{Vault: test.vault}}, secretSources: provenance}

			err := cfg.VerifySecretFiles()
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), missing) {
				t.Fatalf("VerifySecretFiles() error = %v, want one naming %s without the path", err, test.want)
			}

			cfg.secretSources = secretref.NewProvenance()
			if err = cfg.VerifySecretFiles(); err != nil {
				t.Fatalf("VerifySecretFiles() without a Vault reference = %v, want nil", err)
			}
		})
	}
}

func TestVaultLocalFileErrorsLeaveOutThePath(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "client.key")

	if _, err := readVaultLocalFile(missing); !errors.Is(err, errVaultFileUnopenable) || strings.Contains(err.Error(), missing) {
		t.Fatalf("readVaultLocalFile() error = %v, want %v without the path", err, errVaultFileUnopenable)
	}
}
