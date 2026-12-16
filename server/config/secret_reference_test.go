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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config/secretref"
)

const (
	secretRefNoncePath      = "storage.redis.password_nonce"
	secretRefEncryptionPath = "storage.redis.encryption_secret"
	secretRefClientPath     = "identity.oidc.clients[0].client_secret"
	secretRefFileValue      = "file-delivered-secret-1234"
	secretRefEnvValue       = "env-delivered-secret-1234"
	secretRefEnvName        = "SECRET_REF_TEST_VALUE"
)

// secretRefTree builds a merged settings tree with one Redis nonce, one encryption secret and one OIDC
// client secret.
func secretRefTree(nonce string, encryption string, clientSecret string) map[string]any {
	return map[string]any{
		"runtime": map[string]any{"instance_name": "secret-ref"},
		"storage": map[string]any{
			"redis": map[string]any{"password_nonce": nonce, "encryption_secret": encryption},
		},
		"identity": map[string]any{
			"oidc": map[string]any{
				"clients": []any{map[string]any{"client_id": "app", "client_secret": clientSecret}},
			},
		},
	}
}

// writeSecretRefFile writes one secret file with a trailing newline and returns its absolute path.
func writeSecretRefFile(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content+"\n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	return path
}

// loadSecretRefTree runs the loader over one tree and returns the merged tree and its provenance.
func loadSecretRefTree(t *testing.T, tree map[string]any) (map[string]any, *secretref.Provenance, error) {
	t.Helper()

	loader := NewConfigLoader(string(DumpFormatYAML))
	merged, err := loader.Load("inline.yaml", tree)

	return merged, loader.Provenance(), err
}

func TestSecretReferencesResolveAndRecordTheirOrigin(t *testing.T) {
	t.Setenv(secretRefEnvName, secretRefEnvValue)

	path := writeSecretRefFile(t, secretRefFileValue)
	tree := secretRefTree("${file:"+path+"}", "${env:"+secretRefEnvName+"}", "inline-${"+secretRefEnvName+"}")

	merged, provenance, err := loadSecretRefTree(t, tree)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	redis := requireMapValue(t, requireMapValue(t, merged, "storage"), "redis")
	if got := redis["password_nonce"]; got != secretRefFileValue {
		t.Fatalf("password_nonce = %v, want the file content without its newline", got)
	}

	if got := redis["encryption_secret"]; got != secretRefEnvValue {
		t.Fatalf("encryption_secret = %v, want the environment value", got)
	}

	want := map[string]secretref.Source{
		secretRefNoncePath:      {Origin: secretref.OriginFile, Target: path},
		secretRefEncryptionPath: {Origin: secretref.OriginEnv, Target: secretRefEnvName},
		secretRefClientPath:     {Origin: secretref.OriginInline},
	}

	for configPath, source := range want {
		got, ok := provenance.Lookup(configPath)
		if !ok || got != source {
			t.Fatalf("source of %s = %+v (%t), want %+v", configPath, got, ok, source)
		}
	}

	if _, ok := provenance.Lookup("runtime.instance_name"); ok {
		t.Fatal("a plain string field was recorded as a secret")
	}
}

func TestSecretReferenceOriginOfWholeAndEmbeddedPlaceholders(t *testing.T) {
	t.Setenv(secretRefEnvName, secretRefEnvValue)

	testCases := []struct {
		name  string
		value string
		want  secretref.Source
	}{
		{name: "plain name", value: "${" + secretRefEnvName + "}", want: secretref.Source{Origin: secretref.OriginEnv, Target: secretRefEnvName}},
		{name: "env scheme", value: "${env:" + secretRefEnvName + "}", want: secretref.Source{Origin: secretref.OriginEnv, Target: secretRefEnvName}},
		{name: "embedded", value: "x${" + secretRefEnvName + "}", want: secretref.Source{Origin: secretref.OriginInline}},
		{name: "two placeholders", value: "${" + secretRefEnvName + "}${env:" + secretRefEnvName + "}", want: secretref.Source{Origin: secretref.OriginInline}},
		{name: "escaped file reference", value: "$${file:/run/secrets/x}", want: secretref.Source{Origin: secretref.OriginInline}},
		{name: "literal", value: "literal-secret-value", want: secretref.Source{Origin: secretref.OriginInline}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, provenance, err := loadSecretRefTree(t, secretRefTree(testCase.value, "", ""))
			if err != nil {
				t.Fatalf("load: %v", err)
			}

			got, ok := provenance.Lookup(secretRefNoncePath)
			if !ok || got != testCase.want {
				t.Fatalf("source = %+v (%t), want %+v", got, ok, testCase.want)
			}

			if _, ok = provenance.Lookup(secretRefEncryptionPath); ok {
				t.Fatal("an empty secret field was recorded")
			}
		})
	}
}

// unresolvableSecretRefCase is one reference the loader refuses, with the path and text its error must name.
type unresolvableSecretRefCase struct {
	tree     map[string]any
	name     string
	path     string
	contains string
}

func TestSecretReferencesThatCannotBeResolvedFailTheCandidate(t *testing.T) {
	directory := t.TempDir()
	missing := filepath.Join(directory, "missing-secret")
	existing := writeSecretRefFile(t, secretRefFileValue)

	for _, testCase := range unresolvableSecretRefCases(missing, existing) {
		t.Run(testCase.name, func(t *testing.T) {
			_, _, err := loadSecretRefTree(t, testCase.tree)
			if err == nil {
				t.Fatal("load error = nil, want the reference refused")
			}

			text := err.Error()
			if !strings.Contains(text, testCase.path) || !strings.Contains(text, testCase.contains) {
				t.Fatalf("error = %q, want path %s and %q", text, testCase.path, testCase.contains)
			}

			for _, leaked := range []string{missing, existing, secretRefFileValue, "run/secrets", "kv/data"} {
				if strings.Contains(text, leaked) {
					t.Fatalf("error %q repeats the configured value %q", text, leaked)
				}
			}
		})
	}
}

// unresolvableSecretRefCases lists the references that fail the candidate, given a missing and an existing file.
func unresolvableSecretRefCases(missing, existing string) []unresolvableSecretRefCase {
	return []unresolvableSecretRefCase{
		{
			name: "missing file", path: secretRefNoncePath, contains: secretref.ErrFileMissing.Error(),
			tree: secretRefTree("${file:"+missing+"}", "", ""),
		},
		{
			name: "relative path", path: secretRefNoncePath, contains: secretref.ErrRelativePath.Error(),
			tree: secretRefTree("${file:run/secrets/x}", "", ""),
		},
		{
			name: "embedded file reference", path: secretRefNoncePath, contains: "complete value",
			tree: secretRefTree("prefix-${file:"+existing+"}", "", ""),
		},
		{
			name: "unknown provider", path: secretRefNoncePath, contains: "supported are file, vault and env",
			tree: secretRefTree("${aws:nauthilus/key}", "", ""),
		},
		{
			name: "invalid env name", path: secretRefNoncePath, contains: envExpansionInvalidSyntaxError,
			tree: secretRefTree("${env:BAD-NAME}", "", ""),
		},
		{
			name: "empty target", path: secretRefNoncePath, contains: envExpansionInvalidSyntaxError,
			tree: secretRefTree("${file:}", "", ""),
		},
		{
			name: "plain field", path: "runtime.instance_name", contains: "a provider reference is accepted only by a secret field",
			tree: map[string]any{"runtime": map[string]any{"instance_name": "${file:" + existing + "}"}},
		},
		{
			name: "vault reference in a plain field", path: "runtime.instance_name", contains: "a provider reference is accepted only by a secret field",
			tree: map[string]any{"runtime": map[string]any{"instance_name": "${vault:secret/data/app#name}"}},
		},
	}
}

// TestSecretReferencesResolveInPolicySecretMaps resolves a reference in a policy secret map like in any secret
// field; the policy preparation refuses such values afterwards (see configinput), which this loader test does not
// reach.
func TestSecretReferencesResolveInPolicySecretMaps(t *testing.T) {
	path := writeSecretRefFile(t, secretRefFileValue)
	tree := map[string]any{
		"policy": map[string]any{
			"namespaces": map[string]any{
				"mail": map[string]any{
					"providers": map[string]any{
						"reputation": map[string]any{"secrets": map[string]any{"token": "${file:" + path + "}"}},
					},
				},
			},
		},
	}

	merged, provenance, err := loadSecretRefTree(t, tree)
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	const secretPath = "policy.namespaces.mail.providers.reputation.secrets.token"

	if got, ok := provenance.Lookup(secretPath); !ok || got.Origin != secretref.OriginFile {
		t.Fatalf("source of %s = %+v (%t), want a file reference", secretPath, got, ok)
	}

	secrets := requireMapValue(t, requireMapValue(t, requireMapValue(t, requireMapValue(t,
		requireMapValue(t, requireMapValue(t, merged, "policy"), "namespaces"), "mail"), "providers"),
		"reputation"), "secrets")
	if secrets["token"] != secretRefFileValue {
		t.Fatal("the policy secret was not resolved")
	}
}

// secretRefDocument returns a minimal document whose Redis nonce and encryption secret are the given values.
func secretRefDocument(strict bool, nonce string, encryption string) string {
	return fmt.Sprintf(`runtime:
  secrets:
    strict: %t
storage:
  redis:
    primary:
      address: redis.example.test:6379
    password_nonce: %q
    encryption_secret: %q
`, strict, nonce, encryption)
}

func TestStrictModeRefusesInlineSecretsOnly(t *testing.T) {
	t.Setenv(secretRefEnvName, secretRefEnvValue)

	path := writeSecretRefFile(t, secretRefFileValue)

	testCases := []struct {
		name       string
		nonce      string
		encryption string
		refused    []string
	}{
		{name: "references only", nonce: "${file:" + path + "}", encryption: "${env:" + secretRefEnvName + "}"},
		{name: "plain env name", nonce: "${file:" + path + "}", encryption: "${" + secretRefEnvName + "}"},
		{
			name: "literal", nonce: "${file:" + path + "}", encryption: "literal-secret-value-1234",
			refused: []string{secretRefEncryptionPath},
		},
		{
			name: "embedded placeholder", nonce: "nonce-${" + secretRefEnvName + "}", encryption: "${file:" + path + "}",
			refused: []string{secretRefNoncePath},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			cfg, err := handleFileFromContent(t, secretRefDocument(true, testCase.nonce, testCase.encryption))
			if len(testCase.refused) == 0 {
				if err != nil {
					t.Fatalf("handle file: %v", err)
				}

				return
			}

			if err == nil {
				t.Fatal("handle file error = nil, want strict mode to refuse the inline secret")
			}

			if cfg.ArtifactSnapshot() != nil {
				t.Fatal("strict mode refused the candidate after its credential files were captured")
			}

			for _, refused := range testCase.refused {
				if !strings.Contains(err.Error(), refused) || !strings.Contains(err.Error(), runtimeSecretsStrictPath) {
					t.Fatalf("error = %q, want %s named under %s", err, refused, runtimeSecretsStrictPath)
				}
			}

			if strings.Contains(err.Error(), "literal-secret-value") || strings.Contains(err.Error(), secretRefEnvValue) {
				t.Fatalf("error %q repeats a secret", err)
			}
		})
	}
}

func TestSecretSourcesReportOriginsAndNauthilusOverrides(t *testing.T) {
	path := writeSecretRefFile(t, secretRefFileValue)
	t.Setenv("NAUTHILUS_STORAGE_REDIS_ENCRYPTION_SECRET", secretRefEnvValue)

	cfg := loadFileSettingsFromContent(t, secretRefDocument(false, "${file:"+path+"}", "literal-secret-value-1234"))

	status := cfg.SecretSources()
	if status.Strict || status.File != 1 || status.Env != 1 || status.Inline != 0 || len(status.InlinePaths) != 0 {
		t.Fatalf("status = %+v, want one file and one env source, strict off", status)
	}

	if got := cfg.GetServer().GetRedis().GetEncryptionSecret().String(); got != secretRefEnvValue {
		t.Fatal("the NAUTHILUS_ override did not win")
	}

	if err := cfg.VerifySecretFiles(); err != nil {
		t.Fatalf("verify secret files: %v", err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatalf("remove secret file: %v", err)
	}

	err := cfg.VerifySecretFiles()
	if err == nil || !strings.Contains(err.Error(), secretRefNoncePath) || strings.Contains(err.Error(), path) {
		t.Fatalf("verify after removal = %v, want the config path named and the file path withheld", err)
	}
}

func TestStrictModeAcceptsANauthilusOverrideOfAnInlineSecret(t *testing.T) {
	path := writeSecretRefFile(t, secretRefFileValue)
	t.Setenv("NAUTHILUS_STORAGE_REDIS_ENCRYPTION_SECRET", secretRefEnvValue)

	if _, err := handleFileFromContent(t, secretRefDocument(true, "${file:"+path+"}", "literal-secret-value-1234")); err != nil {
		t.Fatalf("handle file: %v", err)
	}
}

func TestDeprecatedSecretFileKeysAreNamedWithTheirReplacement(t *testing.T) {
	cfg := &FileSettings{
		IDP: &IDPSection{
			OIDC:  OIDCConfig{SigningKeys: []OIDCKey{{ID: "a"}, {ID: "b", KeyFile: "/etc/nauthilus/oidc.key"}}},
			SAML2: SAML2Config{KeyFile: "/etc/nauthilus/saml.key"},
		},
		Runtime: &RuntimeSection{Clients: RuntimeClientsSection{GRPC: RuntimeGRPCClientsSection{
			NauthilusAuthorities: map[string]*NauthilusAuthorityClientSection{
				"edge": {CallerAuth: AuthorityCallerAuthSection{OIDCBearer: AuthorityOIDCBearerSection{
					StaticTokenFile: "/run/token", ClientPrivateKeyFile: "/run/key",
				}}},
				"tls-only": {},
			},
		}}},
	}

	warnings := cfg.deprecatedSecretFileWarnings()
	want := []string{
		"identity.oidc.signing_keys[1].key_file is deprecated; set identity.oidc.signing_keys[1].key:",
		"identity.saml.key_file is deprecated; set identity.saml.key:",
		"runtime.clients.grpc.nauthilus_authorities.edge.caller_auth.oidc_bearer.static_token_file is deprecated",
		"runtime.clients.grpc.nauthilus_authorities.edge.caller_auth.oidc_bearer.client_private_key_file is deprecated",
	}

	if len(warnings) != len(want) {
		t.Fatalf("warnings = %q, want %d entries", warnings, len(want))
	}

	for index, prefix := range want {
		if !strings.HasPrefix(warnings[index], prefix) || strings.Contains(warnings[index], "/etc/nauthilus") {
			t.Fatalf("warning %d = %q, want prefix %q and no configured path", index, warnings[index], prefix)
		}
	}
}

// TestNonDefaultDumpRedactsEverySecretTypedField is the reproducer for secret fields whose key name is not in
// the dump's list of sensitive leaf names: the dump has to redact them by their type.
func TestNonDefaultDumpRedactsEverySecretTypedField(t *testing.T) {
	const clearValue = "clear-secret-value-1234"

	settings := map[string]any{
		"observability": map[string]any{"diagnostics": map[string]any{"operations": map[string]any{
			"sources": map[string]any{"loki": map[string]any{"bearer_token": clearValue}},
		}}},
		"identity": map[string]any{
			"oidc": map[string]any{"signing_keys": []any{map[string]any{"id": "k1", "key": clearValue}}},
		},
		"tenants": map[string]any{"acme": map[string]any{"identity": map[string]any{
			"saml": map[string]any{"key": clearValue},
		}}},
		"runtime": map[string]any{"clients": map[string]any{"grpc": map[string]any{"nauthilus_authorities": map[string]any{
			"edge": map[string]any{"caller_auth": map[string]any{"oidc_bearer": map[string]any{
				"static_token": clearValue, "client_private_key": clearValue,
			}}},
		}}}},
	}

	for _, format := range []DumpFormat{DumpFormatCanonical, DumpFormatYAML} {
		dump, err := RenderNonDefaultConfigDumpWithFormat(settings, format)
		if err != nil {
			t.Fatalf("render %s dump: %v", format, err)
		}

		if strings.Contains(dump, clearValue) {
			t.Fatalf("%s dump shows a secret in clear:\n%s", format, dump)
		}
	}
}

// TestSecretSourcesCountANauthilusOverrideOfAMapEntry counts a secret of a dynamic map entry that only a NAUTHILUS_
// variable supplies as an environment source; the document has no value there for the expander to record.
func TestSecretSourcesCountANauthilusOverrideOfAMapEntry(t *testing.T) {
	t.Setenv("NAUTHILUS_AUTH_BACKENDS_LDAP_POOLS_EXTRA_BIND_PW", secretRefEnvValue)

	cfg := &FileSettings{rawSettings: map[string]any{"auth": map[string]any{"backends": map[string]any{
		"ldap": map[string]any{"pools": map[string]any{"extra": map[string]any{
			"bind_dn": "cn=reader,dc=example,dc=test", "bind_pw": secretRefEnvValue,
		}}},
	}}}}

	if err := cfg.bindSecretSources(secretref.NewProvenance()); err != nil {
		t.Fatalf("bind secret sources: %v", err)
	}

	if status := cfg.SecretSources(); status.Env != 1 || status.Inline != 0 || status.File != 0 {
		t.Fatalf("status = %+v, want the map entry counted as one env source", status)
	}
}

// TestVerifySecretFilesReadsAFileReferenceThatAnOverrideReplaced reads a file reference again after the privilege
// drop although a NAUTHILUS_ variable overrides its value: every later load reads the file before the override
// applies, so an unreadable file would fail each reload instead of the start.
func TestVerifySecretFilesReadsAFileReferenceThatAnOverrideReplaced(t *testing.T) {
	path := writeSecretRefFile(t, secretRefFileValue)
	t.Setenv("NAUTHILUS_STORAGE_REDIS_PASSWORD_NONCE", "override-nonce-value-1234")

	cfg := loadFileSettingsFromContent(t, secretRefDocument(false, "${file:"+path+"}", "literal-secret-value-1234"))

	if status := cfg.SecretSources(); status.File != 0 || status.Env != 1 {
		t.Fatalf("status = %+v, want the overridden reference counted as env", status)
	}

	if err := os.Remove(path); err != nil {
		t.Fatalf("remove secret file: %v", err)
	}

	err := cfg.VerifySecretFiles()
	if err == nil || !strings.Contains(err.Error(), secretRefNoncePath) || strings.Contains(err.Error(), path) {
		t.Fatalf("verify after removal = %v, want the config path named and the file path withheld", err)
	}
}
