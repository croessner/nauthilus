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
)

// tenancyBaseConfig returns a minimal configuration with an enabled frontend and a global OIDC issuer.
func tenancyBaseConfig(t *testing.T) string {
	t.Helper()

	assets := t.TempDir()

	return fmt.Sprintf(tenancyBaseConfigTemplate, assets, assets)
}

// tenancyConfigWithGlobal returns the base configuration with global identity settings inserted before the global
// oidc block; disableOIDC turns the global OIDC issuer off.
func tenancyConfigWithGlobal(t *testing.T, global string, disableOIDC bool) string {
	t.Helper()

	oidc := "  oidc:\n    enabled: true\n"
	replacement := global + oidc

	if disableOIDC {
		replacement = global + "  oidc:\n    enabled: false\n"
	}

	return strings.Replace(tenancyBaseConfig(t), oidc, replacement, 1)
}

// tenancyBaseConfigTemplate needs the template and language resource directories.
const tenancyBaseConfigTemplate = `storage:
  redis:
    prefix: "nt:"
    primary:
      address: 127.0.0.1:6379
    password_nonce: nonce-secret-1234
    encryption_secret: redis-secret-1234
auth:
  backends:
    order: [cache, test]
identity:
  frontend:
    enabled: true
    encryption_secret: frontend-secret-0123456789abcdefABCDEF
    assets:
      html_static_content_path: %s
      language_resources: %s
  oidc:
    enabled: true
    issuer: https://login.default.test
`

// acmeTenantConfig adds one named tenant with its own issuer, client and backend order.
const acmeTenantConfig = `tenants:
  acme:
    domains: [Login.Acme.Test]
    identity:
      totp_issuer: ACME
      links:
        privacy_policy_url: https://acme.test/privacy
      oidc:
        issuer: https://login.acme.test
        clients:
          - name: ACME app
            client_id: acme-app
            redirect_uris: [https://app.acme.test/callback]
    auth:
      backends:
        order: [test]
`

func TestTenantsMaterializeFromGlobalIdentity(t *testing.T) {
	cfg := loadFileSettingsFromContent(t, tenancyBaseConfig(t)+acmeTenantConfig)

	tenants := TenantsOf(cfg)
	if tenants.Len() != 1 {
		t.Fatalf("tenant count = %d, want 1", tenants.Len())
	}

	tenant, ok := tenants.ForHost("LOGIN.acme.test:443")
	if !ok || tenant.Name() != "acme" {
		t.Fatalf("ForHost() = %v, %v; want acme", tenant, ok)
	}

	identity := tenant.IDP()
	assertEqual(t, "tenant issuer", identity.OIDC.Issuer, "https://login.acme.test")
	assertEqual(t, "tenant client", identity.OIDC.Clients[0].ClientID, "acme-app")
	assertEqual(t, "tenant RP ID", identity.WebAuthn.RPID, "login.acme.test")
	assertEqual(t, "tenant RP origin", strings.Join(identity.WebAuthn.RPOrigins, ","), "https://login.acme.test")
	assertEqual(t, "tenant RP display name", identity.WebAuthn.RPDisplayName, "Nauthilus")
	assertEqual(t, "tenant privacy link", identity.PrivacyPolicyURL, "https://acme.test/privacy")
	assertEqual(t, "tenant TOTP issuer", tenant.Frontend().TotpIssuer, "ACME")
	assertEqual(t, "tenant key segment", identity.IdentityKeySegment(), "tenant:acme:")
	assertEqual(t, "tenant backends", backendNames(tenant.Backends()), "test")

	global := cfg.GetIDP()
	assertEqual(t, "global issuer", global.OIDC.Issuer, "https://login.default.test")
	assertEqual(t, "global key segment", global.IdentityKeySegment(), "")
	assertEqual(t, "global backends", backendNames(DefaultTenantOf(cfg).Backends()), "cache,test")
}

func TestTenantViewOverridesOnlyIdentityAndFrontend(t *testing.T) {
	cfg := loadFileSettingsFromContent(t, tenancyBaseConfig(t)+acmeTenantConfig)

	tenant, _ := TenantsOf(cfg).Lookup("acme")
	view := tenant.View(cfg)

	assertEqual(t, "view issuer", view.GetIDP().OIDC.Issuer, "https://login.acme.test")
	assertEqual(t, "view TOTP issuer", view.GetServer().GetFrontend().TotpIssuer, "ACME")
	assertEqual(t, "view redis prefix", view.GetServer().GetRedis().GetPrefix(), "nt:")
	assertEqual(t, "view identity key prefix", IdentityKeyPrefix(view), "nt:tenant:acme:")
	assertEqual(t, "global identity key prefix", IdentityKeyPrefix(cfg), "nt:")
	assertEqual(t, "tenant of view", TenantOfView(view).Name(), "acme")
	assertEqual(t, "tenant of global", TenantOfView(cfg).Name(), DefaultTenantName)

	if snapshot, err := ArtifactSnapshotFor(view); err != nil || snapshot == nil {
		t.Fatalf("tenant view lost the sealed artifact snapshot provider: %v", err)
	}

	if cfg.GetServer().GetFrontend().TotpIssuer == "ACME" {
		t.Fatal("tenant view mutated the global frontend section")
	}

	if DefaultTenantOf(cfg).View(cfg) != File(cfg) {
		t.Fatal("default tenant view must be the global configuration itself")
	}
}

func TestResolveTenant(t *testing.T) {
	cfg := loadFileSettingsFromContent(t, tenancyBaseConfig(t)+acmeTenantConfig)

	for _, name := range []string{"", DefaultTenantName} {
		tenant, ok := ResolveTenant(cfg, name)
		if !ok || !tenant.IsDefault() {
			t.Fatalf("ResolveTenant(%q) = %v, %v; want default", name, tenant, ok)
		}
	}

	if _, ok := ResolveTenant(cfg, "unknown"); ok {
		t.Fatal("ResolveTenant(unknown) must fail closed")
	}
}

// tenantValidationCase is one invalid tenants section and the expected error fragment.
type tenantValidationCase struct {
	name    string
	tenants string
	want    string
}

// tenantValidationCases lists invalid tenant configurations.
func tenantValidationCases() []tenantValidationCase {
	return []tenantValidationCase{
		{
			name:    "reserved name",
			tenants: "tenants:\n  default:\n    domains: [a.test]\n",
			want:    "must not be \"default\"",
		},
		{
			name:    "missing domains",
			tenants: "tenants:\n  acme:\n    identity:\n      oidc:\n        issuer: https://a.test\n",
			want:    "at least one domain is required",
		},
		{
			name:    "missing issuer",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n",
			want:    "is required when OIDC is enabled for the tenant",
		},
		{
			name:    "issuer on foreign host",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        issuer: https://b.test\n",
			want:    "is not one of the tenant domains",
		},
		{
			name:    "plain http issuer",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        issuer: http://a.test\n",
			want:    "must use https",
		},
		{
			name: "shared domain",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        issuer: https://a.test\n" +
				"  beta:\n    domains: [A.test]\n    identity:\n      oidc:\n        issuer: https://a.test/beta\n",
			want: "already owned by tenant",
		},
		{
			name:    "issuer shared with global",
			tenants: "tenants:\n  acme:\n    domains: [login.default.test]\n    identity:\n      oidc:\n        issuer: https://login.default.test\n",
			want:    "is already used by tenant \"default\"",
		},
		{
			name:    "domain is the global issuer host",
			tenants: "tenants:\n  acme:\n    domains: [login.default.test]\n    identity:\n      oidc:\n        issuer: https://login.default.test/acme\n",
			want:    "is the host of the global OIDC issuer",
		},
		{
			name:    "unknown backend",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        enabled: false\n    auth:\n      backends:\n        order: [lua]\n",
			want:    "is not configured in auth.backends.order",
		},
		{
			name: "duplicate client",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        issuer: https://a.test\n" +
				"        clients:\n          - {client_id: x, redirect_uris: [https://x.test/cb]}\n" +
				"          - {client_id: x, redirect_uris: [https://x.test/cb]}\n",
			want: "duplicate client_id",
		},
		{
			name: "duplicate client before the missing issuer",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n" +
				"        clients:\n          - {client_id: x, redirect_uris: [https://x.test/cb]}\n" +
				"          - {client_id: x, redirect_uris: [https://x.test/cb]}\n",
			want: `tenants.acme: configuration errors: field 'identity.oidc.clients[1].client_id' duplicate client_id "x"`,
		},
	}
}

// tenantWebAuthnValidationCases lists invalid tenant relying-party configurations.
func tenantWebAuthnValidationCases() []tenantValidationCase {
	return []tenantValidationCase{
		{
			name:    "foreign RP ID",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        enabled: false\n      webauthn:\n        rp_id: b.test\n",
			want:    "neither a tenant domain nor a parent domain",
		},
		{
			name:    "RP ID without origin",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        enabled: false\n      webauthn:\n        rp_id: a.test\n",
			want:    "rp_origins is required",
		},
		{
			name: "RP origin outside the RP ID",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        enabled: false\n" +
				"      webauthn:\n        rp_id: a.test\n        rp_origins: [https://b.test]\n",
			want: "is not on the relying-party domain",
		},
		{
			name: "related origin with path",
			tenants: "tenants:\n  acme:\n    domains: [login.acme.test]\n    identity:\n      oidc:\n        issuer: https://login.acme.test\n" +
				"      webauthn:\n        related_origins: [https://acme.example/login]\n",
			want: "must be an origin without path",
		},
		{
			name: "related origin without relying party",
			tenants: "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        enabled: false\n" +
				"      webauthn:\n        related_origins: [https://acme.example]\n",
			want: "requires a relying party",
		},
		{
			name: "related origin with trailing slash",
			tenants: "tenants:\n  acme:\n    domains: [login.acme.test]\n    identity:\n      oidc:\n        issuer: https://login.acme.test\n" +
				"      webauthn:\n        related_origins: [https://acme.example/]\n",
			want: "must be an origin without path",
		},
		{
			name: "related origin on another tenant",
			tenants: "tenants:\n  acme:\n    domains: [login.acme.test]\n    identity:\n      oidc:\n        issuer: https://login.acme.test\n" +
				"      webauthn:\n        related_origins: [https://login.beta.test]\n" +
				"  beta:\n    domains: [login.beta.test]\n    identity:\n      oidc:\n        issuer: https://login.beta.test\n",
			want: "belongs to tenant \"beta\"",
		},
		{
			name: "rp origin on another tenant",
			tenants: "tenants:\n  acme:\n    domains: [a.corp.test]\n    identity:\n      oidc:\n        issuer: https://a.corp.test\n" +
				"      webauthn:\n        rp_id: corp.test\n        rp_origins: [https://a.corp.test, https://b.corp.test]\n" +
				"  beta:\n    domains: [b.corp.test]\n    identity:\n      oidc:\n        issuer: https://b.corp.test\n",
			want: "belongs to tenant \"beta\"",
		},
		{
			name: "related origin listed twice",
			tenants: "tenants:\n  acme:\n    domains: [login.acme.test]\n    identity:\n      oidc:\n        issuer: https://login.acme.test\n" +
				"      webauthn:\n        related_origins: [https://acme.example, https://acme.example]\n",
			want: "is listed twice",
		},
	}
}

func TestTenantValidationErrors(t *testing.T) {
	for _, test := range append(tenantValidationCases(), tenantWebAuthnValidationCases()...) {
		t.Run(test.name, func(t *testing.T) {
			_, err := handleFileFromContent(t, tenancyBaseConfig(t)+test.tenants)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("HandleFile() error = %v, want it to contain %q", err, test.want)
			}
		})
	}
}

func TestNormalizeTenantHost(t *testing.T) {
	tests := map[string]string{
		"Login.Example.Test":      "login.example.test",
		"login.example.test:8443": "login.example.test",
		"login.example.test.":     "login.example.test",
		"[2001:db8::1]:443":       "2001:db8::1",
		"":                        "",
	}

	for input, want := range tests {
		assertEqual(t, "NormalizeTenantHost("+input+")", NormalizeTenantHost(input), want)
	}
}

// backendNames renders a backend order as a comma-separated list of backend types.
func backendNames(backends []*Backend) string {
	names := make([]string, 0, len(backends))
	for _, backend := range backends {
		names = append(names, backend.String())
	}

	return strings.Join(names, ",")
}

// assertEqual fails the test when got differs from want.
func assertEqual(t *testing.T, what string, got string, want string) {
	t.Helper()

	if got != want {
		t.Fatalf("%s = %q, want %q", what, got, want)
	}
}

// TestTenantWebAuthnOverrideMergesWithGlobal reproduces the startup failure of a relying party without origins: an
// override that only sets rp_id must inherit the issuer origin and the global authenticator settings.
func TestTenantWebAuthnOverrideMergesWithGlobal(t *testing.T) {
	content := tenancyConfigWithGlobal(t,
		"  mfa:\n    webauthn:\n      user_verification: required\n", false) +
		"tenants:\n  acme:\n    domains: [login.acme.test]\n    identity:\n      oidc:\n        issuer: https://login.acme.test\n" +
		"      webauthn:\n        rp_id: acme.test\n"

	cfg := loadFileSettingsFromContent(t, content)
	tenant, _ := TenantsOf(cfg).Lookup("acme")
	webAuthn := tenant.IDP().WebAuthn

	assertEqual(t, "RP ID", webAuthn.RPID, "acme.test")
	assertEqual(t, "RP origins", strings.Join(webAuthn.RPOrigins, ","), "https://login.acme.test")
	assertEqual(t, "RP display name", webAuthn.RPDisplayName, "Nauthilus")
	assertEqual(t, "user verification", webAuthn.UserVerification, "required")
}

// TestTenantRelatedOriginsAreOwnAndAccepted pins that a tenant never inherits the related origins of the global
// section and that its relying party accepts its own related origins next to its rp_origins.
func TestTenantRelatedOriginsAreOwnAndAccepted(t *testing.T) {
	content := tenancyConfigWithGlobal(t,
		"  mfa:\n    webauthn:\n      related_origins: [https://global.example]\n", false) +
		"tenants:\n  acme:\n    domains: [login.acme.test]\n    identity:\n      oidc:\n        issuer: https://login.acme.test\n" +
		"  beta:\n    domains: [login.beta.test]\n    identity:\n      oidc:\n        issuer: https://login.beta.test\n" +
		"      webauthn:\n        related_origins: [https://beta.example, https://login.beta.test]\n"

	cfg := loadFileSettingsFromContent(t, content)
	acme, _ := TenantsOf(cfg).Lookup("acme")
	beta, _ := TenantsOf(cfg).Lookup("beta")

	assertEqual(t, "global related origins", strings.Join(cfg.GetIDP().WebAuthn.RelatedOrigins, ","), "https://global.example")
	assertEqual(t, "inherited related origins", strings.Join(acme.IDP().WebAuthn.RelatedOrigins, ","), "")

	betaWebAuthn := beta.IDP().WebAuthn
	assertEqual(t, "accepted origins", strings.Join(betaWebAuthn.AcceptedOrigins(), ","), "https://login.beta.test,https://beta.example")
}

// TestTenantWithoutIdentityHasNoRelyingParty pins that a tenant without OIDC and without a WebAuthn block gets no
// relying party instead of an incomplete one.
func TestTenantWithoutIdentityHasNoRelyingParty(t *testing.T) {
	cfg := loadFileSettingsFromContent(t, tenancyBaseConfig(t)+
		"tenants:\n  acme:\n    domains: [login.acme.test]\n    identity:\n      oidc:\n        enabled: false\n")

	tenant, _ := TenantsOf(cfg).Lookup("acme")
	if webAuthn := tenant.IDP().WebAuthn; webAuthn.RPID != "" || len(webAuthn.RPOrigins) != 0 {
		t.Fatalf("WebAuthn = %+v, want no relying party", webAuthn)
	}
}

func TestGlobalRelatedOriginsAreValidated(t *testing.T) {
	content := tenancyConfigWithGlobal(t,
		"  mfa:\n    webauthn:\n      related_origins: [ftp://global.example]\n", false)

	_, err := handleFileFromContent(t, content)
	if err == nil || !strings.Contains(err.Error(), globalWebAuthnRelatedOriginsPath) {
		t.Fatalf("HandleFile() error = %v, want a problem at %s", err, globalWebAuthnRelatedOriginsPath)
	}
}

// TestGlobalRelatedOriginsStayOffTenantDomains rejects a related origin of the default tenant on a named tenant's
// domain, which would let that tenant's pages use the default relying party.
func TestGlobalRelatedOriginsStayOffTenantDomains(t *testing.T) {
	content := tenancyConfigWithGlobal(t,
		"  mfa:\n    webauthn:\n      related_origins: [https://login.acme.test]\n", false) +
		"tenants:\n  acme:\n    domains: [login.acme.test]\n    identity:\n      oidc:\n        issuer: https://login.acme.test\n"

	_, err := handleFileFromContent(t, content)
	if err == nil || !strings.Contains(err.Error(), "is the host of the global WebAuthn related_origins") {
		t.Fatalf("HandleFile() error = %v, want the related origin to be refused", err)
	}
}

// TestStrictHostsKeepTheDefaultTenantHosts keeps the hosts of the default tenant, the global issuer host and the
// global WebAuthn origins, served under strict hosts; only hosts that neither a named tenant nor the default tenant
// claims are misdirected.
func TestStrictHostsKeepTheDefaultTenantHosts(t *testing.T) {
	content := tenancyConfigWithGlobal(t,
		"  mfa:\n    webauthn:\n      rp_id: default.test\n      rp_origins: [https://portal.default.test]\n"+
			"      related_origins: [https://login.default-group.test]\n", false) +
		"tenancy:\n  strict_hosts: true\n" + acmeTenantConfig

	tenants := TenantsOf(loadFileSettingsFromContent(t, content))

	tests := []struct {
		host string
		want bool
	}{
		{host: "LOGIN.default.test:443", want: true},
		{host: "portal.default.test", want: true},
		{host: "login.default-group.test", want: true},
		{host: "default.test", want: true},
		{host: "unowned.test", want: false},
		{host: "", want: false},
	}

	for _, test := range tests {
		if got := tenants.ServesDefaultTenant(test.host); got != test.want {
			t.Fatalf("ServesDefaultTenant(%q) = %v, want %v", test.host, got, test.want)
		}
	}
}

// TestLenientHostsServeEveryUnownedHostAsDefault keeps the fallback to the default tenant without strict hosts.
func TestLenientHostsServeEveryUnownedHostAsDefault(t *testing.T) {
	tenants := TenantsOf(loadFileSettingsFromContent(t, tenancyBaseConfig(t)+acmeTenantConfig))

	if !tenants.ServesDefaultTenant("unowned.test") {
		t.Fatal("ServesDefaultTenant(unowned.test) = false, want true without strict hosts")
	}
}

// TestStrictHostsIgnoreTheBuiltInWebAuthnFallback keeps localhost out of the default hosts when the global WebAuthn
// origins only carry their built-in fallback, so strict hosts refuse it like any other unclaimed host.
func TestStrictHostsIgnoreTheBuiltInWebAuthnFallback(t *testing.T) {
	tenants := TenantsOf(loadFileSettingsFromContent(t, tenancyBaseConfig(t)+"tenancy:\n  strict_hosts: true\n"+acmeTenantConfig))

	if tenants.ServesDefaultTenant("localhost") {
		t.Fatal("ServesDefaultTenant(localhost) = true, want false for the built-in WebAuthn fallback origin")
	}

	if !tenants.ServesDefaultTenant("login.default.test") {
		t.Fatal("ServesDefaultTenant(login.default.test) = false, want true for the global issuer host")
	}
}

// TestStrictHostsServeASAMLOnlyDefaultTenant keeps the host of the global SAML entity ID served when the default
// tenant has no OIDC issuer.
func TestStrictHostsServeASAMLOnlyDefaultTenant(t *testing.T) {
	certFile, keyFile := writeTenancySAMLKeyPair(t)
	content := tenancyConfigWithGlobal(t, "  saml:\n    enabled: true\n"+
		"    entity_id: https://sso.default.test/saml/metadata\n    cert_file: "+certFile+"\n    key_file: "+keyFile+"\n", true) + "tenancy:\n  strict_hosts: true\n" + acmeTenantConfig

	tenants := TenantsOf(loadFileSettingsFromContent(t, content))

	if !tenants.ServesDefaultTenant("sso.default.test") {
		t.Fatal("ServesDefaultTenant(sso.default.test) = false, want true for the global SAML entity host")
	}

	if tenants.ServesDefaultTenant("login.default.test") {
		t.Fatal("ServesDefaultTenant(login.default.test) = true, want false while global OIDC is disabled")
	}
}

// writeTenancySAMLKeyPair writes a self-signed SAML certificate and its key to temporary files and returns their paths.
func writeTenancySAMLKeyPair(t *testing.T) (string, string) {
	t.Helper()

	certPEM, keyPEM := testCertificateAndKeyPEM(t)
	dir := t.TempDir()
	certFile := filepath.Join(dir, "saml.crt")
	keyFile := filepath.Join(dir, "saml.key")

	for path, content := range map[string]string{certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	return certFile, keyFile
}
