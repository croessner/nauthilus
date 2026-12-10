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
	"strings"
	"testing"
)

// tenantHostOwnershipCase is one configuration of the default tenant and named tenants. An empty want expects the
// configuration to load; otherwise loading must fail with a problem that contains want.
type tenantHostOwnershipCase struct {
	name string
	// global holds identity settings inserted before the global oidc block.
	global      string
	tenants     string
	want        string
	disableOIDC bool
}

// namedTenantYAML renders one named tenant whose OIDC issuer is on its first domain; extra is appended below its
// identity block, so it may carry a webauthn block indented by six spaces.
func namedTenantYAML(name string, domains []string, extra string) string {
	return "  " + name + ":\n    domains: [" + strings.Join(domains, ", ") + "]\n    identity:\n" +
		"      oidc:\n        issuer: https://" + domains[0] + "\n" + extra
}

// globalSAMLYAML renders a global SAML block with a fresh key pair.
func globalSAMLYAML(t *testing.T, entityID string, enabled bool) string {
	t.Helper()

	certFile, keyFile := writeTenancySAMLKeyPair(t)
	state := "true"

	if !enabled {
		state = "false"
	}

	return "  saml:\n    enabled: " + state + "\n    entity_id: " + entityID + "\n    cert_file: " + certFile +
		"\n    key_file: " + keyFile + "\n"
}

// runTenantHostOwnershipCases loads every case and checks that it loads or fails with the wanted problem.
func runTenantHostOwnershipCases(t *testing.T, cases []tenantHostOwnershipCase) {
	t.Helper()

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			content := tenancyConfigWithGlobal(t, test.global, test.disableOIDC) + "tenants:\n" + test.tenants

			_, err := handleFileFromContent(t, content)

			switch {
			case test.want == "" && err != nil:
				t.Fatalf("HandleFile() error = %v, want the configuration to load", err)
			case test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)):
				t.Fatalf("HandleFile() error = %v, want it to contain %q", err, test.want)
			}
		})
	}
}

// defaultHostClaimRejections lists named tenant domains on hosts of the default tenant.
func defaultHostClaimRejections(t *testing.T, samlEntity string) []tenantHostOwnershipCase {
	t.Helper()

	return []tenantHostOwnershipCase{
		{
			name:        "global SAML entity host",
			global:      globalSAMLYAML(t, samlEntity, true),
			disableOIDC: true,
			tenants:     namedTenantYAML("acme", []string{"login.acme.test", "sso.default.test"}, ""),
			want:        "\"sso.default.test\" is the host of the global SAML entity ID",
		},
		{
			name:    "global SAML entity host next to the global issuer",
			global:  globalSAMLYAML(t, samlEntity, true),
			tenants: namedTenantYAML("acme", []string{"sso.default.test"}, ""),
			want:    "is the host of the global SAML entity ID",
		},
		{
			name:    "global WebAuthn rp_id with related origins",
			global:  "  mfa:\n    webauthn:\n      rp_id: default.test\n      rp_origins: [https://login.default.test]\n      related_origins: [https://login.default-group.test]\n",
			tenants: namedTenantYAML("acme", []string{"default.test"}, ""),
			want:    "is the host of the global WebAuthn rp_id",
		},
		{
			name:    "global issuer host that is also a global rp origin",
			global:  "  mfa:\n    webauthn:\n      rp_id: default.test\n      rp_origins: [https://login.default.test]\n",
			tenants: namedTenantYAML("acme", []string{"login.acme.test", "login.default.test"}, ""),
			want:    "\"login.default.test\" is the host of the global OIDC issuer",
		},
		{
			name:        "global WebAuthn rp_id derived from a disabled issuer",
			global:      "  mfa:\n    webauthn:\n      related_origins: [https://login.default-group.test]\n",
			disableOIDC: true,
			tenants:     namedTenantYAML("acme", []string{"login.default.test"}, ""),
			want:        "is the host of the global WebAuthn rp_id (the OIDC issuer host while rp_id is unset)",
		},
		{
			name:    "global rp origin",
			global:  "  mfa:\n    webauthn:\n      rp_id: default.test\n      rp_origins: [https://login.default.test, https://acme.default.test]\n",
			tenants: namedTenantYAML("acme", []string{"acme.default.test"}, ""),
			want:    "\"acme.default.test\" is the host of the global WebAuthn rp_origins",
		},
	}
}

// defaultHostClaimAcceptances lists named tenant domains on hosts that disabled protocols, SAML entity IDs without a
// URL host or a shared WebAuthn rp_id without related origins leave unclaimed.
func defaultHostClaimAcceptances(t *testing.T, samlEntity string) []tenantHostOwnershipCase {
	t.Helper()

	return []tenantHostOwnershipCase{
		{
			name:        "disabled global SAML",
			global:      globalSAMLYAML(t, samlEntity, false),
			disableOIDC: true,
			tenants:     namedTenantYAML("acme", []string{"sso.default.test"}, ""),
		},
		{
			name:        "global SAML entity ID without URL host",
			global:      globalSAMLYAML(t, "urn:sso.default.test", true),
			disableOIDC: true,
			tenants:     namedTenantYAML("acme", []string{"sso.default.test"}, ""),
		},
		{
			name:        "disabled global OIDC issuer",
			disableOIDC: true,
			tenants:     namedTenantYAML("acme", []string{"login.default.test"}, ""),
		},
		{
			name:    "shared parent rp_id without related origins",
			global:  "  mfa:\n    webauthn:\n      rp_id: default.test\n      rp_origins: [https://login.default.test]\n",
			tenants: namedTenantYAML("acme", []string{"default.test"}, ""),
		},
	}
}

// TestTenantDomainsStayOffDefaultHosts rejects a named tenant domain on any host the default tenant serves its IdP on,
// because Host dispatch would hand that host to the named tenant. Hosts of disabled protocols, SAML entity IDs without
// a URL host and a shared WebAuthn rp_id without related origins claim no host.
func TestTenantDomainsStayOffDefaultHosts(t *testing.T) {
	samlEntity := "https://sso.default.test/saml/metadata"

	runTenantHostOwnershipCases(t, append(defaultHostClaimRejections(t, samlEntity), defaultHostClaimAcceptances(t, samlEntity)...))
}

// TestWebAuthnOriginsStayOnTheirOwnTenantHosts checks rp_origins and related_origins of named tenants against the
// hosts of the default tenant and of other named tenants: an origin on a host that Host dispatch assigns to another
// tenant is refused, a shared parent rp_id and hosts that no tenant claims are not. The opposite direction, a global
// origin on a named domain, is a named domain on a default host, see TestTenantDomainsStayOffDefaultHosts.
func TestWebAuthnOriginsStayOnTheirOwnTenantHosts(t *testing.T) {
	sharedRPID := "      webauthn:\n        rp_id: default.test\n        rp_origins: [https://acme.default.test%s]\n"

	runTenantHostOwnershipCases(t, []tenantHostOwnershipCase{
		{
			name:    "named rp origin on the global issuer host",
			tenants: namedTenantYAML("acme", []string{"acme.default.test"}, strings.Replace(sharedRPID, "%s", ", https://login.default.test", 1)),
			want:    "belongs to tenant \"default\"",
		},
		{
			name:    "named related origin on the global issuer host",
			tenants: namedTenantYAML("acme", []string{"login.acme.test"}, "      webauthn:\n        related_origins: [https://login.default.test]\n"),
			want:    "belongs to tenant \"default\"",
		},
		{
			name:    "named related origin on a global related origin",
			global:  "  mfa:\n    webauthn:\n      related_origins: [https://portal.default-group.test]\n",
			tenants: namedTenantYAML("acme", []string{"login.acme.test"}, "      webauthn:\n        related_origins: [https://portal.default-group.test]\n"),
			want:    "belongs to tenant \"default\"",
		},
		{
			name:    "shared parent rp_id",
			global:  "  mfa:\n    webauthn:\n      rp_id: default.test\n      rp_origins: [https://login.default.test]\n",
			tenants: namedTenantYAML("acme", []string{"acme.default.test"}, strings.Replace(sharedRPID, "%s", "", 1)),
		},
		{
			name:        "named rp origin on a disabled global issuer host",
			disableOIDC: true,
			tenants:     namedTenantYAML("acme", []string{"acme.default.test"}, strings.Replace(sharedRPID, "%s", ", https://login.default.test", 1)),
		},
		{
			name:    "named related origin on a host no tenant claims",
			tenants: namedTenantYAML("acme", []string{"login.acme.test"}, "      webauthn:\n        related_origins: [https://acme.example]\n"),
		},
		{
			name: "named tenants sharing a related origin on a host no tenant claims",
			tenants: namedTenantYAML("acme", []string{"login.acme.test"}, "      webauthn:\n        related_origins: [https://portal.partner.test]\n") +
				namedTenantYAML("beta", []string{"login.beta.test"}, "      webauthn:\n        related_origins: [https://portal.partner.test]\n"),
		},
	})
}

// TestStrictHostsWithoutNamedTenants keeps an explicit strict_hosts in force when the default tenant is the only
// tenant, which also covers removing the last named tenant, and keeps every host served without it.
func TestStrictHostsWithoutNamedTenants(t *testing.T) {
	tests := []struct {
		name     string
		strict   string
		host     string
		serves   bool
		dispatch bool
	}{
		{name: "strict default host", strict: "true", host: "LOGIN.default.test:443", serves: true, dispatch: true},
		{name: "strict unknown host", strict: "true", host: "unowned.test", serves: false, dispatch: true},
		{name: "lenient unknown host", strict: "false", host: "unowned.test", serves: true, dispatch: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tenants := TenantsOf(loadFileSettingsFromContent(t, tenancyBaseConfig(t)+"tenancy:\n  strict_hosts: "+test.strict+"\n"))

			if got := tenants.ServesDefaultTenant(test.host); got != test.serves {
				t.Fatalf("ServesDefaultTenant(%q) = %v, want %v", test.host, got, test.serves)
			}

			if got := tenants.DispatchesHosts(); got != test.dispatch {
				t.Fatalf("DispatchesHosts() = %v, want %v", got, test.dispatch)
			}

			if tenants.Len() != 0 {
				t.Fatalf("Len() = %d, want no named tenants", tenants.Len())
			}
		})
	}
}

// TestStrictHostsUseTheResolvedRelyingPartyID counts the relying-party ID that the relying party uses as a default
// host with related origins: the issuer host instead of the built-in localhost fallback, even while OIDC is disabled.
func TestStrictHostsUseTheResolvedRelyingPartyID(t *testing.T) {
	content := tenancyConfigWithGlobal(t, "  mfa:\n    webauthn:\n      related_origins: [https://login.default-group.test]\n", true) +
		"tenancy:\n  strict_hosts: true\n"
	tenants := TenantsOf(loadFileSettingsFromContent(t, content))

	for host, want := range map[string]bool{"login.default.test": true, "login.default-group.test": true, "localhost": false} {
		if got := tenants.ServesDefaultTenant(host); got != want {
			t.Fatalf("ServesDefaultTenant(%q) = %v, want %v", host, got, want)
		}
	}
}

// TestIDPSectionWebAuthnRPID pins the relying-party ID resolution that config validation and the relying party share.
func TestIDPSectionWebAuthnRPID(t *testing.T) {
	tests := []struct {
		name   string
		rpID   string
		issuer string
		want   string
	}{
		{name: "configured", rpID: "example.test", issuer: "https://login.example.test", want: "example.test"},
		{name: "fallback from issuer", rpID: defaultWebAuthnRPID, issuer: "https://login.example.test:8443/realm", want: "login.example.test"},
		{name: "unset from issuer", issuer: "https://login.example.test", want: "login.example.test"},
		{name: "fallback without issuer", rpID: defaultWebAuthnRPID, want: defaultWebAuthnRPID},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			identity := &IDPSection{WebAuthn: WebAuthn{RPID: test.rpID}, OIDC: OIDCConfig{Issuer: test.issuer}}
			assertEqual(t, "WebAuthnRPID()", identity.WebAuthnRPID(), test.want)
		})
	}

	assertEqual(t, "nil section", (*IDPSection)(nil).WebAuthnRPID(), "")
}

// TestStrictHostsLeavingTheIDPWithoutHost reports strict hosts that leave no host for the IdP routes: no named tenant
// and no default host. Named tenants or any default host give the IdP routes a host.
func TestStrictHostsLeavingTheIDPWithoutHost(t *testing.T) {
	tests := []struct {
		name        string
		extra       string
		disableOIDC bool
		want        bool
	}{
		{name: "strict without any host", extra: "tenancy:\n  strict_hosts: true\n", disableOIDC: true, want: true},
		{name: "strict with the global issuer", extra: "tenancy:\n  strict_hosts: true\n"},
		{name: "strict with a named tenant", extra: "tenancy:\n  strict_hosts: true\n" + acmeTenantConfig, disableOIDC: true},
		{name: "lenient without any host", disableOIDC: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tenants := TenantsOf(loadFileSettingsFromContent(t, tenancyConfigWithGlobal(t, "", test.disableOIDC)+test.extra))

			if got := tenants.LeavesIDPWithoutHost(); got != test.want {
				t.Fatalf("LeavesIDPWithoutHost() = %v, want %v", got, test.want)
			}
		})
	}
}
