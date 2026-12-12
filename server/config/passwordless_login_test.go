// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"strconv"
	"testing"
)

// passwordlessLoginKey is the configuration key of the passwordless-login setting in every section.
const passwordlessLoginKey = "passwordless_login"

// TestPasswordlessLoginGlobalDefaultAndTenantOverride pins that passwordless login is off by default, that the
// global identity.mfa.webauthn setting reaches tenants, and that a tenant override replaces it.
func TestPasswordlessLoginGlobalDefaultAndTenantOverride(t *testing.T) {
	tenants := "tenants:\n" +
		"  inherit:\n    domains: [login.inherit.test]\n    identity:\n      oidc:\n        issuer: https://login.inherit.test\n" +
		"  disable:\n    domains: [login.disable.test]\n    identity:\n      oidc:\n        issuer: https://login.disable.test\n" +
		"      webauthn:\n        passwordless_login: false\n" +
		"  enable:\n    domains: [login.enable.test]\n    identity:\n      oidc:\n        issuer: https://login.enable.test\n" +
		"      webauthn:\n        passwordless_login: true\n"

	unset := loadFileSettingsFromContent(t, tenancyConfigWithGlobal(t, "", false)+tenants)
	if unset.GetIDP().WebAuthn.GetPasswordlessLogin() {
		t.Fatal("passwordless login is enabled without configuration, want opt-in")
	}

	enable, _ := TenantsOf(unset).Lookup("enable")
	assertEqual(t, "tenant opt-in", strconv.FormatBool(enable.IDP().WebAuthn.GetPasswordlessLogin()), "true")

	cfg := loadFileSettingsFromContent(t, tenancyConfigWithGlobal(t,
		"  mfa:\n    webauthn:\n      passwordless_login: true\n", false)+tenants)

	inherit, _ := TenantsOf(cfg).Lookup("inherit")
	disable, _ := TenantsOf(cfg).Lookup("disable")

	assertEqual(t, "global", strconv.FormatBool(cfg.GetIDP().WebAuthn.GetPasswordlessLogin()), "true")
	assertEqual(t, "inherited", strconv.FormatBool(inherit.IDP().WebAuthn.GetPasswordlessLogin()), "true")
	assertEqual(t, "tenant override", strconv.FormatBool(disable.IDP().WebAuthn.GetPasswordlessLogin()), "false")
}

// TestPasswordlessLoginPeerSettingInheritsDefault pins that an unset client, service provider or registration
// profile setting inherits the effective default, while an explicit value wins in both directions.
func TestPasswordlessLoginPeerSettingInheritsDefault(t *testing.T) {
	enabled, disabled := true, false

	cases := []struct {
		setting      *bool
		name         string
		defaultValue bool
		want         bool
	}{
		{name: "unset inherits off", setting: nil, defaultValue: false, want: false},
		{name: "unset inherits on", setting: nil, defaultValue: true, want: true},
		{name: "explicit on wins", setting: &enabled, defaultValue: false, want: true},
		{name: "explicit off wins", setting: &disabled, defaultValue: true, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &OIDCClient{PasswordlessLogin: tc.setting}
			serviceProvider := &SAML2ServiceProvider{PasswordlessLogin: tc.setting}
			registration := OIDCDynamicClientRegistrationConfig{PasswordlessLogin: tc.setting}

			if got := client.GetPasswordlessLogin(tc.defaultValue); got != tc.want {
				t.Errorf("OIDC client = %v, want %v", got, tc.want)
			}

			if got := serviceProvider.GetPasswordlessLogin(tc.defaultValue); got != tc.want {
				t.Errorf("SAML service provider = %v, want %v", got, tc.want)
			}

			if got := registration.GetPasswordlessLogin(tc.defaultValue); got != tc.want {
				t.Errorf("registration profile = %v, want %v", got, tc.want)
			}
		})
	}

	var nilClient *OIDCClient

	var nilServiceProvider *SAML2ServiceProvider

	if nilClient.GetPasswordlessLogin(true) || nilServiceProvider.GetPasswordlessLogin(true) {
		t.Fatal("a missing peer enables passwordless login, want off")
	}
}

// TestPasswordlessLoginIsAKnownKeyInEverySection pins that the strict unknown-key check accepts passwordless_login
// globally, per tenant, per OIDC client, per SAML service provider and per registration profile.
func TestPasswordlessLoginIsAKnownKeyInEverySection(t *testing.T) {
	setting := map[string]any{passwordlessLoginKey: true}
	settings := map[string]any{
		"identity": map[string]any{
			"mfa": map[string]any{"webauthn": setting},
			"oidc": map[string]any{
				"clients":                     []any{map[string]any{"client_id": "app", passwordlessLoginKey: true}},
				"dynamic_client_registration": setting,
			},
			"saml": map[string]any{
				"service_providers": []any{map[string]any{"entity_id": "https://sp.test", passwordlessLoginKey: false}},
			},
		},
		"tenants": map[string]any{
			"acme": map[string]any{"identity": map[string]any{"webauthn": setting}},
		},
	}

	unknown, err := unknownConfigParameters(settings)
	if err != nil || len(unknown) != 0 {
		t.Fatalf("unknownConfigParameters() = %v, %v; want passwordless_login known everywhere", unknown, err)
	}
}

// TestPasswordlessLoginDefaultIsDumped pins the documented opt-in default in the canonical configuration dump.
func TestPasswordlessLoginDefaultIsDumped(t *testing.T) {
	provider, ok := configDumpIdentityDefaults()["identity.mfa.webauthn."+passwordlessLoginKey]
	if !ok || provider() != false {
		t.Fatal("configuration dump misses identity.mfa.webauthn.passwordless_login = false")
	}
}
