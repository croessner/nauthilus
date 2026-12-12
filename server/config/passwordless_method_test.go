// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

// TestPasswordlessMFAMethodLevelAndPolicy pins the built-in level of the passwordless assurance method and that MFA
// policies may name it.
func TestPasswordlessMFAMethodLevelAndPolicy(t *testing.T) {
	levels := DefaultMFAPolicyLevels()
	if levels[definitions.MFAMethodPasswordless] != 4 || levels[definitions.MFAMethodWebAuthn] != 3 {
		t.Fatalf("default levels = %v, want passwordless 4 above webauthn 3", levels)
	}

	if err := validateMFAPolicy("identity.mfa_policy", MFAPolicy{Levels: map[string]int{
		definitions.MFAMethodPasswordless: 3,
	}}); err != nil {
		t.Fatalf("validateMFAPolicy() error = %v, want passwordless accepted", err)
	}

	if err := ValidateRequiredMFALevel("required_mfa_level", 4, []string{definitions.MFAMethodWebAuthn}, levels); err == nil {
		t.Fatal("level 4 with only webauthn supported validated, want unsatisfiable")
	}

	if err := ValidateRequiredMFALevel("required_mfa_level", 4, []string{definitions.MFAMethodPasswordless}, levels); err != nil {
		t.Fatalf("level 4 with passwordless supported: %v", err)
	}
}

// TestPasswordlessSupportCoversWebAuthnEnrollment pins that require_mfa: [webauthn] fits a peer that only supports
// passwordless sign-in, because both use the same registered security key.
func TestPasswordlessSupportCoversWebAuthnEnrollment(t *testing.T) {
	cases := []struct {
		name      string
		required  []string
		supported []string
		want      bool
	}{
		{name: "webauthn under passwordless", required: []string{"webauthn"}, supported: []string{"passwordless"}, want: true},
		{name: "webauthn under webauthn", required: []string{"webauthn"}, supported: []string{"webauthn"}, want: true},
		{name: "totp under passwordless", required: []string{"totp"}, supported: []string{"passwordless"}, want: false},
		{name: "webauthn under totp", required: []string{"webauthn"}, supported: []string{"totp"}, want: false},
	}

	for _, tc := range cases {
		if got := validateRequiredWithinSupported(tc.required, tc.supported); got != tc.want {
			t.Errorf("%s: validateRequiredWithinSupported() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestPasswordlessMFAMethodConfigValidation pins that supported_mfa accepts passwordless while require_mfa keeps
// enrollment on the security key itself.
func TestPasswordlessMFAMethodConfigValidation(t *testing.T) {
	accepted := passwordlessClientConfig("        supported_mfa: [passwordless]\n" +
		"        require_mfa: [webauthn]\n        required_mfa_level: 4\n")
	if _, err := handleFileFromContent(t, tenancyConfigWithGlobal(t, "", false)+accepted); err != nil {
		t.Fatalf("supported_mfa: [passwordless] rejected: %v", err)
	}

	for _, settings := range []string{
		"        require_mfa: [passwordless]\n",
		"        supported_mfa: [recovery]\n",
		"        supported_mfa: [totp, totp]\n",
		"        require_mfa: [bogus]\n",
	} {
		if _, err := handleFileFromContent(t, tenancyConfigWithGlobal(t, "", false)+
			passwordlessClientConfig(settings)); err == nil {
			t.Errorf("global client with %q accepted, want rejected", settings)
		}
	}
}

// TestValidateMFAMethodLists pins the shared method-list rules of OIDC clients, SAML service providers and the DCR
// profile, including the path every problem names.
func TestValidateMFAMethodLists(t *testing.T) {
	cases := []struct {
		name      string
		required  []string
		supported []string
		wantPath  string
	}{
		{name: "passwordless support with security key enrollment", required: []string{"webauthn"},
			supported: []string{"passwordless"}},
		{name: "unknown supported", supported: []string{"recovery"}, wantPath: "sp.supported_mfa"},
		{name: "duplicate required", required: []string{"totp", "totp"}, wantPath: "sp.require_mfa"},
		{name: "passwordless required", required: []string{"passwordless"}, wantPath: "sp.require_mfa"},
		{name: "required outside supported", required: []string{"totp"}, supported: []string{"webauthn"},
			wantPath: "sp.require_mfa"},
	}

	for _, tc := range cases {
		err := validateMFAMethodLists("sp.", tc.required, tc.supported)
		if tc.wantPath == "" {
			if err != nil {
				t.Errorf("%s: error = %v, want none", tc.name, err)
			}

			continue
		}

		if err == nil || !strings.Contains(err.Error(), tc.wantPath) {
			t.Errorf("%s: error = %v, want a problem at %s", tc.name, err, tc.wantPath)
		}
	}
}

// TestMFAMethodSupported pins that a passwordless proof satisfies a webauthn-only peer, but not the reverse.
func TestMFAMethodSupported(t *testing.T) {
	if !MFAMethodSupported([]string{"webauthn"}, "passwordless") {
		t.Error("passwordless proof does not satisfy supported_mfa: [webauthn]")
	}

	if MFAMethodSupported([]string{"passwordless"}, "webauthn") {
		t.Error("security key without user verification satisfies supported_mfa: [passwordless]")
	}

	if MFAMethodSupported([]string{"totp"}, "passwordless") {
		t.Error("passwordless proof satisfies supported_mfa: [totp]")
	}
}

// passwordlessClientConfig returns one global OIDC client block with the given MFA settings, appended to the base
// configuration that ends inside the global oidc section.
func passwordlessClientConfig(mfaSettings string) string {
	return "    clients:\n      - name: app\n        client_id: app\n" +
		"        redirect_uris: [https://app.default.test/callback]\n" + mfaSettings
}
