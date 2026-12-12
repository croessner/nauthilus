// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	"github.com/stretchr/testify/assert"
)

const (
	passwordlessInheritingClient  = "passwordless-inheriting-client"
	passwordlessDisabledClient    = "passwordless-disabled-client"
	passwordlessEnabledClient     = "passwordless-enabled-client"
	passwordlessInheritingSP      = "https://sp.inherit.test"
	passwordlessDisabledSP        = "https://sp.disabled.test"
	passwordlessEnabledSP         = "https://sp.enabled.test"
	passwordlessUnknownPeer       = "unknown"
	passwordlessDynamicClientName = dcr.ClientIDPrefix + "passwordless-client"
)

// TestIsPasswordlessLoginEnabledResolvesPeerAndDefault pins how the OIDC client or SAML service provider of a login
// resolves passwordless login against the identity default.
func TestIsPasswordlessLoginEnabledResolvesPeerAndDefault(t *testing.T) {
	for _, globalDefault := range []bool{false, true} {
		idp := newPasswordlessLoginTestIDP(t, globalDefault)
		ctx := t.Context()

		assert.Equal(t, globalDefault, idp.IsPasswordlessLoginEnabled(ctx, passwordlessInheritingClient, ""))
		assert.True(t, idp.IsPasswordlessLoginEnabled(ctx, passwordlessEnabledClient, ""))
		assert.False(t, idp.IsPasswordlessLoginEnabled(ctx, passwordlessDisabledClient, ""))
		assert.Equal(t, globalDefault, idp.IsPasswordlessLoginEnabled(ctx, "", passwordlessInheritingSP))
		assert.False(t, idp.IsPasswordlessLoginEnabled(ctx, "", passwordlessDisabledSP))
		assert.True(t, idp.IsPasswordlessLoginEnabled(ctx, "", passwordlessEnabledSP))
		assert.False(t, idp.IsPasswordlessLoginEnabled(ctx, passwordlessUnknownPeer, ""))
		assert.False(t, idp.IsPasswordlessLoginEnabled(ctx, "", passwordlessUnknownPeer))
		assert.False(t, idp.IsPasswordlessLoginEnabled(ctx, "", ""))
	}
}

// TestIsPasswordlessLoginEnabledResolvesDynamicClientProfile pins that a dynamic client follows its registration
// profile through the authoritative client resolution: unset inherits the identity default, explicit wins.
func TestIsPasswordlessLoginEnabledResolvesDynamicClientProfile(t *testing.T) {
	disabled := false

	cases := []struct {
		profile *bool
		name    string
		want    bool
	}{
		{name: "unset profile inherits the default", profile: nil, want: true},
		{name: "explicit profile off beats the default", profile: &disabled, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
				Issuer: testIssuer,
				DynamicClientRegistration: config.OIDCDynamicClientRegistrationConfig{
					Enabled:           true,
					RequiredScopes:    []string{definitions.ScopeOpenID},
					PasswordlessLogin: tc.profile,
				},
			})
			idp.deps.Cfg.(*mockIdpConfig).webAuthn = passwordlessWebAuthnDefault(true)

			expectDynamicClientRecord(t, mock, passwordlessDynamicClientName, definitions.ScopeOpenID)

			assert.Equal(t, tc.want, idp.IsPasswordlessLoginEnabled(t.Context(), passwordlessDynamicClientName, ""))
			assert.NoError(t, mock.ExpectationsWereMet())
		})
	}
}

// newPasswordlessLoginTestIDP builds an identity provider with static peers covering unset, enabled and disabled
// passwordless-login settings.
func newPasswordlessLoginTestIDP(t *testing.T, globalDefault bool) *NauthilusIDP {
	t.Helper()

	enabled, disabled := true, false

	idp, _, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
		Clients: []config.OIDCClient{
			{ClientID: passwordlessInheritingClient},
			{ClientID: passwordlessEnabledClient, PasswordlessLogin: &enabled},
			{ClientID: passwordlessDisabledClient, PasswordlessLogin: &disabled},
		},
	})

	cfg := idp.deps.Cfg.(*mockIdpConfig)
	cfg.webAuthn = passwordlessWebAuthnDefault(globalDefault)
	cfg.saml = config.SAML2Config{ServiceProviders: []config.SAML2ServiceProvider{
		{EntityID: passwordlessInheritingSP},
		{EntityID: passwordlessDisabledSP, PasswordlessLogin: &disabled},
		{EntityID: passwordlessEnabledSP, PasswordlessLogin: &enabled},
	}}

	return idp
}

// passwordlessWebAuthnDefault returns WebAuthn settings with the given passwordless-login default.
func passwordlessWebAuthnDefault(enabled bool) config.WebAuthn {
	return config.WebAuthn{PasswordlessLogin: &enabled}
}
