// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"errors"
	"net/http"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

// passkeyIdentityRoute is the browser route that starts a passwordless login.
const passkeyIdentityRoute = "/login/passwordless"

// TestNauthilusIDPPasskeyIdentityUsesItsOwnLookupEntry pins that a passwordless login resolves its account through
// the dedicated lookup entry, without a password, bound to exactly one protocol peer.
func TestNauthilusIDPPasskeyIdentityUsesItsOwnLookupEntry(t *testing.T) {
	cases := []struct {
		name         string
		oidcClientID string
		samlEntityID string
		protocol     string
		request      core.IDPRequestContext
	}{
		{
			name: "OIDC client", oidcClientID: applicationBoundaryClientID, protocol: definitions.ProtoOIDC,
			request: core.IDPRequestContext{GrantType: definitions.OIDCFlowAuthorizationCode},
		},
		{name: "SAML service provider", samlEntityID: applicationBoundarySAMLEntityID, protocol: definitions.ProtoSAML},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref := applicationBoundaryBackendRef("target")
			application := &recordingIDPAuthApplication{lookupResults: []applicationBoundaryResult{{
				outcome: applicationBoundarySuccessOutcome("alice", "uid-1", "Alice", tc.protocol, ref),
			}}}
			idp, cfg := newApplicationBoundaryIDP(t, application, false)
			enablePasskeyLoginForBoundaryPeers(cfg)

			ctx := newApplicationBoundaryContext(t, http.MethodPost, passkeyIdentityRoute)

			result, err := idp.LookupPasskeyIdentity(ctx, "alice", tc.oidcClientID, tc.samlEntityID, tc.request)
			if err != nil {
				t.Fatalf("LookupPasskeyIdentity() error = %v", err)
			}

			assertIDPApplicationCalls(t, application, 0, 1)

			input := application.lookupInputs[0]
			assertIDPApplicationRouting(t, input, expectedIDPApplicationInput{
				transport:  applicationBoundaryTransport(http.MethodPost, passkeyIdentityRoute),
				entryPoint: core.AuthnEntryIDPPasskeyIdentity, protocol: tc.protocol,
				oidcClientID: tc.oidcClientID, samlEntityID: tc.samlEntityID,
			})
			assertIDPApplicationCredentials(t, input, expectedIDPApplicationInput{username: "alice"})
			assertNoBrowserAggregateInApplicationInput(t, input)

			if result.User == nil || result.User.Name != "alice" || result.MFAUser != result.User ||
				result.MFABackendRef != result.BackendRef || result.DelayedResponse {
				t.Fatalf("passkey identity = %#v", result)
			}
		})
	}
}

// TestNauthilusIDPPasskeyIdentityRefusesWithoutLookup pins the requests that never reach the identity lookup: a
// peer without passwordless login, an unknown peer, no or two protocol peers, and a master-user login name.
func TestNauthilusIDPPasskeyIdentityRefusesWithoutLookup(t *testing.T) {
	for _, tc := range passkeyIdentityRefusalCases() {
		t.Run(tc.name, func(t *testing.T) {
			application := &recordingIDPAuthApplication{}
			idp, cfg := newApplicationBoundaryIDP(t, application, true)

			if tc.configure != nil {
				tc.configure(cfg)
			}

			username := tc.username
			if username == "" {
				username = "alice"
			}

			ctx := newApplicationBoundaryContext(t, http.MethodPost, passkeyIdentityRoute)

			_, err := idp.LookupPasskeyIdentity(ctx, username, tc.oidcClientID, tc.samlEntityID, core.IDPRequestContext{
				GrantType: definitions.OIDCFlowAuthorizationCode,
			})
			if !errors.Is(err, ErrPasskeyIdentityUnavailable) {
				t.Fatalf("LookupPasskeyIdentity() error = %v, want %v", err, ErrPasskeyIdentityUnavailable)
			}

			assertIDPApplicationCalls(t, application, 0, 0)
		})
	}
}

// passkeyIdentityRefusalCase is one passwordless lookup that must be refused before the backend.
type passkeyIdentityRefusalCase struct {
	configure    func(*config.FileSettings)
	name         string
	username     string
	oidcClientID string
	samlEntityID string
}

// passkeyIdentityRefusalCases lists the refused passwordless lookups on the application boundary fixture.
func passkeyIdentityRefusalCases() []passkeyIdentityRefusalCase {
	disabled := false

	return []passkeyIdentityRefusalCase{
		{name: "global default off", oidcClientID: applicationBoundaryClientID},
		{
			name: "client opts out of global on", oidcClientID: applicationBoundaryClientID,
			configure: func(cfg *config.FileSettings) {
				enablePasskeyLoginForBoundaryPeers(cfg)
				cfg.IDP.OIDC.Clients[0].PasswordlessLogin = &disabled
			},
		},
		{
			name: "service provider opts out of global on", samlEntityID: applicationBoundarySAMLEntityID,
			configure: func(cfg *config.FileSettings) {
				enablePasskeyLoginForBoundaryPeers(cfg)
				cfg.IDP.SAML2.ServiceProviders[0].PasswordlessLogin = &disabled
			},
		},
		{name: "unknown client", oidcClientID: "unknown-client", configure: enablePasskeyLoginForBoundaryPeers},
		{
			name: "unknown service provider", samlEntityID: "https://unknown.example.test/metadata",
			configure: enablePasskeyLoginForBoundaryPeers,
		},
		{name: "no protocol peer", configure: enablePasskeyLoginForBoundaryPeers},
		{
			name: "both protocol peers", oidcClientID: applicationBoundaryClientID,
			samlEntityID: applicationBoundarySAMLEntityID, configure: enablePasskeyLoginForBoundaryPeers,
		},
		{
			name: "master user login", username: "alice*admin", oidcClientID: applicationBoundaryClientID,
			configure: enablePasskeyLoginForBoundaryPeers,
		},
	}
}

// TestNauthilusIDPPasskeyIdentityLooksUpLiteralNamesAndKeepsFailures pins that a master-user separator is an ordinary
// character while master users are disabled, and that a failed lookup keeps its own error instead of the sentinel.
func TestNauthilusIDPPasskeyIdentityLooksUpLiteralNamesAndKeepsFailures(t *testing.T) {
	application := &recordingIDPAuthApplication{lookupResults: []applicationBoundaryResult{{
		outcome: &core.AuthOutcome{Decision: core.AuthDecisionFail, Error: "unknown account"},
	}}}
	idp, cfg := newApplicationBoundaryIDP(t, application, false)
	enablePasskeyLoginForBoundaryPeers(cfg)

	ctx := newApplicationBoundaryContext(t, http.MethodPost, passkeyIdentityRoute)

	_, err := idp.LookupPasskeyIdentity(ctx, "alice*admin", applicationBoundaryClientID, "", core.IDPRequestContext{
		GrantType: definitions.OIDCFlowAuthorizationCode,
	})

	var failure *AuthFailureError
	if !errors.As(err, &failure) || errors.Is(err, ErrPasskeyIdentityUnavailable) {
		t.Fatalf("LookupPasskeyIdentity() error = %v, want the lookup failure", err)
	}

	assertIDPApplicationCalls(t, application, 0, 1)

	if got := application.lookupInputs[0].Credentials.Username; got != "alice*admin" {
		t.Fatalf("looked up username = %q, want the literal name", got)
	}
}

// TestPasskeyIdentityEntryIsLookupOnlyAndProtocolBound pins the bridge rules of the passkey entry.
func TestPasskeyIdentityEntryIsLookupOnlyAndProtocolBound(t *testing.T) {
	entry := core.AuthnEntryIDPPasskeyIdentity

	if idpEntrySupportsOperation(entry, core.AuthModeAuthenticate) ||
		!idpEntrySupportsOperation(entry, core.AuthModeLookupIdentity) {
		t.Fatal("passkey identity entry must be lookup-only")
	}

	cases := []struct {
		name         string
		oidcClientID string
		samlEntityID string
		wantErr      bool
	}{
		{name: "OIDC client", oidcClientID: applicationBoundaryClientID},
		{name: "SAML service provider", samlEntityID: applicationBoundarySAMLEntityID},
		{name: "no peer", wantErr: true},
		{
			name: "both peers", oidcClientID: applicationBoundaryClientID,
			samlEntityID: applicationBoundarySAMLEntityID, wantErr: true,
		},
	}

	for _, tc := range cases {
		err := validateIDPEntryBinding(idpAuthApplicationRequest{
			entryPoint: entry, oidcClientID: tc.oidcClientID, samlEntityID: tc.samlEntityID,
		})
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: validateIDPEntryBinding() error = %v, want error %t", tc.name, err, tc.wantErr)
		}
	}
}

// enablePasskeyLoginForBoundaryPeers turns passwordless login on for every peer of the application boundary fixture.
func enablePasskeyLoginForBoundaryPeers(cfg *config.FileSettings) {
	enabled := true
	cfg.IDP.WebAuthn.PasswordlessLogin = &enabled
}
