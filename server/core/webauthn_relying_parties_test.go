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

package core

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// useTestWebAuthnParties installs relying parties keyed by tenant and RP ID and restores the registry afterwards.
func useTestWebAuthnParties(t *testing.T, idpCfg *config.IDPSection, rpIDs map[string]string) {
	t.Helper()

	webAuthnParties.mu.RLock()
	previous := webAuthnParties.byTenant
	webAuthnParties.mu.RUnlock()

	t.Cleanup(func() { webAuthnParties.replace(previous) })

	parties := make(map[string]*webauthn.WebAuthn, len(rpIDs))

	for tenant, rpID := range rpIDs {
		party, err := webauthn.New(newWebAuthnConfig(idpCfg, rpID, []string{"https://" + rpID}))
		if err != nil {
			t.Fatalf("webauthn.New(%s) error = %v", rpID, err)
		}

		parties[tenant] = party
	}

	webAuthnParties.replace(parties)
}

func TestWebAuthnLoginOptionsFollowRequestTenant(t *testing.T) {
	useTestWebAuthnParties(t, &config.IDPSection{}, map[string]string{
		config.DefaultTenantName: "login.example.test",
		"acme":                   "login.acme.test",
	})

	tests := []struct {
		ctx    context.Context
		name   string
		wantRP string
	}{
		{name: "no scope uses the default tenant", ctx: context.Background(), wantRP: "login.example.test"},
		{name: "tenant scope", ctx: tenancy.WithScope(context.Background(), tenancy.Scope{Tenant: "acme"}), wantRP: "login.acme.test"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options, _, err := beginWebAuthnLoginOptions(test.ctx, nil)
			if err != nil {
				t.Fatalf("beginWebAuthnLoginOptions() error = %v", err)
			}

			if options.Response.RelyingPartyID != test.wantRP {
				t.Fatalf("rp id = %q, want %q", options.Response.RelyingPartyID, test.wantRP)
			}
		})
	}
}

func TestWebAuthnFailsClosedForTenantWithoutRelyingParty(t *testing.T) {
	useTestWebAuthnParties(t, &config.IDPSection{}, map[string]string{config.DefaultTenantName: "login.example.test"})

	ctx := tenancy.WithScope(context.Background(), tenancy.Scope{Tenant: "acme"})

	if _, _, err := beginWebAuthnLoginOptions(ctx, nil); !errors.Is(err, ErrWebAuthnUnavailable) {
		t.Fatalf("error = %v, want ErrWebAuthnUnavailable", err)
	}
}

// TestWebAuthnLoginOptionsOfferOnlyCredentialsOfTheServingRelyingParty keeps passkeys of another tenant that shares
// the user backend out of the allow list; credentials stored before RP binding stay usable.
func TestWebAuthnLoginOptionsOfferOnlyCredentialsOfTheServingRelyingParty(t *testing.T) {
	useTestWebAuthnParties(t, &config.IDPSection{}, map[string]string{
		config.DefaultTenantName: "login.example.test",
		"acme":                   "login.acme.test",
	})

	user := backend.NewUser("alice", "Alice", "alice-id")
	user.Credentials = []mfa.PersistentCredential{
		{Credential: webauthn.Credential{ID: []byte("legacy")}},
		{Credential: webauthn.Credential{ID: []byte("foreign")}, RPID: "login.example.test"},
		{Credential: webauthn.Credential{ID: []byte("own")}, RPID: "login.acme.test"},
	}

	ctx := tenancy.WithScope(context.Background(), tenancy.Scope{Tenant: "acme"})

	options, _, err := beginWebAuthnLoginOptions(ctx, user)
	if err != nil {
		t.Fatalf("beginWebAuthnLoginOptions() error = %v", err)
	}

	if allowed := credentialDescriptorIDs(options.Response.AllowedCredentials); !slices.Equal(allowed, []string{"legacy", "own"}) {
		t.Fatalf("allowed credentials = %v, want [legacy own]", allowed)
	}

	if user.RelyingParty != "login.acme.test" {
		t.Fatalf("user relying party = %q, want login.acme.test", user.RelyingParty)
	}
}

// TestWebAuthnRegistrationOptionsExcludeCredentialsOfTheServingRelyingParty makes the browser refuse to register an
// authenticator again that already holds a credential of the user for this relying party. Without the exclude list a
// discoverable credential on that authenticator is overwritten and its stored entry can no longer sign in.
func TestWebAuthnRegistrationOptionsExcludeCredentialsOfTheServingRelyingParty(t *testing.T) {
	idpCfg := &config.IDPSection{WebAuthn: config.WebAuthn{RPDisplayName: "Nauthilus"}}

	useTestWebAuthnParties(t, idpCfg, map[string]string{
		config.DefaultTenantName: "login.example.test",
		"acme":                   "login.acme.test",
	})

	tests := []struct {
		name        string
		credentials []mfa.PersistentCredential
		want        []string
	}{
		{name: "no stored credentials", want: []string{}},
		{
			name: "only credentials of the serving relying party",
			credentials: []mfa.PersistentCredential{
				{Credential: webauthn.Credential{ID: []byte("legacy")}},
				{Credential: webauthn.Credential{ID: []byte("foreign")}, RPID: "login.example.test"},
				{Credential: webauthn.Credential{ID: []byte("own")}, RPID: "login.acme.test"},
			},
			want: []string{"legacy", "own"},
		},
	}

	ctx := tenancy.WithScope(context.Background(), tenancy.Scope{Tenant: "acme"})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			user := backend.NewUser("alice", "Alice", "alice-id")
			user.Credentials = test.credentials

			options, _, err := beginRegistrationOptions(ctx, user)
			if err != nil {
				t.Fatalf("beginRegistrationOptions() error = %v", err)
			}

			if excluded := credentialDescriptorIDs(options.Response.CredentialExcludeList); !slices.Equal(excluded, test.want) {
				t.Fatalf("excluded credentials = %v, want %v", excluded, test.want)
			}
		})
	}
}

// credentialDescriptorIDs returns the credential IDs of descriptors as strings in their original order.
func credentialDescriptorIDs(descriptors []protocol.CredentialDescriptor) []string {
	ids := make([]string, 0, len(descriptors))

	for _, descriptor := range descriptors {
		ids = append(ids, string(descriptor.CredentialID))
	}

	return ids
}

// TestNewRegisteredCredentialRecordsRelyingParty binds a new passkey to the relying party it was created for.
func TestNewRegisteredCredentialRecordsRelyingParty(t *testing.T) {
	useTestWebAuthnParties(t, &config.IDPSection{}, map[string]string{"acme": "login.acme.test"})

	party, err := webAuthnParties.forTenant("acme")
	if err != nil {
		t.Fatalf("forTenant() error = %v", err)
	}

	credential := newRegisteredCredential(party, &webauthn.Credential{ID: []byte("new")}, "laptop")
	if credential.RPID != "login.acme.test" || credential.Name != "laptop" || string(credential.ID) != "new" {
		t.Fatalf("credential = %+v", credential)
	}
}

// TestWebAuthnRelyingPartyScopeFollowsRequestTenant exposes the serving relying party to portal handlers.
func TestWebAuthnRelyingPartyScopeFollowsRequestTenant(t *testing.T) {
	useTestWebAuthnParties(t, &config.IDPSection{}, map[string]string{"acme": "login.acme.test"})

	if got := WebAuthnRelyingPartyScope(tenancy.WithScope(context.Background(), tenancy.Scope{Tenant: "acme"})); got != "login.acme.test" {
		t.Fatalf("scope = %q, want login.acme.test", got)
	}

	// A tenant without a relying party cannot use any passkey, so it must not see or manage those of other tenants.
	if got := WebAuthnRelyingPartyScope(tenancy.WithScope(context.Background(), tenancy.Scope{Tenant: "other"})); got != mfa.NoRelyingParty {
		t.Fatalf("scope without relying party = %q, want NoRelyingParty", got)
	}
}
