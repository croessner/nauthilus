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
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/tenancy"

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
