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
	"sync"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"github.com/go-webauthn/webauthn/webauthn"
)

// ErrWebAuthnUnavailable reports that the request tenant has no WebAuthn relying party.
var ErrWebAuthnUnavailable = errors.New("webauthn is not configured for this tenant")

// webAuthnRelyingParties holds one WebAuthn relying party per tenant. Each tenant has its own RP ID and origins, so
// a ceremony always runs against the relying party of the tenant that serves the request.
type webAuthnRelyingParties struct {
	byTenant map[string]*webauthn.WebAuthn
	mu       sync.RWMutex
}

// webAuthnParties is the process-wide registry filled by InitWebAuthn.
var webAuthnParties = &webAuthnRelyingParties{}

// replace swaps the registry content for the relying parties of a new configuration.
func (r *webAuthnRelyingParties) replace(byTenant map[string]*webauthn.WebAuthn) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.byTenant = byTenant
}

// forTenant returns the relying party of tenant.
func (r *webAuthnRelyingParties) forTenant(tenant string) (*webauthn.WebAuthn, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if party := r.byTenant[tenant]; party != nil {
		return party, nil
	}

	return nil, ErrWebAuthnUnavailable
}

// webAuthnFor returns the relying party of the tenant that serves ctx.
func webAuthnFor(ctx context.Context) (*webauthn.WebAuthn, error) {
	return webAuthnParties.forTenant(tenancy.TenantFrom(ctx))
}

// webAuthnPartyForUser returns the relying party of the tenant that serves ctx and scopes user to it, so the WebAuthn
// library only sees the credentials registered for that relying party. A nil user is left alone.
func webAuthnPartyForUser(ctx context.Context, user *backend.User) (*webauthn.WebAuthn, error) {
	party, err := webAuthnFor(ctx)
	if err != nil {
		return nil, err
	}

	if user != nil {
		user.RelyingParty = relyingPartyScopeOf(party)
	}

	return party, nil
}

// WebAuthnRelyingPartyScope returns the relying party of the tenant that serves ctx. A tenant without a WebAuthn
// relying party gets NoRelyingParty: it cannot use any passkey, so it must neither offer nor manage stored ones.
func WebAuthnRelyingPartyScope(ctx context.Context) mfa.RelyingPartyScope {
	party, err := webAuthnFor(ctx)
	if err != nil {
		return mfa.NoRelyingParty
	}

	return relyingPartyScopeOf(party)
}

// relyingPartyScopeOf returns the RP ID of party as a credential scope.
func relyingPartyScopeOf(party *webauthn.WebAuthn) mfa.RelyingPartyScope {
	if party == nil || party.Config == nil {
		return ""
	}

	return mfa.RelyingPartyScope(party.Config.RPID)
}

// newRegisteredCredential builds the stored form of a credential that party has just created.
func newRegisteredCredential(party *webauthn.WebAuthn, credential *webauthn.Credential, deviceName string) *mfa.PersistentCredential {
	registered := relyingPartyScopeOf(party).Bind(mfa.PersistentCredential{
		Credential: *credential,
		Name:       deviceName,
	})

	return &registered
}
