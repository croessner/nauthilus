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

package dcr

import (
	"context"
	"errors"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/rediscli"
)

// TestErrNotFoundMatchesTheRegistry pins the link between the two packages: a missing registration is a client no
// owner knows, while a repository that cannot answer or a corrupt record is not.
func TestErrNotFoundMatchesTheRegistry(t *testing.T) {
	if !errors.Is(ErrNotFound, clientregistry.ErrNotFound) || ErrNotFound.Error() != "dynamic client not found" {
		t.Fatalf("ErrNotFound = %q, want the registry's not-found under its own message", ErrNotFound)
	}

	for _, err := range []error{ErrUnavailable, ErrCorrupt} {
		if errors.Is(err, clientregistry.ErrNotFound) {
			t.Fatalf("%v matches the registry's not-found", err)
		}
	}
}

// TestClientSourceOwnsOnlyRegisteredIDsWhileRegistrationIsOn covers the three answers of the source: a client of
// its own, an ID it does not own without a store access, and a store that cannot answer.
func TestClientSourceOwnsOnlyRegisteredIDsWhileRegistrationIsOn(t *testing.T) {
	server, handle := newSlotGuardedRedis(t)
	policy := repositoryTestPolicy()
	repository := NewRepository(rediscli.NewTestClient(handle), "test:", policy.GetLifecycle())

	metadata, protocolErr := BuildEffectiveMetadata(RegistrationRequest{
		RedirectURIs: []string{"http://127.0.0.1/callback"}, ClientName: "Mail Client",
	}, policy)
	if protocolErr != nil {
		t.Fatalf("BuildEffectiveMetadata() error = %v", protocolErr)
	}

	response, err := NewRegistrationService(repository, policy).Register(context.Background(), metadata, "192.0.2.10")
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}

	section := &config.IDPSection{OIDC: config.OIDCConfig{DynamicClientRegistration: policy}}
	source := NewClientSource(repository, func() *config.IDPSection { return section })
	ctx := context.Background()

	client, err := source.Resolve(ctx, response.ClientID)
	if err != nil || client.ClientID != response.ClientID || client.GetSource() != config.OIDCClientSourceDCR {
		t.Fatalf("Resolve() = %+v, %v; want the registered client owned by dynamic registration", client, err)
	}

	if _, err = source.Resolve(ctx, ClientIDPrefix+"unregistered"); !errors.Is(err, clientregistry.ErrNotFound) {
		t.Fatalf("Resolve(unregistered) error = %v, want not found", err)
	}

	// The source follows the section it is handed: switched off, it owns nothing and asks no store.
	section.OIDC.DynamicClientRegistration.Enabled = false

	server.Close()

	for _, clientID := range []string{response.ClientID, "webmail"} {
		if _, err = source.Resolve(ctx, clientID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Resolve(%q) error = %v with registration off, want not found without a store access", clientID, err)
		}
	}

	section.OIDC.DynamicClientRegistration.Enabled = true

	if _, err = source.Resolve(ctx, "webmail"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve(webmail) error = %v, want not found without a store access", err)
	}

	if _, err = source.Resolve(ctx, response.ClientID); !errors.Is(err, ErrUnavailable) ||
		errors.Is(err, clientregistry.ErrNotFound) {
		t.Fatalf("Resolve() error = %v with the store down, want unavailable and not a missing client", err)
	}
}
