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

package idp

import (
	"context"
	"errors"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
)

// staticViewTestSettings returns a configuration with two file clients, one of which owns a resource.
func staticViewTestSettings() *config.FileSettings {
	return &config.FileSettings{IDP: &config.IDPSection{OIDC: config.OIDCConfig{Clients: registryTestClients()}}}
}

// TestFindClientSeesFileClientsOnly pins the privilege boundary of the static lookup: it returns the client of
// the configuration snapshot and never one of another source, whatever the dynamic registration switch says.
func TestFindClientSeesFileClientsOnly(t *testing.T) {
	settings := staticViewTestSettings()
	settings.IDP.OIDC.DynamicClientRegistration.Enabled = true

	provider := NewNauthilusIDP(&deps.Deps{Cfg: settings})

	client, ok := provider.FindClient("webmail")
	if !ok || client != &settings.IDP.OIDC.Clients[1] {
		t.Fatalf("FindClient(webmail) = %p, %v; want the client of the snapshot", client, ok)
	}

	for _, clientID := range []string{"", "unknown", dcr.ClientIDPrefix + "registered"} {
		if _, ok = provider.FindClient(clientID); ok {
			t.Fatalf("FindClient(%q) found a client", clientID)
		}
	}
}

// boundTestDeps returns dependencies bound to settings as a configuration snapshot.
func boundTestDeps(settings *config.FileSettings) *deps.Deps {
	bound := &deps.Deps{Cfg: settings}
	bound.BindFileViews()

	return bound
}

// TestFindClientAnswersAlikeForBoundAndUnboundDependencies covers both ways the lookup reaches the file clients:
// the index of dependencies bound to a snapshot and the scan of unbound ones.
func TestFindClientAnswersAlikeForBoundAndUnboundDependencies(t *testing.T) {
	settings := staticViewTestSettings()
	scanning := NewNauthilusIDP(&deps.Deps{Cfg: settings})
	indexed := NewNauthilusIDP(boundTestDeps(settings))

	for _, clientID := range []string{"mail-rs", "webmail", "other-rs", "", "unknown"} {
		scanned, scannedOK := scanning.FindClient(clientID)
		found, foundOK := indexed.FindClient(clientID)

		if scanned != found || scannedOK != foundOK {
			t.Fatalf("FindClient(%q) = %p, %v bound and %p, %v unbound", clientID, found, foundOK, scanned, scannedOK)
		}
	}
}

// TestResourceRegistryIsBuiltOnceForABoundSnapshot covers the registry of the provider a tenant's handlers
// share: request paths get one registry for the snapshot the dependencies are bound to, and it points into that
// configuration.
func TestResourceRegistryIsBuiltOnceForABoundSnapshot(t *testing.T) {
	settings := staticViewTestSettings()
	settings.IDP.OIDC.HostedResources = []config.OIDCHostedResource{{Resource: "https://hosted.example.test"}}
	provider := NewNauthilusIDP(boundTestDeps(settings))

	first, second := provider.ResourceRegistry(), provider.ResourceRegistry()
	if first != second {
		t.Fatal("ResourceRegistry() rebuilt the registry of a bound snapshot")
	}

	owner, ok := first.ResourceOwner(registryTestMailResource)
	if !ok || owner != &settings.IDP.OIDC.Clients[0] {
		t.Fatalf("ResourceOwner() = %p, %v; want the mail resource server of the configuration", owner, ok)
	}

	if _, hosted := first.Hosted("https://hosted.example.test"); !hosted {
		t.Fatal("the registry misses the hosted resource of the configuration")
	}
}

// TestResourceRegistryFollowsAnUnboundConfiguration pins the other half: a provider whose dependencies were not
// bound to a snapshot sees a resource registered after its first use. Handler tests assemble their configuration
// that way, and a registry kept from the first call would make their outcome depend on the order of calls.
func TestResourceRegistryFollowsAnUnboundConfiguration(t *testing.T) {
	settings := &config.FileSettings{IDP: &config.IDPSection{OIDC: config.OIDCConfig{
		Clients: []config.OIDCClient{{ClientID: "mail-rs"}, {ClientID: "webmail"}},
	}}}
	provider := NewNauthilusIDP(&deps.Deps{Cfg: settings})

	if _, ok := provider.ResourceRegistry().ResourceOwner(registryTestMailResource); ok {
		t.Fatal("the registry names an owner before the configuration has one")
	}

	settings.IDP.OIDC.Clients = registryTestClients()

	if _, ok := provider.ResourceRegistry().ResourceOwner(registryTestMailResource); !ok {
		t.Fatal("the registry of an unbound configuration kept the state of its first use")
	}
}

// resolverStub answers every client ID with one client and counts the questions.
type resolverStub struct {
	client *config.OIDCClient
	asked  int
}

// Resolve returns the fixed client.
func (r *resolverStub) Resolve(context.Context, string) (*config.OIDCClient, error) {
	r.asked++

	return r.client, nil
}

// TestResolveClientUsesTheResolverOfItsDependencies pins the seam of the client registry: providers over
// dependencies that carry a resolver share it, and a provider without one resolves the file clients itself.
func TestResolveClientUsesTheResolverOfItsDependencies(t *testing.T) {
	settings := staticViewTestSettings()
	shared := &resolverStub{client: &config.OIDCClient{ClientID: "managed", Source: config.OIDCClientSourceManaged}}
	withResolver := &deps.Deps{Cfg: settings, ClientResolver: shared}

	for range 2 {
		client, err := NewNauthilusIDP(withResolver).ResolveClient(context.Background(), "managed")
		if err != nil || client != shared.client {
			t.Fatalf("ResolveClient() = %+v, %v; want the client of the shared resolver", client, err)
		}
	}

	if shared.asked != 2 {
		t.Fatalf("the shared resolver was asked %d times by two providers, want 2", shared.asked)
	}

	own := NewNauthilusIDP(&deps.Deps{Cfg: settings})

	client, err := own.ResolveClient(context.Background(), "webmail")
	if err != nil || client != &settings.IDP.OIDC.Clients[1] {
		t.Fatalf("ResolveClient(webmail) = %+v, %v; want the file client", client, err)
	}

	if _, err = own.ResolveClient(context.Background(), "managed"); !errors.Is(err, clientregistry.ErrNotFound) ||
		!errors.Is(err, dcr.ErrNotFound) {
		t.Fatalf("ResolveClient(managed) error = %v, want a missing client", err)
	}
}
