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

// Package managedclienttest runs the managed OIDC clients of a configuration over a store in memory, so that
// tests of every package that reads or writes such clients exercise the real kind, index and service.
package managedclienttest

import (
	"context"
	"log/slog"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// RedirectURI is a redirect URI that Settings admits.
const RedirectURI = "https://app.example.test/callback"

type (
	// Store is a managed resource store in memory with the copy an instance keeps of it.
	Store = managedresourcetest.Store

	// Clock is a clock a test moves by hand.
	Clock = managedresourcetest.Clock
)

// NewClock returns a clock that shows a fixed time of day.
func NewClock() *Clock {
	return managedresourcetest.NewClock()
}

// Settings returns the settings of managed clients tests use: redirects below https://app.example.test and to
// the loopback host, and every other bound at its default.
func Settings() config.OIDCManagedClientsConfig {
	return config.OIDCManagedClientsConfig{
		Enabled:             true,
		AllowedRedirectURIs: []string{"https://app.example.test/*", "http://127.0.0.1:*/callback", "com.example.app:/callback"},
	}
}

// Identity returns an identity section with managed clients on and the given clients in the file.
func Identity(fileClients ...config.OIDCClient) *config.IDPSection {
	return &config.IDPSection{OIDC: config.OIDCConfig{
		Enabled:         true,
		Issuer:          "https://idp.example.test",
		ScopesSupported: []string{definitions.ScopeOpenID, definitions.ScopeProfile, definitions.ScopeEmail, definitions.ScopeOfflineAccess},
		Clients:         fileClients,
		ManagedClients:  Settings(),
	}}
}

// Start returns the service of the managed clients of a configuration over a new store in memory, and that
// store. The copy follows the store until the test ends. A clock replaces the time of the service when given.
func Start(t testing.TB, configured config.File, clock *Clock) (*managedclient.Service, *Store) {
	t.Helper()

	rules := managedclient.NewRuleSet(configured)
	store := managedresourcetest.NewStore(t, managedclient.NewKind(rules), managedclient.NewResourceClaimKind())

	var options []managedclient.Option
	if clock != nil {
		options = append(options, managedclient.WithClock(clock.Now))
	}

	return managedclient.NewService(rules, store, slog.New(slog.DiscardHandler), options...), store
}

// Confidential returns the input of a confidential client with one redirect URI.
func Confidential() managedclient.Input {
	return managedclient.Input{Resource: managedclient.Resource{
		Name:         "Example application",
		RedirectURIs: []string{RedirectURI},
		Scopes:       []string{definitions.ScopeOpenID, definitions.ScopeProfile},
		GrantTypes:   []string{definitions.OIDCFlowAuthorizationCode, definitions.OIDCFlowRefreshToken},
	}}
}

// Keyed returns the input of a client that signs in with the private key of the given public key.
func Keyed(publicKeyPEM string) managedclient.Input {
	input := Confidential()
	input.Resource.TokenEndpointAuthMethod = config.AuthorityPrivateKeyJWTAuth
	input.Resource.ClientPublicKey = publicKeyPEM

	return input
}

// ServiceClient returns the input of a confidential service client of the client credentials grant with the given
// scopes and opaque access tokens, which a test validates without signing keys.
func ServiceClient(scopes ...string) managedclient.Input {
	return managedclient.Input{Resource: managedclient.Resource{
		Name:            "Example service",
		Scopes:          scopes,
		GrantTypes:      []string{definitions.OIDCFlowClientCredentials},
		AccessTokenType: "opaque",
	}}
}

// administrator is the authority of an operator who may hand on every scope.
type administrator struct{}

// MayGrant reports that the operator may hand on the scope.
func (administrator) MayGrant(string) bool {
	return true
}

// Create creates a client as an operator who may hand on every scope, and waits until the copy shows it.
func Create(t testing.TB, service *managedclient.Service, store *Store, tenant, clientID string, input managedclient.Input) managedclient.Result {
	t.Helper()

	result, err := service.Create(context.Background(), managedclient.Write{
		Authority: administrator{}, Tenant: tenant, ID: clientID, Actor: "test", Revision: managedstore.AnyRevision,
	}, input)
	if err != nil {
		t.Fatalf("create %s: %v", clientID, err)
	}

	store.Await(t)

	return result
}
