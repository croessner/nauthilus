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
	"sync"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// RedirectURI is a redirect URI that Settings admits.
const RedirectURI = "https://app.example.test/callback"

// Store is a managed resource store in memory with the copy an instance keeps of it.
type Store struct {
	Memory       *managedstore.MemoryRepository
	synchronizer *managedstore.Synchronizer
}

var _ managedclient.Store = (*Store)(nil)

// Index returns the copy of the store.
func (s *Store) Index() *managedstore.Index {
	return s.synchronizer.Index()
}

// Repository returns the store.
func (s *Store) Repository() managedstore.Repository {
	return s.Memory
}

// Status returns the state of the copy.
func (s *Store) Status() (managedstore.Status, bool) {
	return s.synchronizer.Status(), true
}

// Await waits until the copy shows everything the store holds now.
func (s *Store) Await(t testing.TB) {
	t.Helper()

	revision := s.Memory.Revision()
	deadline := time.Now().Add(5 * time.Second)

	for s.synchronizer.Status().AppliedRevision < revision {
		if time.Now().After(deadline) {
			t.Fatalf("the copy of the store did not reach revision %d", revision)
		}

		s.Memory.Progress()
		time.Sleep(time.Millisecond)
	}
}

// Clock is a clock a test moves by hand.
type Clock struct {
	now time.Time
	mu  sync.Mutex
}

// NewClock returns a clock that shows a fixed time of day.
func NewClock() *Clock {
	return &Clock{now: time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)}
}

// Now returns the time the clock shows.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

// Advance moves the clock forward.
func (c *Clock) Advance(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(by)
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

	kinds, err := managedstore.NewKinds(managedclient.NewKind(rules))
	if err != nil {
		t.Fatalf("kinds: %v", err)
	}

	store := &Store{Memory: managedstore.NewMemoryRepository()}
	store.synchronizer = managedstore.NewSynchronizer(store.Memory, kinds, managedstore.SynchronizerOptions{
		Logger: slog.New(slog.DiscardHandler), ResyncInterval: -1, RetryFloor: time.Millisecond, RetryCeiling: 5 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		store.synchronizer.Run(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	if err = store.synchronizer.WaitSynchronized(ctx); err != nil {
		t.Fatalf("first read: %v", err)
	}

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

// Create creates a client and waits until the copy shows it.
func Create(t testing.TB, service *managedclient.Service, store *Store, tenant, clientID string, input managedclient.Input) managedclient.Result {
	t.Helper()

	result, err := service.Create(context.Background(), managedclient.Write{
		Tenant: tenant, ClientID: clientID, Actor: "test", Revision: managedstore.AnyRevision,
	}, input)
	if err != nil {
		t.Fatalf("create %s: %v", clientID, err)
	}

	store.Await(t)

	return result
}
