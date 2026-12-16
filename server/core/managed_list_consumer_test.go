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
	"testing"

	"github.com/croessner/nauthilus/v4/server/bruteforce/l1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/croessner/nauthilus/v4/server/managedlist/managedlisttest"
	"go.opentelemetry.io/otel/trace"
)

// TestBruteForceAllowlistsReadManagedNetworkLists proves that the brute-force IP allowlist and the account
// allowlists admit a client by the networks of a managed list they reference, and read a list that is missing or
// of another type as empty.
func TestBruteForceAllowlistsReadManagedNetworkLists(t *testing.T) {
	lists, store := managedlisttest.Start(t, managedlisttest.Config(0))
	managedlisttest.Create(t, lists, store, managedlist.Settings{
		Name: "office_networks", Type: managedlist.TypeNetworks, Elements: []string{"10.0.0.0/8"},
	})
	managedlisttest.Create(t, lists, store, managedlist.Settings{
		Name: "office_names", Type: managedlist.TypeStrings, Elements: []string{"10.1.1.1"},
	})

	for _, test := range []struct {
		name     string
		clientIP string
		entries  []string
		want     bool
	}{
		{name: "an address of a listed network", clientIP: "10.1.1.1", entries: []string{"@list.office_networks"}, want: true},
		{name: "an address outside the listed networks", clientIP: "192.0.2.1", entries: []string{"@list.office_networks"}},
		{name: "a literal network beside a reference", clientIP: "192.0.2.1", entries: []string{"@list.office_networks", "192.0.2.0/24"}, want: true},
		{name: "a missing list", clientIP: "10.1.1.1", entries: []string{"@list.absent"}},
		{name: "a list of another type", clientIP: "10.1.1.1", entries: []string{"@list.office_names"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			auth := managedListTestAuth(lists)
			auth.Request.ClientIP = test.clientIP
			auth.Request.Username = "monitoring"

			bruteForce := &config.BruteForceSection{
				IPWhitelist:   test.entries,
				SoftWhitelist: config.SoftWhitelist{"monitoring": test.entries},
			}

			if got := auth.isBruteForceUpdateIPWhitelisted(bruteForce); got != test.want {
				t.Fatalf("IP allowlist = %t, want %t", got, test.want)
			}

			if got := auth.matchSoftAllowlist(managedlist.ConsumerBruteForce, bruteForce.SoftWhitelist).admitted(); got != test.want {
				t.Fatalf("account allowlist = %t, want %t", got, test.want)
			}
		})
	}
}

// TestStaticRelayDomainsReadManagedDomainLists proves that a static relay domain list admits the domains of a
// managed list it references, without regard to case, and reads a missing list as empty.
func TestStaticRelayDomainsReadManagedDomainLists(t *testing.T) {
	lists, store := managedlisttest.Start(t, managedlisttest.Config(0))
	managedlisttest.Create(t, lists, store, managedlist.Settings{
		Name: "hosted_domains", Type: managedlist.TypeDomains, Elements: []string{"hosted.test"},
	})

	for _, test := range []struct {
		name     string
		username string
		static   []string
		rejected bool
	}{
		{name: "a listed domain", username: "user@hosted.test", static: []string{"example.test", "@list.hosted_domains"}},
		{name: "a listed domain ignores case", username: "user@HOSTED.test", static: []string{"@list.hosted_domains"}},
		{name: "a literal domain beside a reference", username: "user@example.test", static: []string{"example.test", "@list.hosted_domains"}},
		{name: "an unlisted domain", username: "user@relay.invalid", static: []string{"@list.hosted_domains"}, rejected: true},
		{name: "a missing list", username: "user@hosted.test", static: []string{"@list.absent"}, rejected: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			auth := managedListTestAuth(lists)
			auth.Request.Username = test.username

			fact := auth.relayDomainPolicyFact(test.username, &config.RelayDomainsSection{StaticDomains: test.static}, false)
			if fact.Rejected != test.rejected || fact.Known == test.rejected {
				t.Fatalf("relay domain fact = %+v, want rejected %t", fact, test.rejected)
			}
		})
	}
}

// managedListTestAuth returns an auth state that reads the managed lists of a service.
func managedListTestAuth(lists *managedlist.Service) *AuthState {
	auth := &AuthState{deps: AuthDeps{Cfg: &config.FileSettings{}, ManagedLists: lists}}
	auth.Runtime.Context = lualib.NewContext()

	return auth
}

// TestAllowlistHitsOfManagedListsAreNotCached proves that a client a managed list admitted is not admitted from
// the cache once the list is deleted, while a hit of a literal entry is still cached.
func TestAllowlistHitsOfManagedListsAreNotCached(t *testing.T) {
	l1.GetEngine().Clear()
	t.Cleanup(l1.GetEngine().Clear)

	lists, store := managedlisttest.Start(t, managedlisttest.Config(0))
	managedlisttest.Create(t, lists, store, managedlist.Settings{
		Name: "office_networks", Type: managedlist.TypeNetworks, Elements: []string{"10.0.0.0/8"},
	})

	auth := managedListTestAuth(lists)
	auth.Request.ClientIP = "10.1.1.1"
	auth.Request.Username = "monitoring"

	entries := []string{"@list.office_networks", "192.0.2.0/24"}
	bruteForce := &config.BruteForceSection{IPWhitelist: entries, SoftWhitelist: config.SoftWhitelist{"monitoring": entries}}
	ctx := context.Background()
	span := trace.SpanFromContext(ctx)

	admitted := func() (bool, bool) {
		return auth.isBruteForceIPWhitelisted(ctx, span, bruteForce), auth.isBruteForceSoftWhitelisted(ctx, span, bruteForce)
	}

	if ip, soft := admitted(); !ip || !soft {
		t.Fatalf("the listed client = %t/%t, want admitted", ip, soft)
	}

	if _, err := lists.Delete(ctx, managedlisttest.Write("office_networks")); err != nil {
		t.Fatal(err)
	}

	store.Await(t)

	if ip, soft := admitted(); ip || soft {
		t.Fatalf("the client of the deleted list = %t/%t, want refused", ip, soft)
	}

	auth.Request.ClientIP = "192.0.2.1"

	if ip, soft := admitted(); !ip || !soft {
		t.Fatalf("the literal client = %t/%t, want admitted", ip, soft)
	}

	if _, cached := l1.GetEngine().Get(ctx, l1.KeyWhitelist("192.0.2.1")); !cached {
		t.Fatal("the hit of a literal entry was not cached")
	}
}
