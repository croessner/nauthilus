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

// Package managedlisttest runs the managed lists of a configuration over a store in memory, so that tests of
// every package that reads or writes lists exercise the real kind, index and service.
package managedlisttest

import (
	"context"
	"log/slog"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// Config returns a configuration with managed lists on and the given bound of elements; 0 keeps the default.
func Config(maxElements int) *config.FileSettings {
	return &config.FileSettings{
		Storage: &config.StorageSection{Etcd: config.EtcdSection{Endpoints: []string{"etcd-0:2379"}}},
		Auth: &config.AuthSection{Controls: config.AuthControlsSection{
			ManagedLists: &config.ManagedListsConfig{Enabled: true, MaxElements: maxElements},
		}},
	}
}

// Start returns the service of the managed lists of a configuration over a new store in memory, and that store.
// The copy follows the store until the test ends.
func Start(t testing.TB, configured config.File) (*managedlist.Service, *managedresourcetest.Store) {
	t.Helper()

	rules := managedlist.NewRuleSet(configured)
	store := managedresourcetest.NewStore(t, managedlist.NewKind(rules))

	return managedlist.NewService(rules, store, slog.New(slog.DiscardHandler)), store
}

// Write returns a write of the list of a name at any revision.
func Write(name string) managedresource.Write {
	return managedresource.Write{Tenant: managedlist.Tenant, ID: name, Actor: "operator", Revision: managedstore.AnyRevision}
}

// Create creates a list and waits until the copy shows it.
func Create(t testing.TB, service *managedlist.Service, store *managedresourcetest.Store, settings managedlist.Settings) managedresource.Result[managedlist.Resource] {
	t.Helper()

	result, err := service.Create(context.Background(), Write(settings.Name), managedlist.NewResource(settings))
	if err != nil {
		t.Fatalf("create the list: %v", err)
	}

	store.Await(t)

	return result
}
