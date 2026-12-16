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

package managedresourcefx

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/app/managedstorefx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp/managedsptest"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/croessner/nauthilus/v4/server/managedlist/managedlisttest"
	"github.com/croessner/nauthilus/v4/server/managedstore"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/fx"
)

// staticConfig is a configuration provider that never reloads.
type staticConfig struct {
	file config.File
}

// Current returns the configuration as the first version.
func (c staticConfig) Current() configfx.Snapshot {
	return configfx.Snapshot{File: c.file, Version: 1}
}

// memoryStore is a store in memory that the store service can close.
type memoryStore struct {
	*managedstore.MemoryRepository
}

// Close releases nothing.
func (memoryStore) Close() error {
	return nil
}

// services are the services of every kind an application of the module provides.
type services struct {
	clients          *managedclient.Service
	serviceProviders *managedsp.Service
	lists            *managedlist.Service
}

// startApplication starts an application with the store module and this module over a configuration, and
// returns the services of the kinds and the registry of their metrics.
func startApplication(t *testing.T, settings *config.FileSettings) (services, *prometheus.Registry) {
	t.Helper()

	var started services

	registry := prometheus.NewPedanticRegistry()
	app := fx.New(
		fx.NopLogger,
		fx.Supply(fx.Annotate(staticConfig{file: settings}, fx.As(new(configfx.Provider)))),
		fx.Supply(fx.Annotate(registry, fx.As(new(prometheus.Registerer)))),
		fx.Supply(managedstorefx.Opener(func(config.File, *config.EtcdSection) (managedstorefx.Store, error) {
			return memoryStore{MemoryRepository: managedstore.NewMemoryRepository()}, nil
		})),
		fx.Provide(func() *slog.Logger { return slog.New(slog.DiscardHandler) }),
		managedstorefx.Module(),
		Module(),
		fx.Populate(&started.clients, &started.serviceProviders, &started.lists),
	)

	if err := app.Start(t.Context()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	t.Cleanup(func() {
		if err := app.Stop(context.Background()); err != nil {
			t.Errorf("Stop() error = %v", err)
		}

		if count, _ := testutil.GatherAndCount(registry); count != 0 {
			t.Errorf("%d metrics stay registered after the stop", count)
		}
	})

	return started, registry
}

// TestModuleServesManagedClientsOfTheStore starts the application the way the server does: the kind of the
// clients reaches the store through the value group, a client written through the service arrives in the
// copy the registry reads, and the metrics of the service are exported.
func TestModuleServesManagedClientsOfTheStore(t *testing.T) {
	settings := &config.FileSettings{
		Storage: &config.StorageSection{Etcd: config.EtcdSection{Endpoints: []string{"etcd-0:2379"}, StartTimeout: 5 * time.Second}},
		IDP:     managedclienttest.Identity(),
	}

	started, registry := startApplication(t, settings)
	service := started.clients

	if !service.Enabled() {
		t.Fatal("the service is off although the tenant has managed clients on")
	}

	result, err := service.Create(t.Context(), managedclient.Write{
		Tenant: config.DefaultTenantName, ID: "app-one", Actor: "test", Revision: managedstore.AnyRevision,
	}, managedclienttest.Confidential())
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// A write waits for the copy of the instance that handled it, so the registry sees it at once.
	client, err := service.Source(config.DefaultTenantName).Resolve(t.Context(), "app-one")
	if err != nil || !client.ClientSecretDigest.Matches(result.Generated) {
		t.Fatalf("Resolve() = %+v, %v", client, err)
	}

	if got := testutil.ToFloat64(singleMetric{registry: registry, name: "managed_oidc_clients"}); got != 1 {
		t.Fatalf("managed_oidc_clients = %v, want 1", got)
	}
}

// TestModuleStaysOffWithoutManagedClients pins that an instance without managed clients exports nothing and
// runs no sweeper, with and without a store.
func TestModuleStaysOffWithoutManagedClients(t *testing.T) {
	for name, settings := range map[string]*config.FileSettings{
		"no store":   {IDP: managedclienttest.Identity()},
		"no tenants": {Storage: &config.StorageSection{Etcd: config.EtcdSection{Endpoints: []string{"etcd-0:2379"}, StartTimeout: 5 * time.Second}}},
	} {
		t.Run(name, func(t *testing.T) {
			started, registry := startApplication(t, settings)
			service := started.clients

			if count, _ := testutil.GatherAndCount(registry); count != 0 {
				t.Fatalf("%d metrics are exported", count)
			}

			_, err := service.Create(t.Context(), managedclient.Write{
				Tenant: config.DefaultTenantName, ID: "app-one", Revision: managedstore.AnyRevision,
			}, managedclienttest.Confidential())
			if err == nil {
				t.Fatal("a client was created on an instance that cannot keep it")
			}
		})
	}
}

// TestModuleServesManagedServiceProvidersOfTheStore pins that the module serves the managed service providers
// beside the clients: a service provider written through the service is found by its entity ID, and its
// metrics are exported.
func TestModuleServesManagedServiceProvidersOfTheStore(t *testing.T) {
	identity := managedsptest.Identity()
	identity.OIDC = managedclienttest.Identity().OIDC

	settings := &config.FileSettings{
		Storage: &config.StorageSection{Etcd: config.EtcdSection{Endpoints: []string{"etcd-0:2379"}, StartTimeout: 5 * time.Second}},
		IDP:     identity,
	}

	started, registry := startApplication(t, settings)
	service := started.serviceProviders

	if _, err := service.Create(t.Context(), managedsptest.Write(managedsptest.EntityID), managedsptest.Resource()); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if _, found := service.Find(config.DefaultTenantName, managedsptest.EntityID); !found {
		t.Fatal("the service provider is not found after its create")
	}

	if got := testutil.ToFloat64(singleMetric{registry: registry, name: "managed_saml_service_providers"}); got != 1 {
		t.Fatalf("managed_saml_service_providers = %v, want 1", got)
	}

	if got := testutil.ToFloat64(singleMetric{registry: registry, name: "managed_oidc_clients"}); got != 0 {
		t.Fatalf("managed_oidc_clients = %v, want 0", got)
	}
}

// TestModuleServesManagedListsOfTheStore pins that the module serves the managed lists: a list written through
// the service is what a consumer looks up by name, and its metrics are exported.
func TestModuleServesManagedListsOfTheStore(t *testing.T) {
	settings := managedlisttest.Config(0)
	settings.Storage.Etcd.StartTimeout = 5 * time.Second

	started, registry := startApplication(t, settings)
	resource := managedlist.NewResource(managedlist.Settings{Name: "vip", Type: managedlist.TypeStrings, Elements: []string{"alice"}})

	if _, err := started.lists.Create(t.Context(), managedlisttest.Write("vip"), resource); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if found, ok := started.lists.Lookup("vip"); !ok || !found.Contains("alice") {
		t.Fatal("the list is not served after its create")
	}

	if got := testutil.ToFloat64(singleMetric{registry: registry, name: "managed_lists"}); got != 1 {
		t.Fatalf("managed_lists = %v, want 1", got)
	}
}

// singleMetric collects one metric family of a registry by name, for testutil.ToFloat64.
type singleMetric struct {
	registry *prometheus.Registry
	name     string
}

// Describe sends nothing: the collector is unchecked.
func (singleMetric) Describe(chan<- *prometheus.Desc) {}

// Collect sends the one metric of the family.
func (m singleMetric) Collect(metrics chan<- prometheus.Metric) {
	families, _ := m.registry.Gather()

	for _, family := range families {
		if family.GetName() == m.name && len(family.GetMetric()) == 1 {
			metrics <- prometheus.MustNewConstMetric(
				prometheus.NewDesc(m.name, family.GetHelp(), nil, nil), prometheus.GaugeValue, family.GetMetric()[0].GetGauge().GetValue(),
			)
		}
	}
}
