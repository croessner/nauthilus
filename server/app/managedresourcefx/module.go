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

// Package managedresourcefx wires the managed resources into the application: for each kind, the managed OIDC
// clients and the managed SAML service providers, it registers the resource kind with the managed resource
// store and owns the service that reads and writes them.
package managedresourcefx

import (
	"context"
	"log/slog"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/app/managedstorefx"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/fx"
)

// Params are the dependencies every service of a kind shares.
type Params struct {
	fx.In

	Lifecycle fx.Lifecycle
	Logger    *slog.Logger
	Store     *managedstorefx.Service
	// Registerer replaces the default metrics registry in tests of the application graph.
	Registerer prometheus.Registerer `optional:"true"`
}

// Module provides, for every kind, the rules of the configuration, the resource kind and the service.
func Module() fx.Option {
	kinds := fx.ResultTags(`group:"` + managedstorefx.KindsGroup + `"`)

	return fx.Options(
		fx.Provide(newClientRules, newServiceProviderRules, newListRules),
		fx.Provide(
			fx.Annotate(newClientKind, kinds), fx.Annotate(newResourceClaimKind, kinds),
			fx.Annotate(newServiceProviderKind, kinds), fx.Annotate(newListKind, kinds),
		),
		fx.Provide(newClientService, newServiceProviderService, newListService),
	)
}

// The rules are those of the configuration the process started with. Identity settings are bound to a restart,
// so a reload never changes them. A kind is registered whether or not a tenant has it on: a record of a tenant
// without it is then refused with that reason instead of as an unknown kind.

// newClientRules returns the rules of the managed OIDC clients.
func newClientRules(provider configfx.Provider) managedclient.RuleSet {
	return managedclient.NewRuleSet(provider.Current().File)
}

// newClientKind returns the resource kind of the managed OIDC clients for the store.
func newClientKind(rules managedclient.RuleSet) managedstore.Kind {
	return managedclient.NewKind(rules)
}

// newResourceClaimKind returns the store kind of the claim records that give managed clients resource
// indicators.
func newResourceClaimKind() managedstore.Kind {
	return managedclient.NewResourceClaimKind()
}

// newClientService returns the service of the managed OIDC clients, tied to the application.
func newClientService(params Params, rules managedclient.RuleSet) *managedclient.Service {
	service := managedclient.NewService(rules, params.Store, params.Logger)
	attach(params, service)

	return service
}

// newServiceProviderRules returns the rules of the managed SAML service providers.
func newServiceProviderRules(provider configfx.Provider) managedsp.RuleSet {
	return managedsp.NewRuleSet(provider.Current().File)
}

// newServiceProviderKind returns the resource kind of the managed SAML service providers for the store.
func newServiceProviderKind(rules managedsp.RuleSet) managedstore.Kind {
	return managedsp.NewKind(rules)
}

// newServiceProviderService returns the service of the managed SAML service providers, tied to the
// application.
func newServiceProviderService(params Params, rules managedsp.RuleSet) *managedsp.Service {
	service := managedsp.NewService(rules, params.Store, params.Logger)
	attach(params, service)

	return service
}

// newListRules returns the rules of the managed lists. Their switch is restart-bound like the identity
// settings; the restart baseline names it.
func newListRules(provider configfx.Provider) managedlist.RuleSet {
	return managedlist.NewRuleSet(provider.Current().File)
}

// newListKind returns the resource kind of the managed lists for the store.
func newListKind(rules managedlist.RuleSet) managedstore.Kind {
	return managedlist.NewKind(rules)
}

// newListService returns the service of the managed lists, tied to the application.
func newListService(params Params, rules managedlist.RuleSet) *managedlist.Service {
	service := managedlist.NewService(rules, params.Store, params.Logger)
	attach(params, service)

	return service
}

// kindService is what the application runs of the service of a kind.
type kindService interface {
	Enabled() bool
	Collector() prometheus.Collector
	RunSweeper(ctx context.Context)
}

// attach ties the metrics and the tombstone sweeper of the service of a kind to the application, when a tenant
// has the kind on and the instance has a store. The store starts first, because the service depends on it.
func attach(params Params, service kindService) {
	if !service.Enabled() || !params.Store.Enabled() {
		return
	}

	registerer := params.Registerer
	if registerer == nil {
		registerer = prometheus.DefaultRegisterer
	}

	collector := service.Collector()
	stop := func() {}

	params.Lifecycle.Append(fx.Hook{
		OnStart: func(ctx context.Context) error {
			if err := registerer.Register(collector); err != nil {
				return err
			}

			runContext, cancel := context.WithCancel(context.WithoutCancel(ctx))
			done := make(chan struct{})

			go func() {
				defer close(done)

				service.RunSweeper(runContext)
			}()

			stop = func() {
				cancel()
				<-done
			}

			return nil
		},
		OnStop: func(context.Context) error {
			stop()
			registerer.Unregister(collector)

			return nil
		},
	})
}
