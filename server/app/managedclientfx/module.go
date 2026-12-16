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

// Package managedclientfx wires the managed OIDC clients into the application: it registers their resource
// kind with the managed resource store and owns the service that reads and writes them.
package managedclientfx

import (
	"context"
	"log/slog"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/app/managedstorefx"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/managedstore"

	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/fx"
)

// Params are the dependencies of the service.
type Params struct {
	fx.In

	Lifecycle fx.Lifecycle
	Logger    *slog.Logger
	Store     *managedstorefx.Service
	Rules     managedclient.RuleSet

	// Registerer replaces the default metrics registry in tests of the application graph.
	Registerer prometheus.Registerer `optional:"true"`
}

// Module provides the rules of the configuration, the resource kind and the service of managed OIDC clients.
func Module() fx.Option {
	return fx.Options(
		fx.Provide(newRules),
		fx.Provide(fx.Annotate(newKind, fx.ResultTags(`group:"`+managedstorefx.KindsGroup+`"`))),
		fx.Provide(newLifecycleService),
	)
}

// newRules returns the rules of the configuration the process started with. Identity settings are bound to a
// restart, so a reload never changes them.
func newRules(provider configfx.Provider) managedclient.RuleSet {
	return managedclient.NewRuleSet(provider.Current().File)
}

// newKind returns the resource kind for the store. It is registered whether or not a tenant has managed
// clients on: a record of a tenant without them is then refused with that reason instead of as an unknown kind.
func newKind(rules managedclient.RuleSet) managedstore.Kind {
	return managedclient.NewKind(rules)
}

// newLifecycleService returns the service and ties its metrics and its tombstone sweeper to the application.
// The store starts first, because the service depends on it.
func newLifecycleService(params Params) *managedclient.Service {
	service := managedclient.NewService(params.Rules, params.Store, params.Logger)

	if !service.Enabled() || !params.Store.Enabled() {
		return service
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

	return service
}
