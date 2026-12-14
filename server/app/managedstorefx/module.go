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

package managedstorefx

import (
	"log/slog"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"go.uber.org/fx"
)

// KindsGroup is the fx value group a package adds its managedstore.Kind to, so that the instance keeps records
// of that kind in its index.
const KindsGroup = "managed_resource_kinds"

// Params are the dependencies of the service inside the application graph.
type Params struct {
	fx.In

	Lifecycle fx.Lifecycle
	Config    configfx.Provider
	Logger    *slog.Logger
	Kinds     []managedstore.Kind `group:"managed_resource_kinds"` // KindsGroup

	// Open replaces the etcd opener in tests of the application graph.
	Open Opener `optional:"true"`
}

// Module provides the Service. Its start hook is registered when the service is built, which is before the
// hook of every consumer: the store is synchronized before a consumer starts, and outlives it at shutdown.
func Module() fx.Option {
	return fx.Options(
		fx.Provide(newLifecycleService),
	)
}

// newLifecycleService builds the service from the boot configuration and ties it to the application lifecycle.
// The connection is bootstrap configuration, so a later configuration generation never replaces it.
func newLifecycleService(params Params) (*Service, error) {
	boot := params.Config.Current().File

	service, err := NewService(Options{
		Logger: params.Logger, Config: boot, Section: config.EtcdSectionOf(boot), Kinds: params.Kinds, Open: params.Open,
	})
	if err != nil {
		return nil, err
	}

	params.Lifecycle.Append(fx.Hook{OnStart: service.Start, OnStop: service.Stop})

	return service, nil
}
