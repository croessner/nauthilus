// Copyright (C) 2024 Christian Rößner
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

package deps

import (
	"log/slog"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/rediscli"
)

// TokenValidation is what an identity provider needs to validate access tokens away from the request handlers,
// such as in the gRPC backchannel and the policy API. It carries the managed clients: a token of a managed client
// is valid only where the managed clients are known, so a validator without them refuses every such token.
type TokenValidation struct {
	Cfg            config.File
	Env            config.Environment
	Logger         *slog.Logger
	Redis          rediscli.Client
	AccountCache   *accountcache.Manager
	Channel        backend.Channel
	ManagedClients *managedclient.Service
}

// Deps returns the handler dependencies an identity provider validates the tokens with.
func (v TokenValidation) Deps() *Deps {
	return &Deps{
		Cfg:            v.Cfg,
		Env:            v.Env,
		Logger:         v.Logger,
		Redis:          v.Redis,
		AccountCache:   v.AccountCache,
		Channel:        v.Channel,
		ManagedClients: v.ManagedClients,
	}
}
