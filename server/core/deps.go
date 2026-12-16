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

package core

import (
	"log/slog"

	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/managedlist"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/bruteforce/tolerate"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/rediscli"
)

// AuthDeps bundles dependencies required by authentication request paths.
type AuthDeps struct {
	Cfg      config.File
	Logger   *slog.Logger
	Env      config.Environment
	Redis    rediscli.Client
	Tolerate tolerate.Tolerate
	// BruteForceEvents receives diagnostic brute-force events; nil disables them.
	BruteForceEvents           bruteforce.EventEmitter
	Resp                       ResponseWriter
	AccountCache               *accountcache.Manager
	Channel                    backend.Channel
	Backend                    BackendManager
	PluginBackendFactory       BackendManagerFactory
	NativeRuntime              AuthnNativeRuntime
	HostServices               AuthnHostServices
	LDAPQueue                  LDAPRequestQueue
	LDAPAuthQueue              LDAPAuthRequestQueue
	BackendAuthenticationCache *PositiveBackendAuthenticationCache
	// ManagedLists answers the managed list references of the brute-force allowlists and the static relay
	// domains; nil reads every reference as an empty list.
	ManagedLists managedlist.Resolver
}

// LDAPRequestQueue describes the exported LDAPRequestQueue type.
type LDAPRequestQueue interface {
	Push(request *bktype.LDAPRequest, priority int)
}

// LDAPAuthRequestQueue describes the exported LDAPAuthRequestQueue type.
type LDAPAuthRequestQueue interface {
	Push(request *bktype.LDAPAuthRequest, priority int)
}
