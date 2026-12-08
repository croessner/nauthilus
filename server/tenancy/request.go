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

package tenancy

import (
	"context"
	"errors"
	"strings"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/util"

	"github.com/gin-gonic/gin"
)

// logKeyRequestedTenant names the caller-supplied tenant that a pinned entry point ignored.
const logKeyRequestedTenant = "requested_tenant"

// ErrUnresolvedTenant reports a request whose tenant is unknown or contradicts the tenant of its engine.
var ErrUnresolvedTenant = errors.New("request tenant cannot be resolved")

// Resolve selects the tenant of a request from its scope and an optional tenant name the caller requested. A pinned
// listener owns its tenant and ignores the requested name. A Host-bound engine owns its tenant, so a request naming
// another tenant is refused; otherwise the requested name wins over the listener default, which wins over the default
// tenant. An unknown tenant is refused, so a typo never falls back to another tenant's backends.
func Resolve(cfg config.File, scope Scope, requested string) (string, bool) {
	name := scope.DefaultTenant

	switch {
	case scope.Pinned:
		name = scope.Tenant
	case scope.HostBound:
		if requested != "" && requested != scope.Tenant {
			return "", false
		}

		name = scope.Tenant
	case requested != "":
		name = requested
	}

	tenant, ok := config.ResolveTenant(cfg, name)
	if !ok {
		return "", false
	}

	return tenant.Name(), true
}

// ResolveHTTP selects the tenant of an HTTP request that may name one in the configured tenant header, such as an
// auth or management API request.
func ResolveHTTP(ctx *gin.Context, cfg config.File) (string, bool) {
	scope := scopeOf(ctx)
	requested := requestedTenant(ctx, cfg)

	if scope.Pinned {
		ReportIgnoredTenant(ctx.Request.Context(), cfg, scope.Listener, scope.TenantName(), requested)
	}

	return Resolve(cfg, scope, requested)
}

// AdminTenant returns the tenant restriction of an administrative request. A pinned listener restricts every
// administrative request to its tenant and ignores the tenant the caller named; elsewhere the requested name applies,
// and an empty name leaves the request unrestricted.
func AdminTenant(ctx *gin.Context, cfg config.File, requested string) string {
	scope := scopeOf(ctx)
	if !scope.Pinned {
		return requested
	}

	ReportIgnoredTenant(ctx.Request.Context(), cfg, scope.Listener, scope.TenantName(), requested)

	return scope.TenantName()
}

// ReportIgnoredTenant logs at debug level that a pinned entry point ignored tenants the caller named, so a client
// that sends the wrong tenant stays visible to operators. Requests that name no tenant or only the pinned one are
// silent.
func ReportIgnoredTenant(ctx context.Context, cfg config.File, entryPoint string, pinned string, requested ...string) {
	ignored := ignoredTenants(pinned, requested...)
	if len(ignored) == 0 {
		return
	}

	util.DebugModule(ctx, cfg, log.GetLogger(), definitions.DbgAuth,
		definitions.LogKeyMsg, "Pinned tenant ignores the tenant named by the caller",
		definitions.LogKeyListener, entryPoint,
		definitions.LogKeyTenant, pinned,
		logKeyRequestedTenant, strings.Join(ignored, ","),
	)
}

// ignoredTenants returns the requested tenant names that differ from the pinned tenant; empty names are skipped.
func ignoredTenants(pinned string, requested ...string) []string {
	var ignored []string

	for _, name := range requested {
		if name != "" && name != pinned {
			ignored = append(ignored, name)
		}
	}

	return ignored
}

// ResolveOwn selects the tenant of an HTTP request by its entry point alone: the pinned listener tenant, else the
// Host-bound engine tenant, else the listener default. The caller cannot choose a tenant, which suits endpoints with their own authorization model.
func ResolveOwn(ctx *gin.Context, cfg config.File) (string, bool) {
	return Resolve(cfg, scopeOf(ctx), "")
}

// scopeOf returns the scope stored on the request of ctx, or the zero scope.
func scopeOf(ctx *gin.Context) Scope {
	if ctx == nil || ctx.Request == nil {
		return Scope{}
	}

	scope, _ := ScopeFrom(ctx.Request.Context())

	return scope
}

// requestedTenant returns the decoded value of the configured tenant header, or an empty string.
func requestedTenant(ctx *gin.Context, cfg config.File) string {
	name := cfg.GetServer().GetDefaultHTTPRequestHeader().GetTenant()
	if ctx == nil || ctx.Request == nil || name == "" {
		return ""
	}

	return util.URLPartialDecode(ctx.GetHeader(name))
}
