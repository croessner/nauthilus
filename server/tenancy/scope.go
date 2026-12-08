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

	"github.com/croessner/nauthilus/v4/server/config"

	"github.com/gin-gonic/gin"
)

// Scope describes where a request entered the process and which tenant owns it.
type Scope struct {
	// Listener is the name of the HTTP listener that accepted the request.
	Listener string
	// Tenant is the tenant of the engine that serves the request; it owns the request when HostBound or Pinned is set.
	Tenant string
	// DefaultTenant is the listener default for auth traffic without an explicit tenant.
	DefaultTenant string
	// HostBound reports that the tenant was selected by the Host dispatcher and must not be overridden; a request
	// naming another tenant is refused.
	HostBound bool
	// Pinned reports that the listener configuration fixed the tenant; a tenant named by the caller is ignored.
	Pinned bool
	// Misdirected marks the engine that serves hosts no tenant claims under strict hosts. It carries only the
	// host-independent route groups and answers every other route with 421 Misdirected Request.
	Misdirected bool
}

// BoundTenant returns the tenant that owns every request of the engine before any adapter runs: the tenant of a
// Host-dispatched engine or of a pinned listener. Other engines report false.
func (s Scope) BoundTenant() (string, bool) {
	if !s.HostBound && !s.Pinned {
		return "", false
	}

	return s.TenantName(), true
}

// TenantName returns the scope tenant or the default tenant name.
func (s Scope) TenantName() string {
	if s.Tenant == "" {
		return config.DefaultTenantName
	}

	return s.Tenant
}

// scopeContextKey keys the request scope in a context.
type scopeContextKey struct{}

// WithScope returns a context that carries the request scope.
func WithScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, scopeContextKey{}, scope)
}

// ScopeFrom returns the request scope of a context.
func ScopeFrom(ctx context.Context) (Scope, bool) {
	if ctx == nil {
		return Scope{}, false
	}

	scope, ok := ctx.Value(scopeContextKey{}).(Scope)

	return scope, ok
}

// TenantFrom returns the tenant of a context or the default tenant name.
func TenantFrom(ctx context.Context) string {
	scope, _ := ScopeFrom(ctx)

	return scope.TenantName()
}

// Middleware stores the request scope of one engine on every request it serves.
func Middleware(scope Scope) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		ctx.Request = ctx.Request.WithContext(WithScope(ctx.Request.Context(), scope))

		ctx.Next()
	}
}
