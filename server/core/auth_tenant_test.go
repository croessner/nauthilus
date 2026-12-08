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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/tenancy"
)

// newTenantAuthState returns an auth state of tenant over a configuration with the named tenant acme.
func newTenantAuthState(tenant string) *AuthState {
	cfg := (&config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "nt:"}}}).
		WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{"acme": {"login.acme.test"}}))

	return &AuthState{deps: AuthDeps{Cfg: cfg}, Request: AuthRequest{Tenant: tenant}}
}

// TestPositivePasswordCacheKeySeparatesTenants reproduces the cross-tenant positive-cache hit: two tenants whose
// backends both return the account "alice" must not share one cached password verdict.
func TestPositivePasswordCacheKeySeparatesTenants(t *testing.T) {
	defaultKey := newTenantAuthState("").PositivePasswordCacheKey("default", "alice")
	acmeKey := newTenantAuthState("acme").PositivePasswordCacheKey("default", "alice")

	if defaultKey != "nt:UCP:default:alice" {
		t.Fatalf("default tenant key = %q, want the unchanged single-tenant key", defaultKey)
	}

	if acmeKey == defaultKey {
		t.Fatalf("tenant acme reuses the default tenant key %q", acmeKey)
	}
}

func TestEffectiveBackendsFailClosedForUnknownTenant(t *testing.T) {
	if backends := newTenantAuthState("ghost").EffectiveBackends(); backends != nil {
		t.Fatalf("EffectiveBackends() = %v, want nil for an unknown tenant", backends)
	}
}

func TestAccountMappingScopeQualifiesNamedTenants(t *testing.T) {
	auth := newTenantAuthState("acme")
	auth.Request.OIDCCID = "mail"

	if got := auth.accountMappingScope(); got != "acme\x1fmail" {
		t.Fatalf("accountMappingScope() = %q, want acme\\x1fmail", got)
	}
}

// TestBoundTenantFollowsEngineBinding covers the request boundary of boundTenant; Scope.BoundTenant owns the binding
// rules and is tested in the tenancy package.
func TestBoundTenantFollowsEngineBinding(t *testing.T) {
	tests := []struct {
		name  string
		scope *tenancy.Scope
		want  string
	}{
		{name: "no scope"},
		{name: "unbound engine", scope: &tenancy.Scope{Tenant: config.DefaultTenantName, DefaultTenant: "acme"}},
		{name: "pinned listener", scope: &tenancy.Scope{Tenant: "acme", Pinned: true}, want: "acme"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/login", nil)
			if test.scope != nil {
				request = request.WithContext(tenancy.WithScope(request.Context(), *test.scope))
			}

			if got := boundTenant(request); got != test.want {
				t.Fatalf("boundTenant() = %q, want %q", got, test.want)
			}
		})
	}
}
