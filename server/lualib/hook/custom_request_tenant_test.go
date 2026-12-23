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

package hook

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	lua "github.com/croessner/gopher-lua-jit"
	"github.com/gin-gonic/gin"
)

// TestCustomLuaRequestCarriesTheEntryTenant is the reproducer for tenant-blind custom hooks: request.tenant is the
// tenant of the Host-bound engine or the listener default, never empty and never chosen by the caller's header.
func TestCustomLuaRequestCarriesTheEntryTenant(t *testing.T) {
	cfg := (&config.FileSettings{Server: &config.ServerSection{
		DefaultHTTPRequestHeader: config.DefaultHTTPRequestHeader{Tenant: "X-Nauthilus-Tenant"},
	}}).WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{"acme": {"login.acme.test"}}))

	cases := []struct {
		name  string
		scope tenancy.Scope
		want  string
	}{
		{name: "default listener", want: config.DefaultTenantName},
		{name: "listener default tenant", scope: tenancy.Scope{DefaultTenant: "acme"}, want: "acme"},
		{name: "host-bound engine", scope: tenancy.Scope{Tenant: "acme", HostBound: true}, want: "acme"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
			ctx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/custom/tenant", nil)
			ctx.Request = ctx.Request.WithContext(tenancy.WithScope(ctx.Request.Context(), tc.scope))
			ctx.Request.Header.Set("X-Nauthilus-Tenant", "ghost")

			L := lua.NewState()
			defer L.Close()

			requestTable, cr, err := prepareCustomLuaRequest(ctx, cfg, L, "tenant-hook")
			if err != nil {
				t.Fatalf("prepareCustomLuaRequest() error = %v", err)
			}

			defer lualib.PutCommonRequest(cr)

			if got := requestTable.RawGetString(definitions.LuaRequestTenant).String(); got != tc.want {
				t.Fatalf("request.tenant = %q, want %q", got, tc.want)
			}
		})
	}
}
