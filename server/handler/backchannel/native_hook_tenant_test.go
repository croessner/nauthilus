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

package backchannel

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/handler/custom"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"github.com/gin-gonic/gin"
)

// TestNativeHookRequestCarriesTheEntryTenant is the reproducer for tenant-blind native hooks: the snapshot names the
// tenant of the Host-bound engine or the listener default, never an empty value and never the caller's header.
func TestNativeHookRequestCarriesTheEntryTenant(t *testing.T) {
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
			ctx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/custom/native", nil)
			ctx.Request = ctx.Request.WithContext(tenancy.WithScope(ctx.Request.Context(), tc.scope))
			ctx.Request.Header.Set("X-Nauthilus-Tenant", "ghost")

			request, err := nativeHookRequest(ctx, cfg, slog.Default(), pluginapi.HookDescriptor{}, custom.NativeHookCaller{}, nil)
			if err != nil {
				t.Fatalf("nativeHookRequest() error = %v", err)
			}

			if request.Snapshot.Tenant != tc.want {
				t.Fatalf("snapshot tenant = %q, want %q", request.Snapshot.Tenant, tc.want)
			}
		})
	}
}
