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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"

	"github.com/gin-gonic/gin"
)

func TestResolveHTTP(t *testing.T) {
	cfg := (&config.FileSettings{Server: &config.ServerSection{
		DefaultHTTPRequestHeader: config.DefaultHTTPRequestHeader{Tenant: "X-Nauthilus-Tenant"},
	}}).WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{
		"acme":  {"login.acme.test"},
		"other": {"login.other.test"},
	}))

	tests := []struct {
		name   string
		header string
		want   string
		scope  Scope
		ok     bool
		// own is the tenant ResolveOwn returns; it ignores the header.
		own string
	}{
		{name: "no header and no listener default", want: config.DefaultTenantName, ok: true, own: config.DefaultTenantName},
		{name: "listener default", scope: Scope{DefaultTenant: "acme"}, want: "acme", ok: true, own: "acme"},
		{name: "header overrides listener default", header: "other", scope: Scope{DefaultTenant: "acme"}, want: "other", ok: true, own: "acme"},
		{name: "unknown header tenant", header: "ghost", ok: false, own: config.DefaultTenantName},
		{name: "host-bound engine keeps its tenant", scope: Scope{Tenant: "acme", HostBound: true}, want: "acme", ok: true, own: "acme"},
		{name: "host-bound engine rejects another tenant", header: "other", scope: Scope{Tenant: "acme", HostBound: true}, ok: false, own: "acme"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/json", nil)
			request = request.WithContext(WithScope(request.Context(), test.scope))

			if test.header != "" {
				request.Header.Set("X-Nauthilus-Tenant", test.header)
			}

			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
			ctx.Request = request

			got, ok := ResolveHTTP(ctx, cfg)
			if ok != test.ok || got != test.want {
				t.Fatalf("ResolveHTTP() = %q, %t, want %q, %t", got, ok, test.want, test.ok)
			}

			if own, ownOK := ResolveOwn(ctx, cfg); !ownOK || own != test.own {
				t.Fatalf("ResolveOwn() = %q, %t, want %q", own, ownOK, test.own)
			}
		})
	}
}
