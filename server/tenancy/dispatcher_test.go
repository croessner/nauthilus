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

// tenantEngine returns a handler that reports the tenant stored by the scope middleware.
func tenantEngine(scope Scope) http.Handler {
	gin.SetMode(gin.TestMode)

	engine := gin.New(func(e *gin.Engine) { e.ContextWithFallback = true })
	engine.Use(Middleware(scope))
	engine.GET("/whoami", func(ctx *gin.Context) {
		ctx.String(http.StatusOK, TenantFrom(ctx))
	})

	return engine
}

func TestHostDispatcherSelectsTenantEngineByHost(t *testing.T) {
	tenants := config.NewTestTenantSet(false, map[string][]string{"acme": {"login.acme.test"}})
	dispatcher := NewHostDispatcher(tenants, tenantEngine(Scope{}), nil, map[string]http.Handler{
		"acme": tenantEngine(Scope{Tenant: "acme", HostBound: true}),
	})

	tests := []struct {
		host       string
		wantStatus int
		wantBody   string
	}{
		{host: "login.acme.test", wantStatus: http.StatusOK, wantBody: "acme"},
		{host: "LOGIN.ACME.TEST:8443", wantStatus: http.StatusOK, wantBody: "acme"},
		{host: "other.test", wantStatus: http.StatusOK, wantBody: config.DefaultTenantName},
	}

	for _, test := range tests {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		request.Host = test.host

		dispatcher.ServeHTTP(recorder, request)

		if recorder.Code != test.wantStatus || recorder.Body.String() != test.wantBody {
			t.Fatalf("host %s: got %d %q, want %d %q", test.host, recorder.Code, recorder.Body.String(), test.wantStatus, test.wantBody)
		}
	}
}

func TestHostDispatcherStrictHostsRejectsUnownedHosts(t *testing.T) {
	tenants := config.NewTestTenantSet(true, map[string][]string{"acme": {"login.acme.test"}})
	dispatcher := NewHostDispatcher(tenants, tenantEngine(Scope{}), nil, map[string]http.Handler{
		"acme": tenantEngine(Scope{Tenant: "acme", HostBound: true}),
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/whoami", nil)
	request.Host = "other.test"
	request.Header.Set("X-Forwarded-Host", "login.acme.test")

	dispatcher.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d, want 421 for an unowned host even with a forged X-Forwarded-Host", recorder.Code)
	}
}

// TestHostDispatcherStrictHostsKeepDefaultHostsAndMisdirectedRoutes serves the default tenant's own hosts under
// strict hosts and hands every other unowned host to the misdirected handler.
func TestHostDispatcherStrictHostsKeepDefaultHostsAndMisdirectedRoutes(t *testing.T) {
	tenants := config.NewTestTenantSet(true, map[string][]string{"acme": {"login.acme.test"}}).
		WithTestDefaultHosts("login.default.test")
	dispatcher := NewHostDispatcher(tenants, tenantEngine(Scope{}), tenantEngine(Scope{Misdirected: true}),
		map[string]http.Handler{"acme": tenantEngine(Scope{Tenant: "acme", HostBound: true})})

	tests := []struct {
		host string
		want string
	}{
		{host: "login.acme.test", want: "acme"},
		{host: "LOGIN.default.test:443", want: config.DefaultTenantName},
		{host: "other.test", want: config.DefaultTenantName},
	}

	for _, test := range tests {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/whoami", nil)
		request.Host = test.host

		dispatcher.ServeHTTP(recorder, request)

		if recorder.Code != http.StatusOK || recorder.Body.String() != test.want {
			t.Fatalf("host %s: got %d %q, want 200 %q", test.host, recorder.Code, recorder.Body.String(), test.want)
		}
	}
}
