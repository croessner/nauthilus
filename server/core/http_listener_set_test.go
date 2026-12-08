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
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"github.com/gin-gonic/gin"
)

// noopBootstrap skips WebAuthn and Gin logging setup in listener tests.
type noopBootstrap struct{}

// InitWebAuthn implements Bootstrap.
func (noopBootstrap) InitWebAuthn() error { return nil }

// InitGinLogging implements Bootstrap.
func (noopBootstrap) InitGinLogging() {}

// capturingRunner records the bound listeners instead of serving them.
type capturingRunner struct {
	bound []*BoundListener
}

// Serve implements TransportRunner.
func (r *capturingRunner) Serve(_ context.Context, listeners []*BoundListener, _ ServerSignals) {
	r.bound = listeners
}

// startTestListeners starts an app over the given listeners and returns the bound listeners by name.
func startTestListeners(t *testing.T, listeners map[string]*config.RuntimeHTTPListenerSection, routes RouteSetups) map[string]*BoundListener {
	t.Helper()

	return startTestListenersWithConfig(t, &config.FileSettings{Server: &config.ServerSection{HTTPListeners: listeners}}, routes)
}

// startTestListenersWithConfig starts an app over the listeners of cfg and returns the bound listeners by name.
func startTestListenersWithConfig(t *testing.T, cfg *config.FileSettings, routes RouteSetups) map[string]*BoundListener {
	t.Helper()

	gin.SetMode(gin.TestMode)

	runner := &capturingRunner{}
	deps := HTTPDeps{Cfg: cfg, Logger: slog.New(slog.DiscardHandler)}

	app := NewDefaultHTTPApp(deps)
	app.Bootstrap = noopBootstrap{}
	app.TransportRunner = runner

	if err := app.Start(t.Context(), routes, nil); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	result := make(map[string]*BoundListener, len(runner.bound))

	for _, bound := range runner.bound {
		t.Cleanup(bound.close)
		result[bound.Listener().Name()] = bound
	}

	return result
}

// statusOf serves one request through a bound listener handler.
func statusOf(bound *BoundListener, path string) int {
	recorder := httptest.NewRecorder()
	bound.server.Handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))

	return recorder.Code
}

// pathRoute registers a GET route that answers 200.
func pathRoute(path string) func(*gin.Engine) {
	return func(engine *gin.Engine) {
		engine.GET(path, func(ctx *gin.Context) { ctx.String(http.StatusOK, tenancy.TenantFrom(ctx)) })
	}
}

func TestListenerSetServesDisjointRouteGroups(t *testing.T) {
	bound := startTestListeners(t, map[string]*config.RuntimeHTTPListenerSection{
		"public":   {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleHealth}},
		"internal": {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleMetrics, config.HTTPListenerRoleAuth}},
	}, RouteSetups{
		Health:      pathRoute("/ping"),
		Metrics:     pathRoute("/metrics"),
		Backchannel: pathRoute("/api/v1/auth/json"),
	})

	tests := []struct {
		listener string
		path     string
		want     int
	}{
		{listener: "public", path: "/ping", want: http.StatusOK},
		{listener: "public", path: "/metrics", want: http.StatusNotFound},
		{listener: "public", path: "/api/v1/auth/json", want: http.StatusNotFound},
		{listener: "internal", path: "/metrics", want: http.StatusOK},
		{listener: "internal", path: "/api/v1/auth/json", want: http.StatusOK},
		{listener: "internal", path: "/ping", want: http.StatusNotFound},
	}

	for _, test := range tests {
		if got := statusOf(bound[test.listener], test.path); got != test.want {
			t.Fatalf("%s %s = %d, want %d", test.listener, test.path, got, test.want)
		}
	}
}

func TestListenerSetBindsEveryListenerBeforeServing(t *testing.T) {
	bound := startTestListeners(t, map[string]*config.RuntimeHTTPListenerSection{
		"a": {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleHealth}},
		"b": {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleHealth}},
	}, RouteSetups{Health: pathRoute("/ping")})

	for name, listener := range bound {
		connection, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatalf("listener %s is not bound: %v", name, err)
		}

		_ = connection.Close()
	}
}

func TestListenerSetReturnsBindConflictAsError(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}

	t.Cleanup(func() { _ = occupied.Close() })

	cfg := &config.FileSettings{Server: &config.ServerSection{HTTPListeners: map[string]*config.RuntimeHTTPListenerSection{
		"a": {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleHealth}},
		"b": {Address: occupied.Addr().String(), Roles: []string{config.HTTPListenerRoleHealth}},
	}}}

	app := NewDefaultHTTPApp(HTTPDeps{Cfg: cfg, Logger: slog.New(slog.DiscardHandler)})
	app.Bootstrap = noopBootstrap{}
	app.TransportRunner = &capturingRunner{}

	if err = app.Start(t.Context(), RouteSetups{Health: pathRoute("/ping")}, nil); err == nil {
		t.Fatal("Start() error = nil, want the bind conflict of listener b")
	}
}

func TestListenerDefaultTenantIsVisibleToAuthRoutes(t *testing.T) {
	bound := startTestListeners(t, map[string]*config.RuntimeHTTPListenerSection{
		"internal": {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleAuth}, DefaultTenant: "acme"},
	}, RouteSetups{Backchannel: func(engine *gin.Engine) {
		engine.GET("/scope", func(ctx *gin.Context) {
			scope, _ := tenancy.ScopeFrom(ctx)
			ctx.String(http.StatusOK, scope.Listener+"/"+scope.DefaultTenant)
		})
	}})

	recorder := httptest.NewRecorder()
	bound["internal"].server.Handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/scope", nil))

	if recorder.Body.String() != "internal/acme" {
		t.Fatalf("scope = %q, want internal/acme", recorder.Body.String())
	}
}

// tenantOfHost serves one request with the given Host through a bound listener and returns the response body.
func tenantOfHost(bound *BoundListener, host string, path string) (int, string) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Host = host

	bound.server.Handler.ServeHTTP(recorder, request)

	return recorder.Code, recorder.Body.String()
}

func TestPinnedIDPListenerServesOnlyItsTenant(t *testing.T) {
	idpRoles := []string{config.HTTPListenerRoleIDP, config.HTTPListenerRoleHealth}
	cfg := (&config.FileSettings{Server: &config.ServerSection{HTTPListeners: map[string]*config.RuntimeHTTPListenerSection{
		"dispatched": {Address: "127.0.0.1:0", Roles: idpRoles},
		"pinned":     {Address: "127.0.0.1:0", Roles: idpRoles, Tenant: "acme"},
	}}}).WithTestTenantSet(config.NewTestTenantSet(true, map[string][]string{
		"acme":  {"login.acme.test"},
		"other": {"login.other.test"},
	}))

	idpTenants := make(map[string]int)
	bound := startTestListenersWithConfig(t, cfg, RouteSetups{
		Health: pathRoute("/scope"),
		IDPForTenant: func(tenant string) func(*gin.Engine) {
			idpTenants[tenant]++

			return nil
		},
	})

	tests := []struct {
		listener string
		host     string
		want     string
		code     int
	}{
		{listener: "pinned", host: "login.acme.test", code: http.StatusOK, want: "acme"},
		{listener: "pinned", host: "login.other.test", code: http.StatusOK, want: "acme"},
		{listener: "pinned", host: "unowned.test", code: http.StatusOK, want: "acme"},
		{listener: "dispatched", host: "login.other.test", code: http.StatusOK, want: "other"},
		{listener: "dispatched", host: "unowned.test", code: http.StatusOK, want: config.DefaultTenantName},
	}

	for _, test := range tests {
		code, body := tenantOfHost(bound[test.listener], test.host, "/scope")
		if code != test.code || (test.want != "" && body != test.want) {
			t.Fatalf("%s Host %s = %d %q, want %d %q", test.listener, test.host, code, body, test.code, test.want)
		}
	}

	want := map[string]int{"acme": 2, config.DefaultTenantName: 1, "other": 1}
	for tenant, count := range want {
		if idpTenants[tenant] != count {
			t.Fatalf("IdP setups per tenant = %v, want %v", idpTenants, want)
		}
	}
}

func TestPinnedListenerScopeBindsItsTenant(t *testing.T) {
	bound := startTestListeners(t, map[string]*config.RuntimeHTTPListenerSection{
		"pinned": {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleAuth}, Tenant: "acme"},
	}, RouteSetups{Backchannel: func(engine *gin.Engine) {
		engine.GET("/scope", func(ctx *gin.Context) {
			scope, _ := tenancy.ScopeFrom(ctx)
			bound, ok := scope.BoundTenant()
			ctx.String(http.StatusOK, scope.Listener+"/"+bound+"/"+strconv.FormatBool(ok))
		})
	}})

	if _, body := tenantOfHost(bound["pinned"], "login.other.test", "/scope"); body != "pinned/acme/true" {
		t.Fatalf("scope = %q, want pinned/acme/true", body)
	}
}

// TestStrictHostsRefuseOnlyIdPRoutesOfUnownedHosts serves the default tenant's own hosts and the host-independent
// route groups of an IdP listener under strict hosts, and answers 421 only for what an unowned host would reach
// beyond them. The IdP routes need a sealed frontend, so the unmatched path stands in for them; the engine of
// unclaimed hosts is built without the idp role and never registers them.
func TestStrictHostsRefuseOnlyIdPRoutesOfUnownedHosts(t *testing.T) {
	cfg := (&config.FileSettings{Server: &config.ServerSection{HTTPListeners: map[string]*config.RuntimeHTTPListenerSection{
		"public": {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleIDP, config.HTTPListenerRoleAuth, config.HTTPListenerRoleHealth}},
	}}}).WithTestTenantSet(config.NewTestTenantSet(true, map[string][]string{
		"acme": {"login.acme.test"},
	}).WithTestDefaultHosts("login.default.test"))

	idpTenants := make(map[string]int)
	bound := startTestListenersWithConfig(t, cfg, RouteSetups{
		Health:      pathRoute("/healthz"),
		Backchannel: pathRoute("/api/v1/auth/json"),
		IDPForTenant: func(tenant string) func(*gin.Engine) {
			idpTenants[tenant]++

			return nil
		},
	})

	tests := []struct {
		host string
		path string
		want string
		code int
	}{
		{host: "login.acme.test", path: "/healthz", code: http.StatusOK, want: "acme"},
		{host: "login.acme.test", path: "/login", code: http.StatusNotFound},
		{host: "login.default.test", path: "/healthz", code: http.StatusOK, want: config.DefaultTenantName},
		{host: "login.default.test", path: "/login", code: http.StatusNotFound},
		{host: "10.0.0.5:9443", path: "/healthz", code: http.StatusOK, want: config.DefaultTenantName},
		{host: "unowned.test", path: "/api/v1/auth/json", code: http.StatusOK, want: config.DefaultTenantName},
		{host: "unowned.test", path: "/login", code: http.StatusMisdirectedRequest},
	}

	for _, test := range tests {
		code, body := tenantOfHost(bound["public"], test.host, test.path)
		if code != test.code || (test.want != "" && body != test.want) {
			t.Fatalf("Host %s %s = %d %q, want %d %q", test.host, test.path, code, body, test.code, test.want)
		}
	}

	if want := map[string]int{"acme": 1, config.DefaultTenantName: 1}; len(idpTenants) != len(want) ||
		idpTenants["acme"] != 1 || idpTenants[config.DefaultTenantName] != 1 {
		t.Fatalf("IdP setups per tenant = %v, want %v: the engine of unclaimed hosts must not request IdP routes", idpTenants, want)
	}
}
