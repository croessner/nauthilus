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

// hostRouteCase is one request of a Host-dispatch test and the status and tenant it must reach.
type hostRouteCase struct {
	listener string
	host     string
	path     string
	want     string
	code     int
}

// idpHostRoles are the roles of the IdP listeners in Host-dispatch tests: the IdP next to host-independent groups.
var idpHostRoles = []string{config.HTTPListenerRoleIDP, config.HTTPListenerRoleAuth, config.HTTPListenerRoleHealth}

// startHostDispatchListeners starts the listeners over set and returns them with the IdP setups counted per tenant.
// The IdP setups register no routes: the IdP routes need a sealed frontend, so the unmatched path /login stands in
// for them, and an engine built without the idp role never requests them.
func startHostDispatchListeners(t *testing.T, listeners map[string]*config.RuntimeHTTPListenerSection, set *config.TenantSet) (map[string]*BoundListener, map[string]int) {
	t.Helper()

	cfg := (&config.FileSettings{Server: &config.ServerSection{HTTPListeners: listeners}}).WithTestTenantSet(set)
	idpTenants := make(map[string]int)
	bound := startTestListenersWithConfig(t, cfg, RouteSetups{
		Health:      pathRoute("/healthz"),
		Backchannel: pathRoute("/api/v1/auth/json"),
		IDPForTenant: func(tenant string) func(*gin.Engine) {
			idpTenants[tenant]++

			return nil
		},
	})

	return bound, idpTenants
}

// assertHostRoutes serves every case through its listener and checks status and tenant.
func assertHostRoutes(t *testing.T, bound map[string]*BoundListener, cases []hostRouteCase) {
	t.Helper()

	for _, test := range cases {
		code, body := tenantOfHost(bound[test.listener], test.host, test.path)
		if code != test.code || (test.want != "" && body != test.want) {
			t.Fatalf("%s Host %s %s = %d %q, want %d %q", test.listener, test.host, test.path, code, body, test.code, test.want)
		}
	}
}

// assertIDPSetups compares the IdP setups requested per tenant; the engine of unclaimed hosts must request none.
func assertIDPSetups(t *testing.T, got map[string]int, want map[string]int) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("IdP setups per tenant = %v, want %v", got, want)
	}

	for tenant, count := range want {
		if got[tenant] != count {
			t.Fatalf("IdP setups per tenant = %v, want %v", got, want)
		}
	}
}

// TestStrictHostsRefuseOnlyIdPRoutesOfUnownedHosts serves the default tenant's own hosts and the host-independent
// route groups of an IdP listener under strict hosts, and answers 421 only for what an unowned host would reach
// beyond them.
func TestStrictHostsRefuseOnlyIdPRoutesOfUnownedHosts(t *testing.T) {
	bound, idpTenants := startHostDispatchListeners(t, map[string]*config.RuntimeHTTPListenerSection{
		"public": {Address: "127.0.0.1:0", Roles: idpHostRoles},
	}, config.NewTestTenantSet(true, map[string][]string{"acme": {"login.acme.test"}}).WithTestDefaultHosts("login.default.test"))

	assertHostRoutes(t, bound, []hostRouteCase{
		{listener: "public", host: "login.acme.test", path: "/healthz", code: http.StatusOK, want: "acme"},
		{listener: "public", host: "login.acme.test", path: "/login", code: http.StatusNotFound},
		{listener: "public", host: "login.default.test", path: "/healthz", code: http.StatusOK, want: config.DefaultTenantName},
		{listener: "public", host: "login.default.test", path: "/login", code: http.StatusNotFound},
		{listener: "public", host: "10.0.0.5:9443", path: "/healthz", code: http.StatusOK, want: config.DefaultTenantName},
		{listener: "public", host: "unowned.test", path: "/api/v1/auth/json", code: http.StatusOK, want: config.DefaultTenantName},
		{listener: "public", host: "unowned.test", path: "/login", code: http.StatusMisdirectedRequest},
	})
	assertIDPSetups(t, idpTenants, map[string]int{"acme": 1, config.DefaultTenantName: 1})
}

// TestStrictHostsApplyWithoutNamedTenants keeps strict hosts in force when the default tenant is the only tenant:
// its own hosts reach the IdP, unknown hosts keep only the host-independent routes and get 421 for IdP routes, an
// IdP-only listener answers unknown hosts with 421 throughout, and a listener pinned to the default tenant keeps
// serving every Host.
func TestStrictHostsApplyWithoutNamedTenants(t *testing.T) {
	bound, idpTenants := startHostDispatchListeners(t, map[string]*config.RuntimeHTTPListenerSection{
		"public":  {Address: "127.0.0.1:0", Roles: idpHostRoles},
		"pinned":  {Address: "127.0.0.1:0", Roles: idpHostRoles, Tenant: config.DefaultTenantName},
		"idponly": {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleIDP}},
	}, config.NewTestTenantSet(true, map[string][]string{}).WithTestDefaultHosts("login.default.test"))

	assertHostRoutes(t, bound, []hostRouteCase{
		{listener: "public", host: "login.default.test", path: "/healthz", code: http.StatusOK, want: config.DefaultTenantName},
		{listener: "public", host: "LOGIN.default.test:443", path: "/login", code: http.StatusNotFound},
		{listener: "public", host: "unowned.test", path: "/healthz", code: http.StatusOK, want: config.DefaultTenantName},
		{listener: "public", host: "unowned.test", path: "/api/v1/auth/json", code: http.StatusOK, want: config.DefaultTenantName},
		{listener: "public", host: "unowned.test", path: "/login", code: http.StatusMisdirectedRequest},
		{listener: "pinned", host: "unowned.test", path: "/healthz", code: http.StatusOK, want: config.DefaultTenantName},
		{listener: "pinned", host: "unowned.test", path: "/login", code: http.StatusNotFound},
		{listener: "idponly", host: "login.default.test", path: "/login", code: http.StatusNotFound},
		{listener: "idponly", host: "unowned.test", path: "/healthz", code: http.StatusMisdirectedRequest},
		{listener: "idponly", host: "unowned.test", path: "/login", code: http.StatusMisdirectedRequest},
	})
	assertIDPSetups(t, idpTenants, map[string]int{config.DefaultTenantName: 3})
}

// TestLenientHostsWithoutNamedTenantsServeEveryHost keeps the single default-tenant engine without strict hosts.
func TestLenientHostsWithoutNamedTenantsServeEveryHost(t *testing.T) {
	bound, idpTenants := startHostDispatchListeners(t, map[string]*config.RuntimeHTTPListenerSection{
		"public": {Address: "127.0.0.1:0", Roles: idpHostRoles},
	}, config.NewTestTenantSet(false, map[string][]string{}).WithTestDefaultHosts("login.default.test"))

	assertHostRoutes(t, bound, []hostRouteCase{
		{listener: "public", host: "unowned.test", path: "/healthz", code: http.StatusOK, want: config.DefaultTenantName},
		{listener: "public", host: "unowned.test", path: "/login", code: http.StatusNotFound},
	})
	assertIDPSetups(t, idpTenants, map[string]int{config.DefaultTenantName: 1})
}
