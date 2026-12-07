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

	gin.SetMode(gin.TestMode)

	cfg := &config.FileSettings{Server: &config.ServerSection{HTTPListeners: listeners}}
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
