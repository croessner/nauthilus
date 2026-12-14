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

package v1

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/app/reloadfx"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/pluginruntime"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

const (
	configTestStatusPath   = "/api/v1/config/status"
	configTestValidatePath = "/api/v1/config/validate"
	configTestReloadPath   = "/api/v1/config/reload"
)

type configContextKey struct{}

// configControllerSpy records the calls of the configuration routes and returns injected reports.
type configControllerSpy struct {
	reloadCtx  context.Context
	last       *reloadfx.Report
	report     reloadfx.Report
	generation uint64
	reloads    int
	validates  int
}

// ReloadWithReport records one reload and the context it ran under.
func (s *configControllerSpy) ReloadWithReport(ctx context.Context) reloadfx.Report {
	s.reloads++
	s.reloadCtx = ctx

	return s.report
}

// Validate records one validation.
func (s *configControllerSpy) Validate(context.Context) reloadfx.Report {
	s.validates++

	return s.report
}

// LastReload returns the injected last reload, if any.
func (s *configControllerSpy) LastReload() (reloadfx.Report, bool) {
	if s.last == nil {
		return reloadfx.Report{}, false
	}

	return *s.last, true
}

// Generation returns the injected active generation.
func (s *configControllerSpy) Generation() uint64 {
	return s.generation
}

// setupConfigRouter builds the protected management route shape for the configuration routes. The caller holds
// the given scopes; a nil spy registers the routes without a controller.
func setupConfigRouter(spy *configControllerSpy, scopes []string, middlewares ...gin.HandlerFunc) *gin.Engine {
	gin.SetMode(gin.TestMode)

	d := newOIDCSessionsTestDeps(nil)
	router := gin.New()
	router.Use(gin.Recovery())
	router.Use(middlewares...)

	group := router.Group("/api/v1")
	group.Use(oidcbearer.Middleware(newOIDCSessionsTokenValidator(scopes...), d.Cfg, d.Logger))

	var controller ConfigController
	if spy != nil {
		controller = spy
	}

	NewConfigAPI(controller, d.Logger).Register(group)

	return router
}

// serveConfigRequest sends one authenticated request to a configuration route.
func serveConfigRequest(router http.Handler, method string, path string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, nil)
	request.Header.Set("Authorization", "Bearer token")

	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	return response
}

func TestConfigAPISeparatesReadFromWriteScope(t *testing.T) {
	routes := []struct {
		method string
		path   string
		write  bool
	}{
		{method: http.MethodGet, path: configTestStatusPath},
		{method: http.MethodPost, path: configTestValidatePath, write: true},
		{method: http.MethodPost, path: configTestReloadPath, write: true},
	}

	callers := []struct {
		scope string
		read  bool
		write bool
	}{
		{scope: definitions.ScopeConfigRead, read: true},
		{scope: definitions.ScopeConfigWrite, read: true, write: true},
		{scope: definitions.ScopeAdmin, read: true, write: true},
		{scope: definitions.ScopeSecurity},
		{scope: definitions.ScopeAuthenticate},
	}

	for _, caller := range callers {
		for _, route := range routes {
			t.Run(caller.scope+" "+route.path, func(t *testing.T) {
				spy := &configControllerSpy{report: reloadfx.Report{Outcome: reloadfx.OutcomeApplied}}
				response := serveConfigRequest(setupConfigRouter(spy, []string{caller.scope}), route.method, route.path)

				allowed := caller.read
				if route.write {
					allowed = caller.write
				}

				if allowed {
					assert.Equal(t, http.StatusOK, response.Code)

					return
				}

				assert.Equal(t, http.StatusForbidden, response.Code)
				assert.Zero(t, spy.reloads+spy.validates)
			})
		}
	}
}

func TestConfigAPIRequiresAuthentication(t *testing.T) {
	spy := &configControllerSpy{}
	router := setupConfigRouter(spy, []string{definitions.ScopeAdmin})

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, configTestReloadPath, nil))

	assert.Equal(t, http.StatusUnauthorized, response.Code)
	assert.Zero(t, spy.reloads)
}

func TestConfigAPIStatusReportsGenerationAndLastReload(t *testing.T) {
	spy := &configControllerSpy{generation: 4}
	router := setupConfigRouter(spy, []string{definitions.ScopeConfigWrite})

	response := serveConfigRequest(router, http.MethodGet, configTestStatusPath)
	assert.Equal(t, http.StatusOK, response.Code)
	assert.JSONEq(t, `{"generation":4}`, response.Body.String())

	spy.last = &reloadfx.Report{
		Err:            errors.Join(errors.New("first reason"), errors.New("second reason")),
		RestartClasses: []string{"backend order"},
		StartedAt:      time.Date(2026, 12, 14, 9, 30, 0, 0, time.FixedZone("CET", 3600)),
		Duration:       1500 * time.Millisecond,
		Generation:     4,
		Outcome:        reloadfx.OutcomeRestartRequired,
	}

	response = serveConfigRequest(router, http.MethodGet, configTestStatusPath)
	assert.Equal(t, http.StatusOK, response.Code)
	assert.JSONEq(t, `{
		"generation": 4,
		"last_reload": {
			"outcome": "restart_required",
			"generation": 4,
			"started_at": "2026-12-14T08:30:00Z",
			"duration_seconds": 1.5,
			"restart_classes": ["backend order"],
			"errors": ["first reason", "second reason"]
		}
	}`, response.Body.String())

	// The read scope learns the outcome and the restart classes, but not the reasons.
	reader := setupConfigRouter(spy, []string{definitions.ScopeConfigRead})

	response = serveConfigRequest(reader, http.MethodGet, configTestStatusPath)
	assert.Equal(t, http.StatusOK, response.Code)
	assert.JSONEq(t, `{
		"generation": 4,
		"last_reload": {
			"outcome": "restart_required",
			"generation": 4,
			"started_at": "2026-12-14T08:30:00Z",
			"duration_seconds": 1.5,
			"restart_classes": ["backend order"]
		}
	}`, response.Body.String())
}

func TestConfigAPIMapsOutcomeToStatus(t *testing.T) {
	tests := []struct {
		report reloadfx.Report
		name   string
		want   int
	}{
		{name: "applied", report: reloadfx.Report{Outcome: reloadfx.OutcomeApplied}, want: http.StatusOK},
		{name: "valid", report: reloadfx.Report{Outcome: reloadfx.OutcomeValid}, want: http.StatusOK},
		{
			name:   "applied with errors",
			report: reloadfx.Report{Outcome: reloadfx.OutcomeAppliedWithErrors, Err: errors.New("component failed")},
			want:   http.StatusOK,
		},
		{
			name:   "restart required",
			report: reloadfx.Report{Outcome: reloadfx.OutcomeRestartRequired, Err: errors.New("restart")},
			want:   http.StatusConflict,
		},
		{
			name:   "rejected",
			report: reloadfx.Report{Outcome: reloadfx.OutcomeRejected, Err: errors.New("invalid")},
			want:   http.StatusUnprocessableEntity,
		},
	}

	for _, test := range tests {
		for _, path := range []string{configTestValidatePath, configTestReloadPath} {
			t.Run(test.name+" "+path, func(t *testing.T) {
				spy := &configControllerSpy{report: test.report}
				response := serveConfigRequest(setupConfigRouter(spy, []string{definitions.ScopeConfigWrite}), http.MethodPost, path)

				assert.Equal(t, test.want, response.Code)

				var body configReportResponse

				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode the report: %v", err)
				}

				assert.Equal(t, string(test.report.Outcome), body.Outcome)
				assert.NotNil(t, body.RestartClasses)
				assert.NotNil(t, body.Errors)
				assert.Equal(t, 1, spy.reloads+spy.validates)
			})
		}
	}
}

func TestConfigAPIAnswersUnavailableValidationWithoutAReport(t *testing.T) {
	spy := &configControllerSpy{
		report: reloadfx.Report{Outcome: reloadfx.OutcomeRejected, Err: reloadfx.ErrValidationUnavailable},
	}
	router := setupConfigRouter(spy, []string{definitions.ScopeConfigWrite})

	response := serveConfigRequest(router, http.MethodPost, configTestValidatePath)

	assert.Equal(t, http.StatusServiceUnavailable, response.Code)
	assert.JSONEq(t, `{"error":"configuration validation is not available"}`, response.Body.String())

	// A plugin runtime that is starting or stopping cannot judge a candidate either; the document is not invalid.
	spy.report.Err = errors.Join(pluginruntime.ErrNotReady, errors.New("second reason"))

	for _, path := range []string{configTestValidatePath, configTestReloadPath} {
		response = serveConfigRequest(router, http.MethodPost, path)

		assert.Equal(t, http.StatusServiceUnavailable, response.Code)
		assert.JSONEq(t, `{"error":"plugin runtime is not ready; second reason"}`, response.Body.String())
	}

	// Once the candidate is published the caller needs the report, whatever failed afterwards.
	spy.report = reloadfx.Report{Outcome: reloadfx.OutcomeAppliedWithErrors, Err: pluginruntime.ErrNotReady}

	response = serveConfigRequest(router, http.MethodPost, configTestReloadPath)
	assert.Equal(t, http.StatusOK, response.Code)
}

func TestConfigAPIReloadSurvivesACanceledRequest(t *testing.T) {
	spy := &configControllerSpy{report: reloadfx.Report{Outcome: reloadfx.OutcomeApplied}}
	router := setupConfigRouter(spy, []string{definitions.ScopeConfigWrite})

	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), configContextKey{}, "kept"))
	cancel()

	request := httptest.NewRequest(http.MethodPost, configTestReloadPath, nil).WithContext(ctx)
	request.Header.Set("Authorization", "Bearer token")

	router.ServeHTTP(httptest.NewRecorder(), request)

	if spy.reloads != 1 {
		t.Fatalf("reloads = %d, want 1", spy.reloads)
	}

	assert.NoError(t, spy.reloadCtx.Err(), "the reload must not inherit the cancellation of the request")
	assert.Equal(t, "kept", spy.reloadCtx.Value(configContextKey{}))
}

func TestConfigAPIRefusesTenantListenersAndMissingControl(t *testing.T) {
	routes := map[string]string{
		configTestStatusPath:   http.MethodGet,
		configTestValidatePath: http.MethodPost,
		configTestReloadPath:   http.MethodPost,
	}

	tenantBound := map[string]tenancy.Scope{
		"pinned listener":    {Listener: "mail-acme", Tenant: "acme", Pinned: true},
		"host-bound tenant":  {Listener: "public", Tenant: "acme", HostBound: true},
		"listener of tenant": {Listener: "public", Tenant: "acme"},
	}

	for path, method := range routes {
		for name, scope := range tenantBound {
			t.Run(name+" "+path, func(t *testing.T) {
				spy := &configControllerSpy{report: reloadfx.Report{Outcome: reloadfx.OutcomeApplied}}
				router := setupConfigRouter(spy, []string{definitions.ScopeAdmin}, tenancy.Middleware(scope))

				response := serveConfigRequest(router, method, path)

				// A tenant that merely is the default of its listener owns no request; the entry point stays
				// process-wide.
				if _, bound := scope.BoundTenant(); !bound {
					assert.Equal(t, http.StatusOK, response.Code)

					return
				}

				assert.Equal(t, http.StatusForbidden, response.Code)
				assert.Contains(t, response.Body.String(), apiResponseConfigTenantBound)
				assert.Zero(t, spy.reloads+spy.validates)
			})
		}

		t.Run("no controller "+path, func(t *testing.T) {
			response := serveConfigRequest(setupConfigRouter(nil, []string{definitions.ScopeAdmin}), method, path)

			assert.Equal(t, http.StatusServiceUnavailable, response.Code)
			assert.Contains(t, response.Body.String(), apiResponseConfigControlUnavailable)
		})
	}
}
