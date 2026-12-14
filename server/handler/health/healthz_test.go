// Copyright (C) 2024 Christian Rößner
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

package health

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/backend/priorityqueue"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redismock/v9"
)

func TestReadinessCheckUsesTestBackend(t *testing.T) {
	gin.SetMode(gin.TestMode)
	core.InitPassDBResultPool()
	util.SetDefaultEnvironment(config.NewTestEnvironmentConfig())

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/healthz", nil)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	deps := HealthzDeps{
		Cfg:         &config.FileSettings{Server: &config.ServerSection{}},
		Logger:      logger,
		BackendName: "healthz-test",
	}

	ReadinessCheck(ctx, deps)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", recorder.Code)
	}

	var result HealthzResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}

	if result.Status != healthzStatusUp {
		t.Fatalf("expected status %q, got %q", healthzStatusUp, result.Status)
	}

	check := result.Checks["test_backend"]
	if check == nil {
		t.Fatalf("expected test_backend check to be present")
	}

	if check.Status != healthzStatusUp {
		t.Fatalf("expected test_backend status %q, got %q", healthzStatusUp, check.Status)
	}
}

func TestReadinessCheckIgnoresInformationalChecks(t *testing.T) {
	deps, redisMock := readinessInformationalDeps(t)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/healthz", nil)

	ReadinessCheck(ctx, deps)
	assertReadinessInformationalResponse(t, recorder, redisMock)
}

// readinessInformationalDeps prepares readiness dependencies with failing informational checks.
func readinessInformationalDeps(t *testing.T) (HealthzDeps, redismock.ClientMock) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	core.InitPassDBResultPool()

	cfg := readinessInformationalConfig(t)
	util.SetDefaultEnvironment(config.NewTestEnvironmentConfig())

	redisDB, redisMock := redismock.NewClientMock()
	if redisDB == nil || redisMock == nil {
		t.Fatalf("failed to create redis mock")
	}

	redisMock.ExpectPing().SetErr(errors.New("redis down"))
	redisMock.ExpectPing().SetErr(errors.New("redis down"))

	return HealthzDeps{
		Cfg:         cfg,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		BackendName: "healthz-test",
		Redis:       rediscli.NewTestClient(redisDB),
	}, redisMock
}

// readinessInformationalConfig builds LDAP-enabled config with no LDAP targets.
func readinessInformationalConfig(t *testing.T) *config.FileSettings {
	t.Helper()

	backend := &config.Backend{}
	if err := backend.Set(definitions.BackendLDAPName); err != nil {
		t.Fatalf("failed to set ldap backend: %v", err)
	}

	return &config.FileSettings{
		Server: &config.ServerSection{Backends: []*config.Backend{backend}},
		LDAP:   &config.LDAPSection{Config: &config.LDAPConf{ServerURIs: []string{}}},
	}
}

// assertReadinessInformationalResponse verifies readiness ignores informational failures.
func assertReadinessInformationalResponse(t *testing.T, recorder *httptest.ResponseRecorder, redisMock redismock.ClientMock) {
	t.Helper()

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", recorder.Code)
	}

	if err := redisMock.ExpectationsWereMet(); err != nil {
		t.Fatalf("redis expectations not met: %v", err)
	}

	var result HealthzResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}

	if result.Status != healthzStatusUp {
		t.Fatalf("expected status %q, got %q", healthzStatusUp, result.Status)
	}

	assertHealthzCheckStatus(t, result, "redis_write", healthzStatusDown)
	assertHealthzCheckStatus(t, result, "redis_read", healthzStatusDown)
	assertHealthzCheckStatus(t, result, "ldap", healthzStatusDown)
}

// assertHealthzCheckStatus verifies one named health check status.
func assertHealthzCheckStatus(t *testing.T, result HealthzResult, name string, want string) {
	t.Helper()

	check := result.Checks[name]
	if check == nil {
		t.Fatalf("expected %s check to be present", name)
	}

	if check.Status != want {
		t.Fatalf("expected %s status %q, got %q", name, want, check.Status)
	}
}

func TestReadinessCheckFailsWhileLDAPWorkersStopTakingRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	core.InitPassDBResultPool()
	util.SetDefaultEnvironment(config.NewTestEnvironmentConfig())

	previous := ldapQueueStallLimit
	ldapQueueStallLimit = func(config.File) time.Duration { return 0 }

	t.Cleanup(func() { ldapQueueStallLimit = previous })

	const pool = "healthz-stall-test"

	priorityqueue.LDAPQueue.AddPoolName(pool)
	priorityqueue.LDAPQueue.Push(&bktype.LDAPRequest{
		PoolName: pool, LDAPReplyChan: make(chan *bktype.LDAPReply, 1), HTTPClientContext: context.Background(),
	}, 1)

	t.Cleanup(func() { _ = priorityqueue.LDAPQueue.Pop(pool) })

	time.Sleep(time.Millisecond)

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/healthz", nil)

	ReadinessCheck(ctx, HealthzDeps{
		Cfg:         readinessInformationalConfig(t),
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		BackendName: "healthz-test",
	})

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status 503 for a stalled LDAP queue, got %d", recorder.Code)
	}

	var result HealthzResult
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}

	assertHealthzCheckStatus(t, result, "ldap_queue", healthzStatusDown)
}

// TestManagedStoreCheckDegradesAndNeverFails verifies the readiness view of the managed resource store: absent
// while the store is off, up while it answers, and degraded, not down, while it does not, because the process
// keeps serving from its last index.
func TestManagedStoreCheckDegradesAndNeverFails(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	answering := managedstore.Status{LastContact: now.Add(-2 * time.Second), AppliedRevision: 42, Synchronized: true, Connected: true}
	away := managedstore.Status{
		LastContact: now.Add(-5 * time.Minute), AppliedRevision: 42, Synchronized: true,
		SkippedRecords: 1,
	}

	tests := map[string]struct {
		source      managedstore.StatusSource
		before      string
		wantCheck   string
		wantOverall string
		wantAge     int64
	}{
		"no source":           {before: healthzStatusUp, wantOverall: healthzStatusUp},
		"store off":           {source: func() (managedstore.Status, bool) { return managedstore.Status{}, false }, before: healthzStatusUp, wantOverall: healthzStatusUp},
		"store answers":       {source: func() (managedstore.Status, bool) { return answering, true }, before: healthzStatusUp, wantCheck: healthzStatusUp, wantOverall: healthzStatusUp, wantAge: 2},
		"store away":          {source: func() (managedstore.Status, bool) { return away, true }, before: healthzStatusUp, wantCheck: healthzStatusDegraded, wantOverall: healthzStatusDegraded, wantAge: 300},
		"store away and down": {source: func() (managedstore.Status, bool) { return away, true }, before: healthzStatusDown, wantCheck: healthzStatusDegraded, wantOverall: healthzStatusDown, wantAge: 300},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			result := &HealthzResult{Status: test.before, Checks: map[string]*HealthzCheck{}}
			checkManagedStore(HealthzDeps{ManagedStore: test.source}, now, result)

			if result.Status != test.wantOverall {
				t.Fatalf("overall status = %q, want %q", result.Status, test.wantOverall)
			}

			check := result.Checks["managed_store"]
			if test.wantCheck == "" {
				if check != nil {
					t.Fatalf("check = %+v, want none", check)
				}

				return
			}

			if check == nil || check.Status != test.wantCheck || check.Meta[healthzMetaAgeSeconds] != test.wantAge ||
				check.Meta[healthzMetaAppliedRevision] != int64(42) || (check.Status == healthzStatusUp) != (check.Error == "") {
				t.Fatalf("check = %+v, want status %q with age %d", check, test.wantCheck, test.wantAge)
			}
		})
	}
}
