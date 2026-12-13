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

package core

import (
	"context"
	stderrors "errors"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	serr "github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/gin-gonic/gin"
)

func TestMain(m *testing.M) {
	// Provide a minimal test configuration to avoid panics from config.GetFile()
	config.SetTestEnvironmentConfig(config.NewTestEnvironmentConfig())
	config.SetTestFile(&config.FileSettings{Server: &config.ServerSection{}})
	log.SetupLogging(definitions.LogLevelNone, false, false, false, "test")

	InitPassDBResultPool()
	os.Exit(m.Run())
}

func TestVerifyPasswordPipeline_AllConfigErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)

	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)

	a := &AuthState{Runtime: AuthRuntime{GUID: "cfg-err"}}

	b0 := &PassDBMap{backend: definitions.BackendLDAP, fn: func(_ *AuthState) (*PassDBResult, error) { return nil, serr.ErrLDAPConfig }}
	b1 := &PassDBMap{backend: definitions.BackendLua, fn: func(_ *AuthState) (*PassDBResult, error) { return nil, serr.ErrLuaConfig }}

	_, err := VerifyPasswordPipeline(ctx, a, []*PassDBMap{b0, b1})
	if !stderrors.Is(err, serr.ErrAllBackendConfigError) {
		t.Fatalf("expected ErrAllBackendConfigError, got %v", err)
	}
}

func TestVerifyPasswordPipeline_NoBackends(t *testing.T) {
	gin.SetMode(gin.TestMode)

	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)

	a := &AuthState{Runtime: AuthRuntime{GUID: "no-backends"}}

	_, err := VerifyPasswordPipeline(ctx, a, []*PassDBMap{})
	if !stderrors.Is(err, serr.ErrAllBackendConfigError) {
		t.Fatalf("expected ErrAllBackendConfigError for no backends, got %v", err)
	}
}

func TestVerifyPasswordPipeline_CanceledRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)

	w := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(w)

	reqCtx, cancel := context.WithCancel(context.Background())
	cancel()

	ctx.Request = httptest.NewRequest("POST", "/auth", nil).WithContext(reqCtx)

	called := false
	a := &AuthState{
		deps: AuthDeps{
			Cfg:    config.GetFile(),
			Logger: log.GetLogger(),
		},
		Request: AuthRequest{
			HTTPClientContext: ctx,
			HTTPClientRequest: ctx.Request,
		},
		Runtime: AuthRuntime{
			GUID: "ctx-canceled",
		},
	}

	passDB := &PassDBMap{
		backend: definitions.BackendLDAP,
		fn: func(_ *AuthState) (*PassDBResult, error) {
			called = true

			return GetPassDBResultFromPool(), nil
		},
	}

	_, err := VerifyPasswordPipeline(ctx, a, []*PassDBMap{passDB})
	if !stderrors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if called {
		t.Fatal("expected canceled request to stop before backend execution")
	}
}

// TestVerifyPasswordPipelineStartsEachBackendInTheMasterLookup pins that every backend of the chain looks up the master
// of a master-user login first. handleMasterUserMode switches the lookup mode on every call, so a backend that did not
// find the master left the mode switched, and the next backend looked up the target with the master's password.
func TestVerifyPasswordPipelineStartsEachBackendInTheMasterLookup(t *testing.T) {
	gin.SetMode(gin.TestMode)

	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest("POST", "/auth", nil)

	cfg := &config.FileSettings{Server: &config.ServerSection{
		MasterUser: config.MasterUser{Enabled: true, UserFormat: config.DefaultMasterUserFormat},
	}}

	auth := &AuthState{
		deps:    AuthDeps{Cfg: cfg, Logger: log.GetLogger()},
		Request: AuthRequest{Username: "target@example.test*admin@example.test", HTTPClientContext: ctx, HTTPClientRequest: ctx.Request},
		Runtime: AuthRuntime{GUID: "master-chain"},
	}

	lookups := make([]string, 0, 2)
	masterNotFound := func(auth *AuthState) (*PassDBResult, error) {
		lookups = append(lookups, auth.handleMasterUserMode())

		return GetPassDBResultFromPool(), nil
	}

	passDBs := []*PassDBMap{
		{backend: definitions.BackendLDAP, fn: masterNotFound},
		{backend: definitions.BackendLua, fn: masterNotFound},
	}

	if _, err := VerifyPasswordPipeline(ctx, auth, passDBs); err != nil {
		t.Fatalf("VerifyPasswordPipeline() error = %v", err)
	}

	for index, lookup := range lookups {
		if lookup != "admin@example.test" {
			t.Fatalf("backend %d looked up %q, want the master", index, lookup)
		}
	}

	if len(lookups) != len(passDBs) {
		t.Fatalf("backend lookups = %d, want %d", len(lookups), len(passDBs))
	}
}
