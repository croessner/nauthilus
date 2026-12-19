// Copyright (C) 2026 Christian Roessner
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

package backend

import (
	"bytes"
	"context"
	stderrors "errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/lualib/vmpool"
)

// luaBackendReplyTimeout bounds how long a test waits for the worker to answer a request.
const luaBackendReplyTimeout = 5 * time.Second

// TestLuaVMAcquireFailureAnswersRequest pins that a Lua backend request that cannot borrow a VM receives an error
// reply instead of leaving its caller blocked on the reply channel, and that the warning names the request session.
func TestLuaVMAcquireFailureAnswersRequest(t *testing.T) {
	cfg := &config.FileSettings{Server: &config.ServerSection{}}
	pool := vmpool.NewManager().GetOrCreate("backend:session-test", vmpool.PoolOptions{MaxVMs: 1, Config: cfg})

	held, err := pool.AcquireLease(t.Context())
	if err != nil {
		t.Fatalf("AcquireLease() error = %v", err)
	}

	defer held.Release()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	var buf bytes.Buffer

	request := &bktype.LuaRequest{
		CommonRequest: &lualib.CommonRequest{Session: "luaAcquireSessionGUID"},
		LuaReplyChan:  make(chan *lualib.LuaBackendResult),
	}

	result := runLuaBackendRequest(t, func() {
		handleLuaRequest(ctx, cfg, slog.New(slog.NewJSONHandler(&buf, nil)), nil, request, nil, pool)
	}, request.LuaReplyChan)

	if !stderrors.Is(result.Err, context.Canceled) {
		t.Fatalf("reply error = %v, want context.Canceled", result.Err)
	}

	line := logLineContaining(buf.String(), "lua_vm_acquire_failed")
	if !strings.Contains(line, `"session":"luaAcquireSessionGUID"`) {
		t.Fatalf("acquire failure log = %q, want session luaAcquireSessionGUID in %s", line, buf.String())
	}
}

// panicInLeaseConfig panics on the second server-section read. The handler reads it once before the VM lease (the
// script timeout) and again inside it when the request table is set up, so the panic happens after the VM was
// acquired. A further read before the lease would panic outside the recovery and fail the test run loudly.
type panicInLeaseConfig struct {
	config.File
	reads *int
}

// GetServer panics on its second call to stand in for any defect in the request handling after the VM lease.
func (c panicInLeaseConfig) GetServer() *config.ServerSection {
	*c.reads++
	if *c.reads > 1 {
		panic("server section read inside the lease")
	}

	return c.File.GetServer()
}

// TestLuaBackendPanicAnswersRequest pins that a request that panics after the VM lease still receives an error
// reply; the lease recovers the panic, so without a reply the caller would block forever.
func TestLuaBackendPanicAnswersRequest(t *testing.T) {
	cfg, program := prepareLuaBackendProgram(t, `
function nauthilus_backend_list_accounts(request)
    return 0, {}
end
`)
	pool := vmpool.NewManager().GetOrCreate("backend:panic-test", vmpool.PoolOptions{MaxVMs: 1, Config: cfg})

	request := &bktype.LuaRequest{
		Command:       definitions.LuaCommandListAccounts,
		Context:       lualib.NewContext(),
		CommonRequest: &lualib.CommonRequest{Session: "luaPanicSessionGUID"},
		LuaReplyChan:  make(chan *lualib.LuaBackendResult),
	}

	var (
		buf   bytes.Buffer
		reads int
	)

	result := runLuaBackendRequest(t, func() {
		handleLuaRequest(t.Context(), panicInLeaseConfig{File: cfg, reads: &reads}, slog.New(slog.NewJSONHandler(&buf, nil)), nil, request, program, pool)
	}, request.LuaReplyChan)

	if !stderrors.Is(result.Err, errors.ErrBackendLua) || !strings.Contains(result.Err.Error(), luaBackendNoResultDetail) {
		t.Fatalf("reply error = %v, want %v with detail %q", result.Err, errors.ErrBackendLua, luaBackendNoResultDetail)
	}

	line := logLineContaining(buf.String(), "lua_backend_no_result")
	if !strings.Contains(line, `"session":"luaPanicSessionGUID"`) {
		t.Fatalf("no-result log = %q, want session luaPanicSessionGUID in %s", line, buf.String())
	}

	assertLuaVMPoolSlotFree(t, pool)
}

// assertLuaVMPoolSlotFree verifies that the lease was returned, so a recovered panic does not leak the only VM slot.
func assertLuaVMPoolSlotFree(t *testing.T, pool *vmpool.Pool) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), luaBackendReplyTimeout)
	defer cancel()

	lease, err := pool.AcquireLease(ctx)
	if err != nil {
		t.Fatalf("AcquireLease() after recovered panic error = %v, want the released VM slot", err)
	}

	lease.Release()
}

// runLuaBackendRequest runs handle in a worker goroutine and returns its reply, failing when none arrives in time.
func runLuaBackendRequest(t *testing.T, handle func(), replies <-chan *lualib.LuaBackendResult) *lualib.LuaBackendResult {
	t.Helper()

	done := make(chan struct{})

	go func() {
		defer close(done)

		handle()
	}()

	select {
	case result := <-replies:
		<-done

		return result
	case <-done:
		t.Fatal("Lua backend worker returned without answering the request")
	case <-time.After(luaBackendReplyTimeout):
		t.Fatal("Lua backend request did not receive a reply")
	}

	return nil
}

// prepareLuaBackendProgram seals and compiles one backend script for a direct handleLuaRequest call.
func prepareLuaBackendProgram(t *testing.T, source string) (*config.FileSettings, *preparedLuaBackendProgram) {
	t.Helper()

	scriptPath := filepath.Join(t.TempDir(), "backend.lua")
	if err := os.WriteFile(scriptPath, []byte(source), 0o600); err != nil {
		t.Fatalf("write backend script: %v", err)
	}

	cfg := &config.FileSettings{
		Server: &config.ServerSection{},
		Lua:    &config.LuaSection{Config: &config.LuaConf{BackendScriptPath: scriptPath}},
	}
	if _, err := config.EnsureArtifactSnapshot(cfg); err != nil {
		t.Fatalf("EnsureArtifactSnapshot() error = %v", err)
	}

	program, err := preparedLuaBackendScript(cfg, t.Name(), scriptPath, nil)
	if err != nil {
		t.Fatalf("preparedLuaBackendScript() error = %v", err)
	}

	return cfg, program
}

// logLineContaining returns the first log line that contains marker.
func logLineContaining(output string, marker string) string {
	for line := range strings.SplitSeq(output, "\n") {
		if strings.Contains(line, marker) {
			return line
		}
	}

	return ""
}
