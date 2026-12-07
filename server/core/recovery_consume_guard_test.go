// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/redis/go-redis/v9"
)

// newRecoveryGuardTestRequest returns a Lua-backend request for alice whose Redis is server.
func newRecoveryGuardTestRequest(server *miniredis.Miniredis) *AuthState {
	cfg := &config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "nt:"}}}
	redisClient := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: server.Addr()}))
	auth := NewAuthStateFromContextWithDeps(nil, AuthDeps{Cfg: cfg, Logger: slog.Default(), Redis: redisClient}).(*AuthState)
	auth.Runtime.AccountName = "alice"
	auth.Runtime.UsedPassDBBackend = definitions.BackendLua
	auth.Runtime.BackendName = definitions.DefaultBackendName

	return auth
}

// TestRecoveryConsumeGuardGivesUpOnABusyIdentity fails a consumption whose identity stays guarded by another request
// instead of reading the codes unguarded, and lets only the token holder renew or release the guard.
func TestRecoveryConsumeGuardGivesUpOnABusyIdentity(t *testing.T) {
	server := miniredis.RunT(t)

	holder := newRecoveryConsumeGuard(newRecoveryGuardTestRequest(server))
	if err := holder.acquire(context.Background()); err != nil {
		t.Fatalf("holder acquire() error = %v", err)
	}

	waiter := newRecoveryConsumeGuard(newRecoveryGuardTestRequest(server))
	waiter.wait = 60 * time.Millisecond

	if err := waiter.acquire(context.Background()); !errors.Is(err, ErrRecoveryConsumeBusy) {
		t.Fatalf("waiter acquire() error = %v, want ErrRecoveryConsumeBusy", err)
	}

	if err := waiter.renew(context.Background()); !errors.Is(err, ErrRecoveryConsumeGuardLost) {
		t.Fatalf("waiter renew() error = %v, want ErrRecoveryConsumeGuardLost", err)
	}

	if held, err := waiter.release(context.Background()); err != nil || held {
		t.Fatalf("waiter release() = %v, %v, want not held", held, err)
	}

	if !server.Exists(holder.key) {
		t.Fatal("a request that never held the guard released it")
	}

	if err := holder.renew(context.Background()); err != nil {
		t.Fatalf("holder renew() error = %v", err)
	}

	if held, err := holder.release(context.Background()); err != nil || !held {
		t.Fatalf("holder release() = %v, %v, want held", held, err)
	}

	if server.Exists(holder.key) {
		t.Fatal("holder release() left the guard behind")
	}
}

// TestRecoveryConsumeGuardKeyHidesTheAccount keys the guard by backend and hashed identity, without the account name.
func TestRecoveryConsumeGuardKeyHidesTheAccount(t *testing.T) {
	server := miniredis.RunT(t)
	key := recoveryConsumeGuardKey(newRecoveryGuardTestRequest(server))

	if !strings.HasPrefix(key, "nt:"+recoveryConsumeGuardKeyInfix) || strings.Contains(key, "alice") {
		t.Fatalf("guard key = %q", key)
	}

	other := newRecoveryGuardTestRequest(server)
	other.Runtime.BackendName = "secondary"

	if recoveryConsumeGuardKey(other) == key {
		t.Fatal("two backends share one guard key")
	}
}

// TestRecoveryConsumeGuardKeyTreatsEmptyBackendNameAsDefault lets requests that name the default backend implicitly
// and explicitly exclude each other.
func TestRecoveryConsumeGuardKeyTreatsEmptyBackendNameAsDefault(t *testing.T) {
	server := miniredis.RunT(t)
	named := newRecoveryGuardTestRequest(server)
	implicit := newRecoveryGuardTestRequest(server)
	implicit.Runtime.BackendName = ""

	if recoveryConsumeGuardKey(implicit) != recoveryConsumeGuardKey(named) {
		t.Fatal("the implicit and the named default backend use different guard keys")
	}
}

// TestRecoveryConsumeGuardOutlivesTheGuardedLuaCalls keeps the guard alive for the backend read and the write-back.
// The Lua worker bounds each call by lua_script; lua_backend only bounds module I/O and may be the larger one.
func TestRecoveryConsumeGuardOutlivesTheGuardedLuaCalls(t *testing.T) {
	for _, timeouts := range []config.Timeouts{{}, {LuaScript: 45 * time.Second}, {LuaBackend: 40 * time.Second}} {
		t.Run(timeouts.LuaScript.String()+"/"+timeouts.LuaBackend.String(), func(t *testing.T) {
			auth := newRecoveryGuardTestRequest(miniredis.RunT(t))
			auth.Cfg().GetServer().Timeouts = timeouts

			bounds := auth.Cfg().GetServer().GetTimeouts()
			guarded := 2 * max(bounds.GetLuaScript(), bounds.GetLuaBackend())

			if ttl := newRecoveryConsumeGuard(auth).ttl; ttl <= guarded {
				t.Fatalf("guard TTL = %s, want more than the guarded %s", ttl, guarded)
			}
		})
	}
}
