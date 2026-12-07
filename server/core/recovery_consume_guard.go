// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/util"
)

const (
	// recoveryConsumeGuardMinTTL is the shortest time a holder that died keeps others out.
	recoveryConsumeGuardMinTTL = 10 * time.Second

	// recoveryConsumeGuardTTLMargin covers the Redis round trips around the guarded backend calls.
	recoveryConsumeGuardTTLMargin = 2 * time.Second

	// recoveryConsumeGuardedBackendCalls is the number of backend calls the guard covers: the read of the codes and
	// the write-back of the remaining ones.
	recoveryConsumeGuardedBackendCalls = 2

	// recoveryConsumeGuardWait bounds how long a request waits for a concurrent consumption to finish.
	recoveryConsumeGuardWait = 5 * time.Second

	// recoveryConsumeGuardPoll is the pause between two attempts to take a busy guard.
	recoveryConsumeGuardPoll = 25 * time.Millisecond

	// recoveryConsumeGuardKeyInfix names the guard keys below the Redis prefix.
	recoveryConsumeGuardKeyInfix = "recovery_consume:"
)

// ErrRecoveryConsumeBusy reports that another use of the same identity's recovery codes did not finish in time.
var ErrRecoveryConsumeBusy = errors.New("recovery consume: another use of these recovery codes is still in progress")

// ErrRecoveryConsumeGuardLost reports that the guard expired before the write-back, so another request may already
// hold it and use the same code. The consumption fails closed without writing.
var ErrRecoveryConsumeGuardLost = errors.New("recovery consume: the guard expired before the remaining codes were written")

// recoveryConsumeGuard serializes recovery-code consumption of one identity in one backend across every instance
// that shares Redis. Backends without an atomic consume operation read the codes, drop the used one and write the rest
// back; the guard keeps two requests from accepting the same code in that window. Tenants that share a backend share
// its codes, so the key names the backend and the identity, not the tenant.
type recoveryConsumeGuard struct {
	redis rediscli.Client
	cfg   config.File
	key   string
	token string
	wait  time.Duration
	ttl   time.Duration
}

// newRecoveryConsumeGuard returns the guard for the identity and backend of auth, or nil without a Redis client.
func newRecoveryConsumeGuard(auth *AuthState) *recoveryConsumeGuard {
	if auth == nil || auth.Redis() == nil {
		return nil
	}

	return &recoveryConsumeGuard{
		redis: auth.Redis(),
		cfg:   auth.Cfg(),
		key:   recoveryConsumeGuardKey(auth),
		token: rand.Text(),
		wait:  recoveryConsumeGuardWait,
		ttl:   recoveryConsumeGuardTTLFor(auth.Cfg()),
	}
}

// recoveryConsumeGuardTTLFor returns a guard lifetime that outlasts both guarded backend calls. The Lua worker bounds
// each call by lua_script and module I/O by lua_backend, so the larger one counts. Queue waits are not bounded; the
// holder therefore renews the guard before the write-back and fails closed if it was lost meanwhile.
func recoveryConsumeGuardTTLFor(cfg config.File) time.Duration {
	timeouts := &config.Timeouts{}
	if cfg != nil && cfg.GetServer() != nil {
		timeouts = cfg.GetServer().GetTimeouts()
	}

	callBound := max(timeouts.GetLuaScript(), timeouts.GetLuaBackend())

	return max(recoveryConsumeGuardMinTTL, recoveryConsumeGuardedBackendCalls*callBound+recoveryConsumeGuardTTLMargin)
}

// recoveryConsumeGuardKey derives the guard key from the backend and the identity. The identity is hashed, so account
// names never appear in Redis keys.
func recoveryConsumeGuardKey(auth *AuthState) string {
	identity := auth.GetUniqueUserID()
	if identity == "" {
		identity = auth.GetAccount()
	}

	if identity == "" {
		identity = auth.Request.Username
	}

	digest := sha256.Sum256([]byte(auth.Runtime.UsedPassDBBackend.String() + "\x1f" + auth.EffectiveBackendName() + "\x1f" + identity))

	prefix := ""
	if auth.Cfg() != nil {
		prefix = auth.Cfg().GetServer().GetRedis().GetPrefix()
	}

	return prefix + recoveryConsumeGuardKeyInfix + hex.EncodeToString(digest[:])
}

// acquire takes the guard, waiting up to g.wait for a concurrent holder.
func (g *recoveryConsumeGuard) acquire(ctx context.Context) error {
	deadline := time.Now().Add(g.wait)
	poll := time.NewTicker(recoveryConsumeGuardPoll)

	defer poll.Stop()

	for {
		taken, err := g.tryAcquire(ctx)
		if err != nil || taken {
			return err
		}

		if time.Now().After(deadline) {
			return ErrRecoveryConsumeBusy
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
}

// tryAcquire makes one attempt to take the guard.
func (g *recoveryConsumeGuard) tryAcquire(ctx context.Context) (bool, error) {
	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, g.cfg)
	defer cancel()

	return g.redis.GetWriteHandle().SetNX(dCtx, g.key, g.token, g.ttl).Result()
}

// renew confirms that this request still holds the guard and restarts its lifetime for the write-back. A guard that
// expired meanwhile may belong to another request, so renew reports ErrRecoveryConsumeGuardLost.
func (g *recoveryConsumeGuard) renew(ctx context.Context) error {
	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, g.cfg)
	defer cancel()

	renewed, err := rediscli.ExecuteScript(dCtx, g.redis, rediscli.ScriptExtendIfTokenMatches, rediscli.LuaScripts[rediscli.ScriptExtendIfTokenMatches],
		[]string{g.key}, g.token, g.ttl.Milliseconds())
	if err != nil {
		return err
	}

	if held, ok := renewed.(int64); !ok || held != 1 {
		return ErrRecoveryConsumeGuardLost
	}

	return nil
}

// release drops the guard and reports whether this request still held it. A guard that expired meanwhile may belong
// to another request and stays untouched.
func (g *recoveryConsumeGuard) release(ctx context.Context) (bool, error) {
	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, g.cfg)
	defer cancel()

	deleted, err := rediscli.ExecuteScript(dCtx, g.redis, rediscli.ScriptUnlockIfTokenMatches,
		rediscli.LuaScripts[rediscli.ScriptUnlockIfTokenMatches], []string{g.key}, g.token)
	if err != nil {
		return false, err
	}

	count, ok := deleted.(int64)

	return ok && count > 0, nil
}
