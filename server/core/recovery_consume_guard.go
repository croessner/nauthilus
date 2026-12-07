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

// recoveryConsumeGuardTTLFor returns a guard lifetime that outlasts both guarded backend calls, each bounded by the
// Lua backend timeout, so the guard cannot expire while its holder still works. It never drops below the minimum.
func recoveryConsumeGuardTTLFor(cfg config.File) time.Duration {
	luaBackend := (*config.Timeouts)(nil).GetLuaBackend()
	if cfg != nil && cfg.GetServer() != nil {
		luaBackend = cfg.GetServer().GetTimeouts().GetLuaBackend()
	}

	return max(recoveryConsumeGuardMinTTL, recoveryConsumeGuardedBackendCalls*luaBackend+recoveryConsumeGuardTTLMargin)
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

// release drops the guard if this request still holds it. A guard that expired meanwhile belongs to someone else.
func (g *recoveryConsumeGuard) release(ctx context.Context) error {
	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, g.cfg)
	defer cancel()

	_, err := rediscli.ExecuteScript(dCtx, g.redis, "UnlockIfTokenMatches", rediscli.LuaScripts["UnlockIfTokenMatches"],
		[]string{g.key}, g.token)

	return err
}
