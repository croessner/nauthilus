// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package rediscli

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"
)

// ErrTokenLockWithoutTTL reports an attempt to take or renew a lock built without a lifetime. Such a lock would never
// expire, and a renewal with PEXPIRE 0 would delete it.
var ErrTokenLockWithoutTTL = errors.New("token lock: taking or renewing a lock needs a positive ttl")

// TokenLock is a Redis lock whose holder is identified by a token. It is taken with SET NX, and only the holder of the
// token renews or releases it, so a lock that expired and passed to another holder is never touched. Waiting for a busy
// lock, renewal schedules and fail-closed handling belong to the caller.
type TokenLock struct {
	client      Client
	cfg         config.File
	key         string
	token       string
	ttl         time.Duration
	writeBounds bool
}

// NewTokenLock returns a lock on key with a random token and the lifetime ttl.
func NewTokenLock(client Client, key string, ttl time.Duration) *TokenLock {
	return NewTokenLockWithToken(client, key, rand.Text(), ttl)
}

// NewTokenLockWithToken returns a lock on key held by token. Use it to release or renew a lock taken earlier, or to
// take one with a token that already identifies the caller, such as a request GUID. A lock that is only released needs
// no ttl; TryAcquire and Renew refuse one without it.
func NewTokenLockWithToken(client Client, key string, token string, ttl time.Duration) *TokenLock {
	return &TokenLock{client: client, key: key, token: token, ttl: ttl}
}

// WithWriteDeadline bounds every Redis call of the lock by the Redis write timeout of cfg and returns the lock.
func (l *TokenLock) WithWriteDeadline(cfg config.File) *TokenLock {
	l.cfg = cfg
	l.writeBounds = true

	return l
}

// Key returns the Redis key of the lock.
func (l *TokenLock) Key() string {
	return l.key
}

// Token returns the token that identifies the holder of the lock.
func (l *TokenLock) Token() string {
	return l.token
}

// TryAcquire makes one attempt to take the lock and reports whether it was taken.
func (l *TokenLock) TryAcquire(ctx context.Context) (bool, error) {
	if l.ttl <= 0 {
		return false, ErrTokenLockWithoutTTL
	}

	ctx, cancel := l.callContext(ctx)
	defer cancel()

	stats.GetMetrics().GetRedisWriteCounter().Inc()

	return l.client.GetWriteHandle().SetNX(ctx, l.key, l.token, l.ttl).Result()
}

// Renew restarts the lifetime of the lock and reports whether the token still held it.
func (l *TokenLock) Renew(ctx context.Context) (bool, error) {
	if l.ttl <= 0 {
		return false, ErrTokenLockWithoutTTL
	}

	return l.runIfTokenMatches(ctx, ScriptExtendIfTokenMatches, l.token, l.ttl.Milliseconds())
}

// Release deletes the lock and reports whether the token still held it.
func (l *TokenLock) Release(ctx context.Context) (bool, error) {
	return l.runIfTokenMatches(ctx, ScriptUnlockIfTokenMatches, l.token)
}

// runIfTokenMatches runs one token-match script on the lock key through the shared script runner, which uploads the
// script, recovers from NOSCRIPT and counts the write. The scripts return a positive count only when the stored token
// equals the lock token, so any other reply means the lock was not held.
func (l *TokenLock) runIfTokenMatches(ctx context.Context, scriptName string, args ...any) (bool, error) {
	ctx, cancel := l.callContext(ctx)
	defer cancel()

	result, err := ExecuteScript(ctx, l.client, scriptName, LuaScripts[scriptName], []string{l.key}, args...)
	if err != nil {
		return false, err
	}

	count, ok := result.(int64)

	return ok && count > 0, nil
}

// callContext returns the context of one Redis call: bounded by the write timeout after WithWriteDeadline, and the
// caller's context otherwise.
func (l *TokenLock) callContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if !l.writeBounds {
		return ctx, func() {}
	}

	return util.GetCtxWithDeadlineRedisWrite(ctx, l.cfg)
}
