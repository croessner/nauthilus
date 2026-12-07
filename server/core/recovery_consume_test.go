// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"errors"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
)

// replacementRecoveryBackend models a legacy backend without atomic consume support.
type replacementRecoveryBackend struct {
	BackendManager
	codes     []string
	lookupErr error
	writeErr  error
	writes    int
}

// PassDB returns authoritative values independently of the request's stale attributes.
func (b *replacementRecoveryBackend) PassDB(_ *AuthState) (*PassDBResult, error) {
	values := make([]any, len(b.codes))
	for i, code := range b.codes {
		values[i] = code
	}

	return &PassDBResult{UserFound: true, TOTPRecoveryField: "recovery", Attributes: bktype.AttributeMapping{"recovery": values}}, b.lookupErr
}

// AddTOTPRecoveryCodes replaces the authoritative recovery set.
func (b *replacementRecoveryBackend) AddTOTPRecoveryCodes(_ *AuthState, recovery *mfa.TOTPRecovery) error {
	b.writes++
	if b.writeErr == nil {
		b.codes = recovery.GetCodes()
	}

	return b.writeErr
}

// DeleteTOTPRecoveryCodes removes the last authoritative code.
func (b *replacementRecoveryBackend) DeleteTOTPRecoveryCodes(auth *AuthState) error {
	return b.AddTOTPRecoveryCodes(auth, mfa.NewTOTPRecovery(nil))
}

// TestRecoveryFallbackReadsFreshAndRejectsErrors proves stale attributes cannot authorize legacy consumption.
func TestRecoveryFallbackReadsFreshAndRejectsErrors(t *testing.T) {
	for _, failure := range []string{"none", "lookup", "write"} {
		t.Run(failure, func(t *testing.T) {
			backend := &replacementRecoveryBackend{codes: []string{"once"}}
			auth := &AuthState{}
			auth.Runtime.TOTPRecoveryField = "recovery"
			auth.ReplaceAllAttributes(bktype.AttributeMapping{"recovery": {"once"}})

			if failure == "lookup" {
				backend.lookupErr = errors.New("backend unavailable")
			}

			if failure == "write" {
				backend.writeErr = errors.New("write rejected")
			}

			valid, remaining, err := ConsumeRecoveryCode(auth, backend, "once")
			if failure != "none" {
				assert.Error(t, err)
				assert.False(t, valid)

				return
			}

			assert.NoError(t, err)
			assert.True(t, valid)
			assert.Zero(t, remaining)

			valid, _, err = ConsumeRecoveryCode(auth, backend, "once")
			assert.NoError(t, err)
			assert.False(t, valid)
			assert.Equal(t, 1, backend.writes)
		})
	}
}

// slowReplacementRecoveryBackend is a legacy backend whose read-modify-write leaves a window for a concurrent
// consumption of the same code, like a Lua backend that stores the codes in a database.
type slowReplacementRecoveryBackend struct {
	BackendManager
	codes []string
	mu    sync.Mutex
}

// PassDB returns the stored codes after a pause, so concurrent consumptions overlap.
func (b *slowReplacementRecoveryBackend) PassDB(_ *AuthState) (*PassDBResult, error) {
	b.mu.Lock()
	values := make([]any, len(b.codes))
	for i, code := range b.codes {
		values[i] = code
	}
	b.mu.Unlock()

	time.Sleep(50 * time.Millisecond)

	return &PassDBResult{UserFound: true, TOTPRecoveryField: "recovery", Attributes: bktype.AttributeMapping{"recovery": values}}, nil
}

// AddTOTPRecoveryCodes replaces the stored codes.
func (b *slowReplacementRecoveryBackend) AddTOTPRecoveryCodes(_ *AuthState, recovery *mfa.TOTPRecovery) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.codes = recovery.GetCodes()

	return nil
}

// DeleteTOTPRecoveryCodes removes every stored code.
func (b *slowReplacementRecoveryBackend) DeleteTOTPRecoveryCodes(auth *AuthState) error {
	return b.AddTOTPRecoveryCodes(auth, mfa.NewTOTPRecovery(nil))
}

// TestRecoveryFallbackAcceptsAConcurrentlyUsedCodeOnce is the reproducer for legacy backends without atomic consume
// support: two requests that use the same code at the same time, possibly on different instances sharing Redis, must
// not both succeed.
func TestRecoveryFallbackAcceptsAConcurrentlyUsedCodeOnce(t *testing.T) {
	server := miniredis.RunT(t)
	redisClient := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: server.Addr()}))
	cfg := &config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "nt:"}}}
	backend := &slowReplacementRecoveryBackend{codes: []string{"once", "spare"}}

	newRequest := func() *AuthState {
		auth := NewAuthStateFromContextWithDeps(nil, AuthDeps{Cfg: cfg, Logger: slog.Default(), Redis: redisClient}).(*AuthState)
		auth.Runtime.AccountName = "alice"
		auth.Runtime.UsedPassDBBackend = definitions.BackendLua
		auth.Runtime.BackendName = definitions.DefaultBackendName

		return auth
	}

	var (
		wg        sync.WaitGroup
		successes atomic.Int32
	)

	for range 2 {
		wg.Go(func() {
			valid, _, err := ConsumeRecoveryCode(newRequest(), backend, "once")
			if err != nil {
				t.Errorf("ConsumeRecoveryCode() error = %v", err)
			}

			if valid {
				successes.Add(1)
			}
		})
	}

	wg.Wait()

	if got := successes.Load(); got != 1 {
		t.Fatalf("concurrent uses of one code accepted %d times, want 1", got)
	}

	if len(backend.codes) != 1 || backend.codes[0] != "spare" {
		t.Fatalf("stored codes = %v, want [spare]", backend.codes)
	}

	if keys := server.Keys(); len(keys) != 0 {
		t.Fatalf("consume guard left Redis keys behind: %v", keys)
	}
}

// expiringGuardRecoveryBackend lets the consume guard expire while it reads, like a holder stalled in a busy Lua queue.
type expiringGuardRecoveryBackend struct {
	slowReplacementRecoveryBackend
	server *miniredis.Miniredis
	writes int
}

// PassDB returns the stored codes and then lets every Redis key expire.
func (b *expiringGuardRecoveryBackend) PassDB(auth *AuthState) (*PassDBResult, error) {
	result, err := b.slowReplacementRecoveryBackend.PassDB(auth)
	b.server.FastForward(time.Hour)

	return result, err
}

// AddTOTPRecoveryCodes counts write-backs before storing the codes.
func (b *expiringGuardRecoveryBackend) AddTOTPRecoveryCodes(auth *AuthState, recovery *mfa.TOTPRecovery) error {
	b.writes++

	return b.slowReplacementRecoveryBackend.AddTOTPRecoveryCodes(auth, recovery)
}

// TestRecoveryFallbackRefusesTheWriteBackAfterLosingTheGuard fails closed when the guard expired during the read:
// another request may hold it by then and accept the same code, so this one must neither write nor accept.
func TestRecoveryFallbackRefusesTheWriteBackAfterLosingTheGuard(t *testing.T) {
	server := miniredis.RunT(t)
	redisClient := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: server.Addr()}))
	cfg := &config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "nt:"}}}
	backend := &expiringGuardRecoveryBackend{slowReplacementRecoveryBackend: slowReplacementRecoveryBackend{codes: []string{"once", "spare"}}, server: server}

	auth := NewAuthStateFromContextWithDeps(nil, AuthDeps{Cfg: cfg, Logger: slog.Default(), Redis: redisClient}).(*AuthState)
	auth.Runtime.AccountName = "alice"
	auth.Runtime.UsedPassDBBackend = definitions.BackendLua
	auth.Runtime.BackendName = definitions.DefaultBackendName

	valid, _, err := ConsumeRecoveryCode(auth, backend, "once")
	if !errors.Is(err, ErrRecoveryConsumeGuardLost) || valid {
		t.Fatalf("ConsumeRecoveryCode() = %v, %v, want a lost guard and no acceptance", valid, err)
	}

	if backend.writes != 0 {
		t.Fatalf("write-backs after losing the guard = %d, want 0", backend.writes)
	}
}

// writeExpiringGuardRecoveryBackend lets the consume guard expire during the write-back, like a write that waited in
// a busy Lua queue beyond the renewed guard.
type writeExpiringGuardRecoveryBackend struct {
	slowReplacementRecoveryBackend
	server *miniredis.Miniredis
}

// AddTOTPRecoveryCodes stores the codes and then lets every Redis key expire.
func (b *writeExpiringGuardRecoveryBackend) AddTOTPRecoveryCodes(auth *AuthState, recovery *mfa.TOTPRecovery) error {
	err := b.slowReplacementRecoveryBackend.AddTOTPRecoveryCodes(auth, recovery)
	b.server.FastForward(time.Hour)

	return err
}

// TestRecoveryFallbackRejectsAWriteThatOutlivedTheGuard refuses the code when the guard expired during the
// write-back: another request may have taken the guard meanwhile and accepted the same code.
func TestRecoveryFallbackRejectsAWriteThatOutlivedTheGuard(t *testing.T) {
	server := miniredis.RunT(t)
	redisClient := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: server.Addr()}))
	cfg := &config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "nt:"}}}
	backend := &writeExpiringGuardRecoveryBackend{slowReplacementRecoveryBackend: slowReplacementRecoveryBackend{codes: []string{"once", "spare"}}, server: server}

	auth := NewAuthStateFromContextWithDeps(nil, AuthDeps{Cfg: cfg, Logger: slog.Default(), Redis: redisClient}).(*AuthState)
	auth.Runtime.AccountName = "alice"
	auth.Runtime.UsedPassDBBackend = definitions.BackendLua
	auth.Runtime.BackendName = definitions.DefaultBackendName

	purges := &recoveryPurgeRecorder{}
	auth.deps.HostServices.cache = purges

	valid, _, err := ConsumeRecoveryCode(auth, backend, "once")
	if !errors.Is(err, ErrRecoveryConsumeGuardLost) || valid {
		t.Fatalf("ConsumeRecoveryCode() = %v, %v, want a lost guard and no acceptance", valid, err)
	}

	// The refused code is still gone from the backend, so cached recovery state must not outlive it.
	if !slices.Contains(purges.purged, "alice") {
		t.Fatalf("purged accounts = %v, want alice after a write-back that outlived the guard", purges.purged)
	}
}

// recoveryPurgeRecorder records the accounts whose positive cache a recovery consumption purged.
type recoveryPurgeRecorder struct {
	purged []string
}

// OnSuccess ignores positive-cache writes; only purges matter here.
func (*recoveryPurgeRecorder) OnSuccess(*AuthState, string) error { return nil }

// OnFailure ignores failed authentications; only purges matter here.
func (*recoveryPurgeRecorder) OnFailure(*AuthState, string) {}

// Purge records the purged account.
func (r *recoveryPurgeRecorder) Purge(_ *AuthState, username string) {
	r.purged = append(r.purged, username)
}
