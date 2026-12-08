// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package rediscli

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

const tokenLockTestKey = "test:token-lock"

// newTokenLockTestClient returns a client on a fresh miniredis without publishing it process-wide.
func newTokenLockTestClient(t *testing.T) (Client, *miniredis.Miniredis) {
	t.Helper()

	server := miniredis.RunT(t)
	handle := redis.NewClient(&redis.Options{Addr: server.Addr()})

	t.Cleanup(func() { _ = handle.Close() })

	return NewTestClientForHandle(handle), server
}

// TestTokenLockOnlyHolderRenewsAndReleases proves that SET NX admits one holder and that only its token renews or
// releases the lock.
func TestTokenLockOnlyHolderRenewsAndReleases(t *testing.T) {
	client, server := newTokenLockTestClient(t)
	ctx := context.Background()
	holder := NewTokenLock(client, tokenLockTestKey, time.Minute)
	other := NewTokenLock(client, tokenLockTestKey, time.Minute)

	if holder.Token() == "" || holder.Token() == other.Token() {
		t.Fatalf("random tokens = %q and %q, want distinct non-empty tokens", holder.Token(), other.Token())
	}

	assertTokenLockStep(t, "holder acquire", true)(holder.TryAcquire(ctx))
	assertTokenLockStep(t, "other acquire", false)(other.TryAcquire(ctx))
	assertTokenLockStep(t, "other renew", false)(other.Renew(ctx))
	assertTokenLockStep(t, "other release", false)(other.Release(ctx))

	if got, _ := server.Get(tokenLockTestKey); got != holder.Token() {
		t.Fatalf("stored token = %q, want the holder token", got)
	}

	server.FastForward(50 * time.Second)
	assertTokenLockStep(t, "holder renew", true)(holder.Renew(ctx))

	if ttl := server.TTL(tokenLockTestKey); ttl != time.Minute {
		t.Fatalf("TTL after renew = %v, want %v", ttl, time.Minute)
	}

	assertTokenLockStep(t, "holder release", true)(holder.Release(ctx))

	if server.Exists(tokenLockTestKey) {
		t.Fatal("holder release left the lock behind")
	}
}

// TestTokenLockKeepsLockOfNextHolder proves that a holder whose lock expired neither renews nor releases the lock a
// later holder took, even when it addresses it with an explicit token.
func TestTokenLockKeepsLockOfNextHolder(t *testing.T) {
	client, server := newTokenLockTestClient(t)
	ctx := context.Background()
	stale := NewTokenLockWithToken(client, tokenLockTestKey, "stale-guid", time.Second).WithWriteDeadline(nil)

	assertTokenLockStep(t, "stale acquire", true)(stale.TryAcquire(ctx))
	server.FastForward(2 * time.Second)

	next := NewTokenLockWithToken(client, tokenLockTestKey, "next-guid", time.Minute)
	assertTokenLockStep(t, "next acquire", true)(next.TryAcquire(ctx))
	assertTokenLockStep(t, "stale renew", false)(stale.Renew(ctx))
	assertTokenLockStep(t, "stale release", false)(NewTokenLockWithToken(client, tokenLockTestKey, "stale-guid", 0).Release(ctx))

	if got, _ := server.Get(tokenLockTestKey); got != "next-guid" {
		t.Fatalf("stored token = %q, want the next holder token", got)
	}

	if next.Key() != tokenLockTestKey {
		t.Fatalf("Key() = %q, want %q", next.Key(), tokenLockTestKey)
	}
}

// TestTokenLockReportsRedisErrors proves that a Redis fault reaches the caller instead of reading as a free lock.
func TestTokenLockReportsRedisErrors(t *testing.T) {
	client, server := newTokenLockTestClient(t)
	ctx := context.Background()
	lock := NewTokenLock(client, tokenLockTestKey, time.Minute)

	server.SetError("injected fault")

	for name, step := range map[string]func(context.Context) (bool, error){
		"acquire": lock.TryAcquire,
		"renew":   lock.Renew,
		"release": lock.Release,
	} {
		if held, err := step(ctx); err == nil || held {
			t.Errorf("%s = %v, %v, want an error and not held", name, held, err)
		}
	}
}

// TestTokenLockRefusesTakeAndRenewWithoutTTL proves that a release-only lock neither creates a lock without expiry nor
// deletes the holder's lock through PEXPIRE 0.
func TestTokenLockRefusesTakeAndRenewWithoutTTL(t *testing.T) {
	client, server := newTokenLockTestClient(t)
	ctx := context.Background()
	holder := NewTokenLock(client, tokenLockTestKey, time.Minute)
	releaseOnly := NewTokenLockWithToken(client, tokenLockTestKey, holder.Token(), 0)

	if held, err := releaseOnly.TryAcquire(ctx); !errors.Is(err, ErrTokenLockWithoutTTL) || held {
		t.Fatalf("TryAcquire() without ttl = %v, %v, want ErrTokenLockWithoutTTL", held, err)
	}

	if server.Exists(tokenLockTestKey) {
		t.Fatal("TryAcquire() without ttl created a lock")
	}

	assertTokenLockStep(t, "holder acquire", true)(holder.TryAcquire(ctx))

	if held, err := releaseOnly.Renew(ctx); !errors.Is(err, ErrTokenLockWithoutTTL) || held {
		t.Fatalf("Renew() without ttl = %v, %v, want ErrTokenLockWithoutTTL", held, err)
	}

	if !server.Exists(tokenLockTestKey) {
		t.Fatal("Renew() without ttl deleted the holder's lock")
	}

	assertTokenLockStep(t, "release-only release", true)(releaseOnly.Release(ctx))
}

// assertTokenLockStep returns a checker for one lock call that expects no error and the given held state.
func assertTokenLockStep(t *testing.T, step string, want bool) func(bool, error) {
	t.Helper()

	return func(held bool, err error) {
		t.Helper()

		if err != nil || held != want {
			t.Fatalf("%s = %v, %v, want %v, nil", step, held, err, want)
		}
	}
}
