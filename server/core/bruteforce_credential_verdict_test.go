// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package core

import (
	"context"
	stderrors "errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/bruteforce/l1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
)

const (
	officeLogin    = "office@example.test"
	officePassword = "office-correct"
)

// blockedObligationRetry runs one request behind an active ban the way a custom policy that attaches a
// brute_force_update obligation to the ban hit would: the pre-auth check rejects it before any credential check, then
// the obligation runs. The builtin deny rule carries no such obligation.
func (w *bruteForceEventWorld) blockedObligationRetry(
	t *testing.T,
	account string,
	obligation bruteForceUpdateObligation,
) *AuthState {
	t.Helper()

	auth, ctx := w.request(t, officeLogin, account, officePassword, natClientIP)
	if !auth.CheckBruteForce(ctx) {
		t.Fatal("request behind the banned network was not rejected")
	}

	auth.executeBruteForceUpdateObligation(ctx, obligation)

	return auth
}

// countedEvents filters the counted increments of a recorded event batch.
func countedEvents(events []pluginapi.BruteForceEvent) []pluginapi.BruteForceEvent {
	counted := make([]pluginapi.BruteForceEvent, 0, len(events))

	for _, event := range events {
		if event.Kind == pluginapi.BruteForceCounted {
			counted = append(counted, event)
		}
	}

	return counted
}

// rwpWindowKeys returns the RWP allowance keys currently stored.
func (w *bruteForceEventWorld) rwpWindowKeys() []string {
	keys := make([]string, 0)

	for _, key := range w.storage.Keys() {
		if strings.Contains(key, definitions.RedisBFRWPAllowPrefix) {
			keys = append(keys, key)
		}
	}

	return keys
}

// TestBlockedRetriesDoNotFeedBuckets reproduces the self-feeding ban: a client retrying its correct password behind
// an active ban must neither increment the buckets nor commit its unverified password to the RWP window, with or
// without a resolved account mapping.
func TestBlockedRetriesDoNotFeedBuckets(t *testing.T) {
	tests := []struct {
		name    string
		account string
	}{
		{name: "resolved account", account: officeLogin},
		{name: "expired account mapping", account: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			world := newBruteForceEventWorld(t)
			banNetwork(t, world, "attacker")

			rwpKeysBefore := len(world.rwpWindowKeys())

			for range 5 {
				auth := world.blockedObligationRetry(t, tt.account, bruteForceUpdateObligation{})
				if auth.Runtime.BFRWP {
					t.Fatal("blocked retry reported an RWP allowance for an unverified password")
				}
			}

			if counted := countedEvents(world.events.take()); len(counted) != 0 {
				t.Fatalf("blocked retries counted %d increments, want none: %+v", len(counted), counted)
			}

			if after := len(world.rwpWindowKeys()); after != rwpKeysBefore {
				t.Fatalf("RWP window keys = %d, want %d: an unverified password was committed", after, rwpKeysBefore)
			}
		})
	}
}

// TestVerifiedSuccessNeverCountsThroughLearning pins that a host-verified correct password is never brute-force
// evidence, even when an environment control denies the request after the backend and learns from it.
func TestVerifiedSuccessNeverCountsThroughLearning(t *testing.T) {
	world := newBruteForceEventWorld(t)
	world.cfg.BruteForce.Learning = []*config.RuntimeModule{mustCurrentBehaviorModule(t, definitions.ControlRBL)}

	auth, ctx := world.request(t, officeLogin, officeLogin, officePassword, natClientIP)
	if auth.CheckBruteForce(ctx) {
		t.Fatal("clean network was rejected")
	}

	auth.Runtime.credentialVerdict = definitions.AuthResultOK
	auth.executeBruteForceUpdateObligation(ctx, bruteForceUpdateObligation{
		featureName: definitions.ControlRBL, environmentName: definitions.ControlRBL,
	})

	if counted := countedEvents(world.events.take()); len(counted) != 0 {
		t.Fatalf("verified correct password counted %d increments, want none", len(counted))
	}

	if keys := world.rwpWindowKeys(); len(keys) != 0 {
		t.Fatalf("verified correct password was committed to the RWP window: %v", keys)
	}
}

// TestVerifiedFailureThroughObligationStillCounts guards the regular path: a host-verified wrong password reaching an
// argument-free obligation, for example from a custom decision-checkpoint rule, still counts and commits.
func TestVerifiedFailureThroughObligationStillCounts(t *testing.T) {
	world := newBruteForceEventWorld(t)

	auth, ctx := world.request(t, officeLogin, officeLogin, "office-wrong", natClientIP)
	if auth.CheckBruteForce(ctx) {
		t.Fatal("clean network was rejected")
	}

	auth.Runtime.credentialVerdict = definitions.AuthResultFail
	auth.executeBruteForceUpdateObligation(ctx, bruteForceUpdateObligation{})

	if counted := countedEvents(world.events.take()); len(counted) != 1 {
		t.Fatalf("verified wrong password counted %d increments, want one", len(counted))
	}

	if keys := world.rwpWindowKeys(); len(keys) != 1 {
		t.Fatalf("verified wrong password RWP keys = %v, want one", keys)
	}
}

// newExpiringBanWorld configures a long counting window with a short ban, the shape of the 28-day buckets whose ban
// expires long before the window drains.
func newExpiringBanWorld(t *testing.T) *bruteForceEventWorld {
	t.Helper()

	return newBruteForceEventWorld(t, config.BruteForceRule{
		Name: natRuleName, Period: 24 * time.Hour, CIDR: 24, IPv4: true, FailedRequests: 3, BanTime: time.Minute,
	})
}

// expireBan removes the ban and the bucket seals while the counting window keeps its failures. It models a full bucket
// whose ban ended without a seal, for example a ban written before bucket seals existed or one whose seal write
// failed; a sealed bucket loses its counters together with its ban (see TestExpiredBanStartsTheTriggeringBucketOver).
func (w *bruteForceEventWorld) expireBan() {
	for _, key := range w.storage.Keys() {
		if strings.Contains(key, "bf:ban:") || strings.HasSuffix(key, ":seal") {
			w.storage.Del(key)
		}
	}

	l1.GetEngine().Clear()
}

// TestExpiredBanStartsTheTriggeringBucketOver reproduces the repeated ban of a long window with a short ban: once the
// ban ran out, the bucket that triggered it starts over, so the next request is neither verified under a lease nor
// re-banned by a single new failure.
func TestExpiredBanStartsTheTriggeringBucketOver(t *testing.T) {
	world := newExpiringBanWorld(t)
	banNetwork(t, world, "attacker")

	world.storage.FastForward(2 * time.Minute)
	l1.GetEngine().Clear()

	auth, ctx := world.request(t, officeLogin, officeLogin, officePassword, natClientIP)
	if auth.CheckBruteForce(ctx) {
		t.Fatal("request after ban expiry was rejected")
	}

	if lease, busy := auth.Runtime.bruteForceVerificationLease, auth.Runtime.bruteForceVerificationBusy; lease != "" || busy {
		t.Fatalf("request after ban expiry met an over-limit bucket: lease=%q busy=%t", lease, busy)
	}

	auth.settleBruteForceRequest(ctx.Request.Context(), definitions.AuthResultOK)

	if world.failedLogin(t, "attacker-next@example.test", "", "attacker-next-pw", natClientIP) {
		t.Fatal("first failure after ban expiry was rejected")
	}

	if events := world.events.take(); hasEventKind(events, pluginapi.BruteForceBanActivated) {
		t.Fatalf("first failure after ban expiry re-banned the network with old failures: %+v", events)
	}
}

// TestExpiredBanOnFullBucketAdmitsVerification reproduces the endless re-ban of a full bucket without a seal: after its
// ban ended, a request is verified instead of re-banning the network; a correct password passes, and only a verified
// failure re-activates the ban.
func TestExpiredBanOnFullBucketAdmitsVerification(t *testing.T) {
	world := newExpiringBanWorld(t)
	banNetwork(t, world, "attacker")
	world.expireBan()

	auth, ctx := world.request(t, officeLogin, officeLogin, officePassword, natClientIP)
	if auth.CheckBruteForce(ctx) {
		t.Fatal("request after ban expiry was rejected; want credential verification")
	}

	if events := world.events.take(); hasEventKind(events, pluginapi.BruteForceBanActivated) {
		t.Fatalf("request after ban expiry re-activated the ban without evidence: %+v", events)
	}

	// The correct password passed; the end of its request releases the verification lease.
	auth.settleBruteForceRequest(ctx.Request.Context(), definitions.AuthResultOK)

	if world.failedLogin(t, "attacker-next@example.test", "", "attacker-next-pw", natClientIP) {
		t.Fatal("failure after ban expiry was rejected before verification")
	}

	if events := world.events.take(); !hasEventKind(events, pluginapi.BruteForceBanActivated) {
		t.Fatalf("verified failure on a full bucket did not re-activate the ban: %+v", events)
	}

	if !world.failedLogin(t, officeLogin, officeLogin, officePassword, natClientIP) {
		t.Fatal("request after re-activation was not rejected")
	}
}

// hasEventKind reports whether a recorded event batch contains one event of kind.
func hasEventKind(events []pluginapi.BruteForceEvent, kind pluginapi.BruteForceEventKind) bool {
	_, found := findEventKind(events, kind)

	return found
}

// TestExpiredBanBurstGetsOneVerification pins the verification lease: after a ban expired on a full bucket, only one
// request of the network is verified at a time; parallel requests are rejected without writing a ban until the
// holder's request ends.
func TestExpiredBanBurstGetsOneVerification(t *testing.T) {
	world := newExpiringBanWorld(t)
	banNetwork(t, world, "attacker")
	world.expireBan()

	holder, holderCtx := world.request(t, officeLogin, officeLogin, officePassword, natClientIP)
	if holder.CheckBruteForce(holderCtx) {
		t.Fatal("first request after ban expiry was rejected; want the verification lease")
	}

	parallel, parallelCtx := world.request(t, "parallel@example.test", "", "guess", natClientIP)
	if !parallel.CheckBruteForce(parallelCtx) {
		t.Fatal("parallel request was verified while the lease was held")
	}

	if world.storage.Exists(rediscli.GetBruteForceBanKey(world.cfg.Server.Redis.Prefix, natRuleNetwork)) {
		t.Fatal("a request without the lease wrote a ban")
	}

	holder.settleBruteForceRequest(holderCtx.Request.Context(), definitions.AuthResultOK)

	next, nextCtx := world.request(t, officeLogin, officeLogin, officePassword, natClientIP)
	if next.CheckBruteForce(nextCtx) {
		t.Fatal("request after the lease was released was rejected")
	}
}

// failingBanWriteHook fails the ban activation script that writes a ban key.
type failingBanWriteHook struct{}

// DialHook keeps the default dialer.
func (failingBanWriteHook) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

// ProcessHook rejects ban writes.
func (failingBanWriteHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if isBanWrite(cmd) {
			cmd.SetErr(stderrors.New("injected ban write failure"))

			return cmd.Err()
		}

		return next(ctx, cmd)
	}
}

// isBanWrite reports whether cmd writes a ban key: a plain SET or a script call that names one.
func isBanWrite(cmd redis.Cmder) bool {
	if cmd.Name() != "set" && cmd.Name() != "evalsha" && cmd.Name() != "eval" {
		return false
	}

	return slices.ContainsFunc(cmd.Args()[1:], func(arg any) bool {
		return strings.Contains(fmt.Sprint(arg), "bf:ban:")
	})
}

// ProcessPipelineHook keeps pipelines unchanged.
func (failingBanWriteHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// TestCountedBanWriteFailureIsBruteForceError pins that a counted failure whose ban write fails is reported as
// unavailable protection instead of a silent miss.
func TestCountedBanWriteFailureIsBruteForceError(t *testing.T) {
	world := newBruteForceEventWorld(t)

	db := redis.NewClient(&redis.Options{Addr: world.storage.Addr()})
	db.AddHook(failingBanWriteHook{})

	t.Cleanup(func() { _ = db.Close() })

	world.redis = rediscli.NewTestClient(db)

	for index := range 2 {
		world.failedLogin(t, fmt.Sprintf("guess-%d@example.test", index), "", fmt.Sprintf("pw-%d", index), natClientIP)
	}

	auth, ctx := world.request(t, "crossing@example.test", "", "pw-crossing", natClientIP)
	if auth.CheckBruteForce(ctx) {
		t.Fatal("request below the limit was rejected")
	}

	auth.UpdateBruteForceBucketsCounter(ctx)

	if !auth.Runtime.BruteForceError {
		t.Fatal("failed ban write of the crossing failure was not reported as a brute-force error")
	}
}

// TestBusyVerificationLeaseNeverCountsOrBans reproduces the re-ban loop through learning: a request rejected because
// another request holds the verification lease was not verified and met no ban, so even with brute_force learning it
// must neither count, write a ban, nor cache a block.
func TestBusyVerificationLeaseNeverCountsOrBans(t *testing.T) {
	world := newExpiringBanWorld(t)
	world.cfg.BruteForce.Learning = []*config.RuntimeModule{mustCurrentBehaviorModule(t, definitions.ControlBruteForce)}

	banNetwork(t, world, "attacker")
	world.expireBan()
	world.events.take()

	holder, holderCtx := world.request(t, officeLogin, officeLogin, officePassword, natClientIP)
	if holder.CheckBruteForce(holderCtx) {
		t.Fatal("first request after ban expiry was rejected; want the verification lease")
	}

	busy, busyCtx := world.request(t, "parallel@example.test", "", "guess", natClientIP)
	if !busy.CheckBruteForce(busyCtx) {
		t.Fatal("parallel request was verified while the lease was held")
	}

	busy.executeBruteForceUpdateObligation(busyCtx, bruteForceUpdateObligation{
		featureName: definitions.ControlBruteForce, environmentName: definitions.ControlBruteForce,
	})

	if events := world.events.take(); len(events) != 0 {
		t.Fatalf("busy rejection produced events %+v, want none", events)
	}

	if busy.Runtime.EnvironmentName != "" {
		t.Fatalf("busy rejection carries environment name %q, want none", busy.Runtime.EnvironmentName)
	}

	if world.storage.Exists(rediscli.GetBruteForceBanKey(world.cfg.Server.Redis.Prefix, natRuleNetwork)) {
		t.Fatal("busy rejection wrote a ban")
	}

	holder.settleBruteForceRequest(holderCtx.Request.Context(), definitions.AuthResultOK)

	retry, retryCtx := world.request(t, "parallel@example.test", "", "guess", natClientIP)
	if retry.CheckBruteForce(retryCtx) {
		t.Fatal("retry after the lease was released was blocked by a cached decision")
	}
}

// TestVerificationLeaseAndBanActivationMetrics pins the lease and ban-activation counters: the first ban is a counted
// activation, the request after its expiry acquires the lease, a parallel one finds it busy, the holder releases it,
// and the next verified failure on the still-full bucket is a verified re-activation.
func TestVerificationLeaseAndBanActivationMetrics(t *testing.T) {
	metrics := stats.GetMetrics()
	lease := func(outcome string) float64 {
		return testutil.ToFloat64(metrics.GetVerificationLeaseTotal().WithLabelValues(outcome))
	}
	activation := func(kind string) float64 {
		return testutil.ToFloat64(metrics.GetBanActivationsTotal().WithLabelValues(natRuleName, kind))
	}

	before := map[string]float64{
		"acquired": lease("acquired"), "busy": lease("busy"), "released": lease("released"),
		"counted": activation("counted"), "verified_reactivation": activation("verified_reactivation"),
	}

	world := newExpiringBanWorld(t)
	banNetwork(t, world, "attacker")
	world.expireBan()

	holder, holderCtx := world.request(t, officeLogin, officeLogin, officePassword, natClientIP)
	_ = holder.CheckBruteForce(holderCtx)

	parallel, parallelCtx := world.request(t, "parallel@example.test", "", "guess", natClientIP)
	_ = parallel.CheckBruteForce(parallelCtx)

	holder.settleBruteForceRequest(holderCtx.Request.Context(), definitions.AuthResultOK)

	_ = world.failedLogin(t, "attacker-next@example.test", "", "attacker-next-pw", natClientIP)

	after := map[string]float64{
		"acquired": lease("acquired"), "busy": lease("busy"), "released": lease("released"),
		"counted": activation("counted"), "verified_reactivation": activation("verified_reactivation"),
	}
	want := map[string]float64{"acquired": 2, "busy": 1, "released": 1, "counted": 1, "verified_reactivation": 1}

	for name, delta := range want {
		if got := after[name] - before[name]; got != delta {
			t.Errorf("%s delta = %v, want %v", name, got, delta)
		}
	}
}
