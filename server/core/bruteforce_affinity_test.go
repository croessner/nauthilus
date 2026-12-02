// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package core

import (
	"fmt"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

// newAffinityWorld returns a world with the account-affinity pass-through enabled.
func newAffinityWorld(t *testing.T, affinity config.BruteForceAffinity) *bruteForceEventWorld {
	t.Helper()

	bruteforce.ResetAffinityRecordThrottle()

	world := newBruteForceEventWorld(t)
	affinity.Enabled = true
	world.cfg.BruteForce.Affinity = affinity

	return world
}

// verifiedSuccess records the client network of a verified password success of login.
func (w *bruteForceEventWorld) verifiedSuccess(t *testing.T, login string, clientIP string) {
	t.Helper()

	auth, ctx := w.request(t, login, login, "correct-"+login, clientIP)
	auth.recordBruteForceAffinity(ctx.Request.Context(), nil)
}

// passThroughAttempt runs the pre-auth check of login behind the ban and settles an admitted request with verdict.
// It returns whether the request was admitted and its affinity decision.
func (w *bruteForceEventWorld) passThroughAttempt(
	t *testing.T,
	login string,
	password string,
	verdict definitions.AuthResult,
) (bool, string) {
	t.Helper()

	auth, ctx := w.request(t, login, login, password, natClientIP)
	rejected := auth.CheckBruteForce(ctx)

	if rejected == auth.Runtime.BruteForcePassThrough {
		t.Fatalf("rejected=%t but pass-through=%t", rejected, auth.Runtime.BruteForcePassThrough)
	}

	auth.settleBruteForceRequest(ctx.Request.Context(), verdict)

	return !rejected, auth.Runtime.BruteForceAffinity
}

// TestAffinityPassThroughAdmitsOnlyKnownLogins pins the pass-through: a login that authenticated from the banned
// network before gets its credentials verified, while an unknown login stays blocked without a check.
func TestAffinityPassThroughAdmitsOnlyKnownLogins(t *testing.T) {
	world := newAffinityWorld(t, config.BruteForceAffinity{})
	world.verifiedSuccess(t, officeLogin, natClientIP)
	banNetwork(t, world, "attacker")

	if admitted, verdict := world.passThroughAttempt(t, officeLogin, "correct-"+officeLogin, definitions.AuthResultOK); !admitted ||
		verdict != bruteforce.AffinityVerdictAdmitted {
		t.Fatalf("known login admitted=%t verdict=%q, want admitted", admitted, verdict)
	}

	if admitted, verdict := world.passThroughAttempt(t, "stranger@example.test", "guess", definitions.AuthResultFail); admitted ||
		verdict != bruteforce.AffinityVerdictNoAffinity {
		t.Fatalf("unknown login admitted=%t verdict=%q, want blocked without affinity", admitted, verdict)
	}
}

// TestAffinityPassThroughKnownNetworkOnly pins that a success from another network does not admit the login.
func TestAffinityPassThroughKnownNetworkOnly(t *testing.T) {
	world := newAffinityWorld(t, config.BruteForceAffinity{})
	world.verifiedSuccess(t, officeLogin, "203.0.113.9")
	banNetwork(t, world, "attacker")

	if admitted, _ := world.passThroughAttempt(t, officeLogin, "correct-"+officeLogin, definitions.AuthResultOK); admitted {
		t.Fatal("login known only from another network was admitted")
	}
}

// TestAffinityLoginBudgetCountsDistinctWrongPasswords pins the per-login budget: distinct wrong passwords consume
// it, a retried wrong password and verified successes do not, and an exhausted budget blocks the login again.
func TestAffinityLoginBudgetCountsDistinctWrongPasswords(t *testing.T) {
	world := newAffinityWorld(t, config.BruteForceAffinity{LoginFailureBudget: 2})
	world.verifiedSuccess(t, officeLogin, natClientIP)
	banNetwork(t, world, "attacker")

	steps := []struct {
		password string
		verdict  definitions.AuthResult
		admitted bool
	}{
		{password: "wrong-1", verdict: definitions.AuthResultFail, admitted: true},
		{password: "wrong-1", verdict: definitions.AuthResultFail, admitted: true},
		{password: "correct-" + officeLogin, verdict: definitions.AuthResultOK, admitted: true},
		{password: "wrong-2", verdict: definitions.AuthResultFail, admitted: true},
		{password: "wrong-3", verdict: definitions.AuthResultFail, admitted: false},
		{password: "correct-" + officeLogin, verdict: definitions.AuthResultOK, admitted: false},
	}

	for index, step := range steps {
		if admitted, verdict := world.passThroughAttempt(t, officeLogin, step.password, step.verdict); admitted != step.admitted {
			t.Fatalf("step %d (%s): admitted=%t verdict=%q, want admitted=%t", index, step.password, admitted, verdict, step.admitted)
		}
	}
}

// TestAffinityNetworkBudgetBoundsSprayingAcrossLogins pins the per-network budget against wrong passwords spread
// over many known logins of one banned network.
func TestAffinityNetworkBudgetBoundsSprayingAcrossLogins(t *testing.T) {
	world := newAffinityWorld(t, config.BruteForceAffinity{NetworkFailureBudget: 2})

	logins := make([]string, 3)
	for index := range logins {
		logins[index] = fmt.Sprintf("known-%d@example.test", index)
		world.verifiedSuccess(t, logins[index], natClientIP)
	}

	banNetwork(t, world, "attacker")

	for index, login := range logins {
		admitted, verdict := world.passThroughAttempt(t, login, "spray", definitions.AuthResultFail)

		if wantAdmitted := index < 2; admitted != wantAdmitted {
			t.Fatalf("login %d admitted=%t verdict=%q, want %t", index, admitted, verdict, wantAdmitted)
		}
	}
}

// TestAffinityDisabledKeepsBanForKnownLogins pins the default: without the opt-in nothing changes.
func TestAffinityDisabledKeepsBanForKnownLogins(t *testing.T) {
	world := newAffinityWorld(t, config.BruteForceAffinity{})
	world.verifiedSuccess(t, officeLogin, natClientIP)
	world.cfg.BruteForce.Affinity.Enabled = false
	banNetwork(t, world, "attacker")

	if admitted, verdict := world.passThroughAttempt(t, officeLogin, "correct-"+officeLogin, definitions.AuthResultOK); admitted ||
		verdict != "" {
		t.Fatalf("disabled pass-through admitted=%t verdict=%q, want the ban unchanged", admitted, verdict)
	}
}

// TestAffinityRefundsWithoutVerifiedWrongPassword pins the settlement: a request that ends without a verified wrong
// password, because a later rule denied it before the backend or the backend failed, gets its reservation back.
func TestAffinityRefundsWithoutVerifiedWrongPassword(t *testing.T) {
	for _, verdict := range []definitions.AuthResult{definitions.AuthResultUnset, definitions.AuthResultTempFail} {
		t.Run(fmt.Sprintf("verdict %d", verdict), func(t *testing.T) {
			world := newAffinityWorld(t, config.BruteForceAffinity{LoginFailureBudget: 1})
			world.verifiedSuccess(t, officeLogin, natClientIP)
			banNetwork(t, world, "attacker")

			if admitted, _ := world.passThroughAttempt(t, officeLogin, "wrong-1", verdict); !admitted {
				t.Fatal("known login was not admitted")
			}

			if admitted, verdict := world.passThroughAttempt(t, officeLogin, "wrong-2", definitions.AuthResultFail); !admitted {
				t.Fatalf("refunded budget was still consumed: verdict %q", verdict)
			}

			if admitted, _ := world.passThroughAttempt(t, officeLogin, "wrong-3", definitions.AuthResultFail); admitted {
				t.Fatal("budget of one verified wrong password admitted a second one")
			}
		})
	}
}

// TestAffinityLoginBudgetIsSharedAcrossProtocols pins that one username has one budget, not one per protocol.
func TestAffinityLoginBudgetIsSharedAcrossProtocols(t *testing.T) {
	world := newAffinityWorld(t, config.BruteForceAffinity{LoginFailureBudget: 1})
	world.verifiedSuccess(t, officeLogin, natClientIP)
	banNetwork(t, world, "attacker")

	if admitted, _ := world.passThroughAttempt(t, officeLogin, "wrong-1", definitions.AuthResultFail); !admitted {
		t.Fatal("known login was not admitted")
	}

	auth, ctx := world.request(t, officeLogin, officeLogin, "wrong-2", natClientIP)
	auth.Request.Protocol = config.NewProtocol(definitions.ProtoPOP3)
	world.cfg.Server.BruteForceProtocols = append(world.cfg.Server.BruteForceProtocols, config.NewProtocol(definitions.ProtoPOP3))

	if !auth.CheckBruteForce(ctx) {
		t.Fatal("another protocol of the same username got a fresh budget")
	}
}

// TestAffinityNetworkRefusalReleasesLoginUnit pins that a refused network reservation does not consume the login's
// own budget.
func TestAffinityNetworkRefusalReleasesLoginUnit(t *testing.T) {
	world := newAffinityWorld(t, config.BruteForceAffinity{NetworkFailureBudget: 1})
	world.verifiedSuccess(t, officeLogin, natClientIP)
	world.verifiedSuccess(t, "colleague@example.test", natClientIP)
	banNetwork(t, world, "attacker")

	if admitted, _ := world.passThroughAttempt(t, "colleague@example.test", "wrong", definitions.AuthResultFail); !admitted {
		t.Fatal("first known login was not admitted")
	}

	if admitted, verdict := world.passThroughAttempt(t, officeLogin, "wrong", definitions.AuthResultFail); admitted ||
		verdict != bruteforce.AffinityVerdictNetworkBudgetExhausted {
		t.Fatalf("second login admitted=%t verdict=%q, want the network budget exhausted", admitted, verdict)
	}

	key := world.cfg.Server.Redis.Prefix + definitions.RedisBFAffinityPrefix + "fail:{" + officeLogin + "}"
	if members, err := world.storage.ZMembers(key); err == nil && len(members) != 0 {
		t.Fatalf("refused admission kept login reservations %v", members)
	}
}

// TestAffinitySharedReservationSurvivesForeignRefund reproduces a forced refund: two parallel requests with the same
// password share one budget member. When the second is verified wrong and the first, which added the member, ends with
// a temporary failure, the first must not give back the unit the verified failure consumed.
func TestAffinitySharedReservationSurvivesForeignRefund(t *testing.T) {
	world := newAffinityWorld(t, config.BruteForceAffinity{LoginFailureBudget: 1})
	world.verifiedSuccess(t, officeLogin, natClientIP)
	banNetwork(t, world, "attacker")

	first, firstCtx := world.request(t, officeLogin, officeLogin, "guess", natClientIP)
	second, secondCtx := world.request(t, officeLogin, officeLogin, "guess", natClientIP)

	if first.CheckBruteForce(firstCtx) || second.CheckBruteForce(secondCtx) {
		t.Fatal("known login was not admitted")
	}

	second.settleBruteForceRequest(secondCtx.Request.Context(), definitions.AuthResultFail)
	first.settleBruteForceRequest(firstCtx.Request.Context(), definitions.AuthResultTempFail)

	if admitted, verdict := world.passThroughAttempt(t, officeLogin, "next-guess", definitions.AuthResultFail); admitted {
		t.Fatalf("budget of one was still open after a verified wrong password (verdict %q)", verdict)
	}
}

// TestAffinitySharedReservationIsRefundedWithoutFailure reproduces the budget leak of shared reservations: parallel
// requests with the same password share one member, and when none of them is verified wrong, the unit must come back,
// also when the reusing request is refused by the network budget.
func TestAffinitySharedReservationIsRefundedWithoutFailure(t *testing.T) {
	tests := []struct {
		name    string
		verdict definitions.AuthResult
	}{
		{name: "both verified correct", verdict: definitions.AuthResultOK},
		{name: "both temporary failures", verdict: definitions.AuthResultTempFail},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			world := newAffinityWorld(t, config.BruteForceAffinity{LoginFailureBudget: 1, NetworkFailureBudget: 1})
			world.verifiedSuccess(t, officeLogin, natClientIP)
			banNetwork(t, world, "attacker")

			first, firstCtx := world.request(t, officeLogin, officeLogin, "same-password", natClientIP)
			second, secondCtx := world.request(t, officeLogin, officeLogin, "same-password", natClientIP)

			if first.CheckBruteForce(firstCtx) || second.CheckBruteForce(secondCtx) {
				t.Fatal("known login was not admitted")
			}

			second.settleBruteForceRequest(secondCtx.Request.Context(), tt.verdict)
			first.settleBruteForceRequest(firstCtx.Request.Context(), tt.verdict)

			if admitted, verdict := world.passThroughAttempt(t, officeLogin, "other-password", definitions.AuthResultOK); !admitted {
				t.Fatalf("budget leaked after requests without a verified failure (verdict %q)", verdict)
			}
		})
	}
}

// TestAffinityRefusedReuserKeepsAdderRefund pins that a request reusing the login member but refused by its own
// network budget does not take the refund right of the request that added the login member. Known networks are /32
// here, so both requests come from different known networks inside the same banned /24.
func TestAffinityRefusedReuserKeepsAdderRefund(t *testing.T) {
	const otherClientIP = "198.51.100.18"

	world := newAffinityWorld(t, config.BruteForceAffinity{LoginFailureBudget: 2, NetworkFailureBudget: 1})
	world.cfg.BruteForce.IPScoping.AffinityIPv4CIDR = 32
	world.verifiedSuccess(t, officeLogin, natClientIP)
	world.verifiedSuccess(t, officeLogin, otherClientIP)
	world.verifiedSuccess(t, "colleague@example.test", otherClientIP)
	banNetwork(t, world, "attacker")

	first, firstCtx := world.request(t, officeLogin, officeLogin, "same-password", natClientIP)
	if first.CheckBruteForce(firstCtx) {
		t.Fatal("known login was not admitted")
	}

	// The colleague spends the only unit of the other known network.
	colleague, colleagueCtx := world.request(t, "colleague@example.test", "colleague@example.test", "x", otherClientIP)
	if colleague.CheckBruteForce(colleagueCtx) {
		t.Fatal("colleague was not admitted")
	}

	colleague.settleBruteForceRequest(colleagueCtx.Request.Context(), definitions.AuthResultFail)

	second, secondCtx := world.request(t, officeLogin, officeLogin, "same-password", otherClientIP)
	if !second.CheckBruteForce(secondCtx) {
		t.Fatal("second request passed although its network budget was exhausted")
	}

	second.settleBruteForceRequest(secondCtx.Request.Context(), definitions.AuthResultUnset)
	first.settleBruteForceRequest(firstCtx.Request.Context(), definitions.AuthResultTempFail)

	key := bruteforce.AffinityLoginBudgetRedisKey(world.cfg.Server.Redis.Prefix, officeLogin)
	if members, err := world.storage.ZMembers(key); err == nil && len(members) != 0 {
		t.Fatalf("login budget kept %v after the adder ended without a verified failure", members)
	}
}

// TestAffinityBudgetHoldsWhileReuserIsInFlight reproduces the budget overshoot: when the request that added a member
// ends without a verified failure while a parallel request with the same password is still being checked, the member
// must keep its slot, so a new password cannot take it and the later failure cannot push the budget past its bound.
func TestAffinityBudgetHoldsWhileReuserIsInFlight(t *testing.T) {
	world := newAffinityWorld(t, config.BruteForceAffinity{LoginFailureBudget: 1})
	world.verifiedSuccess(t, officeLogin, natClientIP)
	banNetwork(t, world, "attacker")

	adder, adderCtx := world.request(t, officeLogin, officeLogin, "guess-1", natClientIP)
	reuser, reuserCtx := world.request(t, officeLogin, officeLogin, "guess-1", natClientIP)

	if adder.CheckBruteForce(adderCtx) || reuser.CheckBruteForce(reuserCtx) {
		t.Fatal("known login was not admitted")
	}

	adder.settleBruteForceRequest(adderCtx.Request.Context(), definitions.AuthResultTempFail)

	if admitted, verdict := world.passThroughAttempt(t, officeLogin, "guess-2", definitions.AuthResultFail); admitted {
		t.Fatalf("a new password took the slot of an in-flight reservation (verdict %q)", verdict)
	}

	reuser.settleBruteForceRequest(reuserCtx.Request.Context(), definitions.AuthResultFail)

	key := bruteforce.AffinityLoginBudgetRedisKey(world.cfg.Server.Redis.Prefix, officeLogin)
	if members, err := world.storage.ZMembers(key); err != nil || len(members) != 1 {
		t.Fatalf("login budget members = %v (err %v), want exactly the one verified failure", members, err)
	}
}

// flushAffinityBudgets deletes every affinity budget set and holder hash, as an administrative flush does.
func (w *bruteForceEventWorld) flushAffinityBudgets() {
	for _, key := range w.storage.Keys() {
		if strings.Contains(key, definitions.RedisBFAffinityPrefix+"fail:") ||
			strings.Contains(key, definitions.RedisBFAffinityPrefix+"net:") {
			w.storage.Del(key)
		}
	}
}

// TestAffinityFlushInFlightKeepsBudgetBound reproduces the overshoot after an administrative flush: a request that
// held a member before the flush must neither release the hold of a request that re-reserved the member afterwards nor
// re-add its member past the budget.
func TestAffinityFlushInFlightKeepsBudgetBound(t *testing.T) {
	t.Run("stale release", func(t *testing.T) {
		world := newAffinityWorld(t, config.BruteForceAffinity{LoginFailureBudget: 1})
		world.verifiedSuccess(t, officeLogin, natClientIP)
		banNetwork(t, world, "attacker")

		stale, staleCtx := world.request(t, officeLogin, officeLogin, "guess-1", natClientIP)
		if stale.CheckBruteForce(staleCtx) {
			t.Fatal("known login was not admitted")
		}

		world.flushAffinityBudgets()

		current, currentCtx := world.request(t, officeLogin, officeLogin, "guess-1", natClientIP)
		if current.CheckBruteForce(currentCtx) {
			t.Fatal("known login was not admitted after the flush")
		}

		stale.settleBruteForceRequest(staleCtx.Request.Context(), definitions.AuthResultTempFail)

		if admitted, _ := world.passThroughAttempt(t, officeLogin, "guess-2", definitions.AuthResultFail); admitted {
			t.Fatal("a release from before the flush freed the slot of a request still in flight")
		}

		current.settleBruteForceRequest(currentCtx.Request.Context(), definitions.AuthResultFail)
	})

	t.Run("stale commit", func(t *testing.T) {
		world := newAffinityWorld(t, config.BruteForceAffinity{LoginFailureBudget: 1})
		world.verifiedSuccess(t, officeLogin, natClientIP)
		banNetwork(t, world, "attacker")

		stale, staleCtx := world.request(t, officeLogin, officeLogin, "guess-1", natClientIP)
		if stale.CheckBruteForce(staleCtx) {
			t.Fatal("known login was not admitted")
		}

		world.flushAffinityBudgets()

		if admitted, _ := world.passThroughAttempt(t, officeLogin, "guess-2", definitions.AuthResultFail); !admitted {
			t.Fatal("the flushed budget did not admit a new password")
		}

		stale.settleBruteForceRequest(staleCtx.Request.Context(), definitions.AuthResultFail)

		key := bruteforce.AffinityLoginBudgetRedisKey(world.cfg.Server.Redis.Prefix, officeLogin)
		if members, _ := world.storage.ZMembers(key); len(members) != 1 {
			t.Fatalf("budget of one holds members %v after a commit from before the flush", members)
		}
	})
}
