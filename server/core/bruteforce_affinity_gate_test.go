// Copyright (C) 2026 Christian Rößner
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
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/gin-gonic/gin"
)

const (
	gateFact      = "plugin.geoip.asn"
	gateHomeASN   = int64(3320)
	gateForeignIP = "203.0.113.50"
)

// newAffinityGateWorld returns a world with one ASN affinity fact and a login that authenticated from another network
// with the home ASN, and bans the NAT network.
func newAffinityGateWorld(t *testing.T) *bruteForceEventWorld {
	t.Helper()

	world := newAffinityWorld(t, config.BruteForceAffinity{
		Facts: []config.BruteForceAffinityFact{{Fact: gateFact}},
	})

	auth, ctx := world.request(t, officeLogin, officeLogin, "correct-"+officeLogin, gateForeignIP)
	gate := gateExecution(t, auth, ctx, gateHomeASN)
	gate.recordBruteForceAffinity()

	banNetwork(t, world, "attacker")

	return world
}

// gateExecution returns a candidate execution of auth whose earlier checkpoints produced the ASN fact asn.
func gateExecution(t *testing.T, auth *AuthState, ctx *gin.Context, asn int64) *authnCandidateExecution {
	t.Helper()

	value, err := decision.NewValue(decision.ValueInput{Integer: &asn})
	if err != nil {
		t.Fatalf("NewValue() error = %v", err)
	}

	provenance, err := decision.NewProvenance(decision.FactSourcePlugin, "geoip", "environment")
	if err != nil {
		t.Fatalf("NewProvenance() error = %v", err)
	}

	fact, err := decision.NewFact(gateFact, decision.FactCategoryEnvironment, value, provenance)
	if err != nil {
		t.Fatalf("NewFact() error = %v", err)
	}

	facts, err := decision.NewFactSet([]decision.Fact{fact})
	if err != nil {
		t.Fatalf("NewFactSet() error = %v", err)
	}

	return &authnCandidateExecution{auth: auth, ginCtx: ctx, providerFacts: facts}
}

// TestAffinityGateDefersBanHitWithKnownFacts reproduces the pending ban hit: a login without a known network but with
// a known fact value is not rejected at pre_auth, gets no ban-hit side effects there, and keeps the active ban.
func TestAffinityGateDefersBanHitWithKnownFacts(t *testing.T) {
	world := newAffinityGateWorld(t)

	auth, ctx := world.request(t, officeLogin, officeLogin, "correct-"+officeLogin, natClientIP)
	if auth.CheckBruteForce(ctx) {
		t.Fatal("a login with a known fact value was rejected at pre_auth")
	}

	if auth.Runtime.bruteForcePending == nil || auth.Runtime.BruteForceAffinity != bruteForceAffinityVerdictPending {
		t.Fatalf("pending = %v, affinity = %q; want a pending ban hit", auth.Runtime.bruteForcePending, auth.Runtime.BruteForceAffinity)
	}

	if auth.Runtime.BruteForceBanActive == nil || !*auth.Runtime.BruteForceBanActive {
		t.Fatal("the pending request lost its active-ban fact")
	}

	if events := world.events.take(); hasEventKind(events, pluginapi.BruteForceBanHit) {
		t.Fatalf("the pending request emitted a ban hit before the gate: %+v", events)
	}
}

// TestAffinityGateAdmitsKnownFactValue pins that the gate lets a pending login with its known fact value through to
// its credential check and that its verdict settles the fact budget.
func TestAffinityGateAdmitsKnownFactValue(t *testing.T) {
	world := newAffinityGateWorld(t)

	auth, ctx := world.request(t, officeLogin, officeLogin, "wrong", natClientIP)
	_ = auth.CheckBruteForce(ctx)

	if gateExecution(t, auth, ctx, gateHomeASN).prepareBruteForceAffinityProvider() {
		t.Fatal("the gate ended the checkpoint for a known fact value")
	}

	if !auth.Runtime.BruteForcePassThrough || auth.Runtime.BruteForceAffinity != bruteforce.AffinityVerdictAdmitted {
		t.Fatalf("pass-through = %t, affinity = %q; want admitted", auth.Runtime.BruteForcePassThrough, auth.Runtime.BruteForceAffinity)
	}

	auth.settleBruteForceRequest(ctx.Request.Context(), definitions.AuthResultFail)
}

// TestAffinityGateEnforcesUnknownFactValue pins that the gate enforces the deferred ban hit for an unknown fact value:
// the checkpoint ends with a pre-auth failure and the ban-hit side effects run then.
func TestAffinityGateEnforcesUnknownFactValue(t *testing.T) {
	world := newAffinityGateWorld(t)

	auth, ctx := world.request(t, officeLogin, officeLogin, "correct-"+officeLogin, natClientIP)
	_ = auth.CheckBruteForce(ctx)
	_ = world.events.take()

	gate := gateExecution(t, auth, ctx, 64512)
	if !gate.prepareBruteForceAffinityProvider() {
		t.Fatal("the gate let an unknown fact value through")
	}

	if gate.preAuthResult != definitions.AuthResultFail || auth.Runtime.BruteForcePassThrough {
		t.Fatalf("pre-auth result = %v, pass-through = %t; want a failure", gate.preAuthResult, auth.Runtime.BruteForcePassThrough)
	}

	if auth.Runtime.BruteForceAffinity != bruteforce.AffinityVerdictNoAffinity {
		t.Fatalf("affinity = %q, want %q", auth.Runtime.BruteForceAffinity, bruteforce.AffinityVerdictNoAffinity)
	}

	if events := world.events.take(); !hasEventKind(events, pluginapi.BruteForceBanHit) {
		t.Fatalf("the enforced ban emitted no ban hit: %+v", events)
	}
}

// TestAffinityGateIgnoresRequestsWithoutPendingBan pins that the gate leaves every other request alone.
func TestAffinityGateIgnoresRequestsWithoutPendingBan(t *testing.T) {
	world := newAffinityGateWorld(t)

	auth, ctx := world.request(t, "colleague@example.test", "colleague@example.test", "x", "192.0.2.80")
	if gateExecution(t, auth, ctx, gateHomeASN).prepareBruteForceAffinityProvider() || auth.Runtime.BruteForcePassThrough {
		t.Fatal("the gate acted on a request without a pending ban hit")
	}
}

// TestAffinityBanHitWithoutKnownFactsIsEnforcedAtPreAuth pins that a login without known fact values is rejected at
// pre_auth as before.
func TestAffinityBanHitWithoutKnownFactsIsEnforcedAtPreAuth(t *testing.T) {
	world := newAffinityGateWorld(t)

	auth, ctx := world.request(t, "stranger@example.test", "stranger@example.test", "guess", natClientIP)
	if !auth.CheckBruteForce(ctx) || auth.Runtime.bruteForcePending != nil {
		t.Fatal("a login without known fact values was not rejected at pre_auth")
	}
}

// TestAffinityBackstopEnforcesPendingBanBeforeCredentialCheck reproduces the ordering gap: the scheduler may run a
// backend before the gate instance, or skip the gate. The backend must then decide the pending ban hit itself and never
// verify the password, and a later backend must stay blocked once the ban was enforced.
func TestAffinityBackstopEnforcesPendingBanBeforeCredentialCheck(t *testing.T) {
	world := newAffinityGateWorld(t)

	auth, ctx := world.request(t, officeLogin, officeLogin, "correct-"+officeLogin, natClientIP)
	_ = auth.CheckBruteForce(ctx)
	_ = world.events.take()

	execution := gateExecution(t, auth, ctx, 64512)

	for attempt := range 2 {
		terminal, err := execution.prepareBackendPlan(backendExecutionPlan{})
		if err != nil || !terminal {
			t.Fatalf("backend %d: terminal = %t, err = %v; want a terminal block", attempt, terminal, err)
		}

		if execution.backendReady || execution.backendResult != nil {
			t.Fatalf("backend %d verified the password behind an enforced ban", attempt)
		}
	}

	if execution.preAuthResult != definitions.AuthResultFail {
		t.Fatalf("pre-auth result = %v, want a failure", execution.preAuthResult)
	}

	if events := world.events.take(); !hasEventKind(events, pluginapi.BruteForceBanHit) {
		t.Fatalf("the backstop enforced the ban without a ban hit: %+v", events)
	}
}

// TestAffinitySettlementReportsBanHitOfUndecidedPending pins that a pending ban hit that another control ended before
// any gate still gets its ban-hit side effects when the request settles.
func TestAffinitySettlementReportsBanHitOfUndecidedPending(t *testing.T) {
	world := newAffinityGateWorld(t)

	auth, ctx := world.request(t, officeLogin, officeLogin, "correct-"+officeLogin, natClientIP)
	_ = auth.CheckBruteForce(ctx)
	_ = world.events.take()

	gateExecution(t, auth, ctx, gateHomeASN).settleBruteForceRequest(ctx.Request.Context())

	if auth.Runtime.bruteForcePending != nil {
		t.Fatal("settlement left the pending ban hit in place")
	}

	if events := world.events.take(); !hasEventKind(events, pluginapi.BruteForceBanHit) {
		t.Fatalf("the undecided pending ban hit emitted no ban hit: %+v", events)
	}
}
