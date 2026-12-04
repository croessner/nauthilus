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

package core

import (
	"maps"
	"strings"
	"testing"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

// sealWideRuleName names a wider, longer bucket next to the NAT rule that never fills in these scenarios.
const sealWideRuleName = "wide-network"

// newSealWorld configures the NAT rule that bans after three failures and a wide /16 bucket that does not.
func newSealWorld(t *testing.T) *bruteForceEventWorld {
	t.Helper()

	return newBruteForceEventWorld(t,
		config.BruteForceRule{
			Name: natRuleName, Period: time.Hour, CIDR: 24, IPv4: true, FailedRequests: 3, BanTime: time.Hour,
		},
		config.BruteForceRule{
			Name: sealWideRuleName, Period: 24 * time.Hour, CIDR: 16, IPv4: true, FailedRequests: 20, BanTime: time.Hour,
		},
	)
}

// windowCounts returns every stored bucket window counter by key.
func (w *bruteForceEventWorld) windowCounts(t *testing.T) map[string]string {
	t.Helper()

	counts := make(map[string]string)

	for _, key := range w.storage.Keys() {
		if !strings.Contains(key, ":win:") {
			continue
		}

		value, err := w.storage.Get(key)
		if err != nil {
			t.Fatalf("read %s: %v", key, err)
		}

		counts[key] = value
	}

	return counts
}

// countedRules returns the rule names of the counted increments of a recorded event batch.
func countedRules(events []pluginapi.BruteForceEvent) []string {
	rules := make([]string, 0)

	for _, event := range countedEvents(events) {
		rules = append(rules, event.Rule)
	}

	return rules
}

// TestBlockedRetriesNeverCountEvenWithBruteForceLearning reproduces the self-feeding quota: a request rejected only
// because of an active ban never had its password checked, so it must not increment any bucket, also not when
// brute_force learning is configured.
func TestBlockedRetriesNeverCountEvenWithBruteForceLearning(t *testing.T) {
	tests := []struct {
		name       string
		obligation bruteForceUpdateObligation
	}{
		{name: "argument-free obligation", obligation: bruteForceUpdateObligation{}},
		{name: "brute_force feature", obligation: bruteForceUpdateObligation{
			featureName: definitions.ControlBruteForce, environmentName: definitions.ControlBruteForce,
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			world := newSealWorld(t)
			world.cfg.BruteForce.Learning = []*config.RuntimeModule{mustCurrentBehaviorModule(t, definitions.ControlBruteForce)}

			banNetwork(t, world, "attacker")

			before := world.windowCounts(t)
			rwpKeysBefore := len(world.rwpWindowKeys())

			for range 4 {
				world.blockedObligationRetry(t, officeLogin, tt.obligation)
			}

			if counted := countedEvents(world.events.take()); len(counted) != 0 {
				t.Fatalf("blocked retries counted %d increments, want none: %+v", len(counted), counted)
			}

			if after := world.windowCounts(t); !maps.Equal(after, before) {
				t.Fatalf("bucket counters changed behind the ban: before %v, after %v", before, after)
			}

			if after := len(world.rwpWindowKeys()); after != rwpKeysBefore {
				t.Fatalf("RWP window keys = %d, want %d: an unverified password was committed", after, rwpKeysBefore)
			}
		})
	}
}

// TestAffinityVerifiedFailureSkipsOnlyTheSealedBucket pins the pass-through accounting: a wrong password that an
// account affinity let through to its credential check is real evidence for the other matching buckets, but the bucket
// whose own ban let it through stays frozen.
func TestAffinityVerifiedFailureSkipsOnlyTheSealedBucket(t *testing.T) {
	bruteforce.ResetAffinityRecordThrottle()

	world := newSealWorld(t)
	world.cfg.BruteForce.Affinity = config.BruteForceAffinity{Enabled: true}
	world.verifiedSuccess(t, officeLogin, natClientIP)

	banNetwork(t, world, "attacker")

	before := world.windowCounts(t)

	auth, ctx := world.request(t, officeLogin, officeLogin, "office-wrong", natClientIP)
	if auth.CheckBruteForce(ctx) || !auth.Runtime.BruteForcePassThrough {
		t.Fatal("known login was not let through the ban to its credential check")
	}

	auth.UpdateBruteForceBucketsCounter(ctx)
	auth.settleBruteForceRequest(ctx.Request.Context(), definitions.AuthResultFail)

	if rules := countedRules(world.events.take()); len(rules) != 1 || rules[0] != sealWideRuleName {
		t.Fatalf("verified pass-through failure counted %v, want only %s", rules, sealWideRuleName)
	}

	after := world.windowCounts(t)
	changed := make([]string, 0)

	for key, value := range after {
		if before[key] != value {
			changed = append(changed, key)
		}
	}

	if len(changed) != 1 || !strings.Contains(changed[0], "/16") {
		t.Fatalf("changed counters = %v, want only the wide /16 bucket", changed)
	}

	if auth.Runtime.BruteForceError {
		t.Fatal("a skipped sealed bucket was reported as a brute-force error")
	}
}

// TestUnverifiedRejectionAfterPassThroughStillLearns guards the boundary of the ban-hit rule: a request that the
// affinity let through and that another control then rejected before the credential check was not rejected because of
// the ban, so its configured learning still counts into the buckets that are not sealed.
func TestUnverifiedRejectionAfterPassThroughStillLearns(t *testing.T) {
	bruteforce.ResetAffinityRecordThrottle()

	world := newSealWorld(t)
	world.cfg.BruteForce.Affinity = config.BruteForceAffinity{Enabled: true}
	world.cfg.BruteForce.Learning = []*config.RuntimeModule{mustCurrentBehaviorModule(t, definitions.ControlRBL)}
	world.verifiedSuccess(t, officeLogin, natClientIP)

	banNetwork(t, world, "attacker")

	auth, ctx := world.request(t, officeLogin, officeLogin, "office-unverified", natClientIP)
	if auth.CheckBruteForce(ctx) || !auth.Runtime.BruteForcePassThrough {
		t.Fatal("known login was not let through the ban")
	}

	auth.executeBruteForceUpdateObligation(ctx, bruteForceUpdateObligation{
		featureName: definitions.ControlRBL, environmentName: definitions.ControlRBL,
	})

	if rules := countedRules(world.events.take()); len(rules) != 1 || rules[0] != sealWideRuleName {
		t.Fatalf("learned rejection after pass-through counted %v, want only %s", rules, sealWideRuleName)
	}
}
