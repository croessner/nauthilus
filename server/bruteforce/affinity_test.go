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

package bruteforce

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
)

const affinityTestClientIP = "198.51.100.17"

// newAffinityClockFixture returns an affinity component with a settable clock, budget one, and one known network.
func newAffinityClockFixture(t *testing.T) (*Affinity, *time.Time, AffinityLogin) {
	t.Helper()

	return newTunedAffinityFixture(t, &config.BruteForceSection{
		Affinity: config.BruteForceAffinity{Enabled: true, LoginFailureBudget: 1},
	})
}

// newTunedAffinityFixture returns an affinity component of section with a settable clock and one known network of
// affinityTestClientIP.
func newTunedAffinityFixture(t *testing.T, section *config.BruteForceSection) (*Affinity, *time.Time, AffinityLogin) {
	t.Helper()

	storage := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: storage.Addr()})

	t.Cleanup(func() { _ = client.Close() })

	cfg := &config.FileSettings{
		Server:     &config.ServerSection{Redis: config.Redis{Prefix: "aff_"}},
		BruteForce: section,
	}
	redisClient := rediscli.NewTestClient(client)

	// Script upload reads the process-wide configuration.
	config.SetTestFile(cfg)
	rediscli.ClearScriptCache()
	ResetAffinityRecordThrottle()

	clock := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	affinity := NewAffinity(cfg, log.GetLogger(), redisClient)
	affinity.now = func() time.Time { return clock }

	login := AffinityLogin{Username: "office@example.test", Protocol: "imap"}
	affinity.RecordSuccess(t.Context(), login, affinityTestClientIP)

	return affinity, &clock, login
}

// TestAffinityHeldMemberSurvivesItsOriginalWindow reproduces the trim overshoot: a member that another request still
// holds must keep its slot past the window of its first reservation, because every held reuse moves its score to now.
func TestAffinityHeldMemberSurvivesItsOriginalWindow(t *testing.T) {
	affinity, clock, login := newAffinityClockFixture(t)
	guess := secret.New("guess-1")

	first := affinity.Admit(t.Context(), login, affinityTestClientIP, guess)

	*clock = clock.Add(23 * time.Hour)
	second := affinity.Admit(t.Context(), login, affinityTestClientIP, guess)

	if !first.Admitted || !second.Admitted {
		t.Fatalf("admissions = %q, %q; want both admitted", first.Verdict, second.Verdict)
	}

	affinity.Refund(t.Context(), first)

	*clock = clock.Add(time.Hour + time.Second)

	if other := affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess-2")); other.Admitted {
		t.Fatal("a new password took the slot of a member still held by a request in flight")
	}

	affinity.Commit(t.Context(), second)
}

// TestAffinityNetworkUsesAffinityScope pins the known-network form of client addresses: the ip_scoping prefix
// lengths, the IPv4 form of an IPv4-mapped address, and no network for an invalid address or a missing configuration.
func TestAffinityNetworkUsesAffinityScope(t *testing.T) {
	defaults := &config.FileSettings{BruteForce: &config.BruteForceSection{}}
	tuned := &config.FileSettings{BruteForce: &config.BruteForceSection{
		IPScoping: config.IPScoping{AffinityIPv4CIDR: 28, AffinityIPv6CIDR: 64},
	}}

	tests := []struct {
		name string
		cfg  config.File
		ip   string
		want string
	}{
		{name: "IPv4 default", cfg: defaults, ip: "198.51.100.17", want: "198.51.100.0/24"},
		{name: "IPv4-mapped", cfg: defaults, ip: "::ffff:198.51.100.17", want: "198.51.100.0/24"},
		{name: "IPv6 default", cfg: defaults, ip: "2001:db8:aa:bb::1", want: "2001:db8:aa::/56"},
		{name: "IPv4 tuned", cfg: tuned, ip: "198.51.100.17", want: "198.51.100.16/28"},
		{name: "IPv6 tuned", cfg: tuned, ip: "2001:db8:aa:bb::1", want: "2001:db8:aa:bb::/64"},
		{name: "invalid address", cfg: defaults, ip: "not-an-ip", want: ""},
		{name: "empty address", cfg: defaults, ip: "", want: ""},
		{name: "missing configuration", cfg: nil, ip: "198.51.100.17", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AffinityNetwork(tt.cfg, tt.ip); got != tt.want {
				t.Fatalf("AffinityNetwork(%q) = %q, want %q", tt.ip, got, tt.want)
			}
		})
	}
}

// TestAffinityChangedPrefixForgetsKnownNetworks pins that a changed affinity prefix length forms other networks, so
// networks learned under the old prefix no longer admit and a flush targets the budget of the new network form.
func TestAffinityChangedPrefixForgetsKnownNetworks(t *testing.T) {
	affinity, _, login := newTunedAffinityFixture(t, &config.BruteForceSection{
		Affinity: config.BruteForceAffinity{Enabled: true},
	})

	if admission := affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess")); !admission.Admitted {
		t.Fatalf("verdict under the learning prefix = %q, want admitted", admission.Verdict)
	}

	affinity.cfg.GetBruteForce().IPScoping.AffinityIPv4CIDR = 28

	admission := affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess"))
	if admission.Verdict != AffinityVerdictNoAffinity {
		t.Fatalf("verdict after the prefix change = %q, want %q", admission.Verdict, AffinityVerdictNoAffinity)
	}

	if got := AffinityNetwork(affinity.cfg, affinityTestClientIP); got != "198.51.100.16/28" {
		t.Fatalf("flush network = %q, want the /28 form", got)
	}
}

// TestAffinityBudgetWindowIsConfigurable pins that the failure budget frees its unit after the configured window.
func TestAffinityBudgetWindowIsConfigurable(t *testing.T) {
	affinity, clock, login := newTunedAffinityFixture(t, &config.BruteForceSection{
		Affinity: config.BruteForceAffinity{Enabled: true, LoginFailureBudget: 1, BudgetWindow: 2 * time.Hour},
	})

	first := affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess-1"))
	affinity.Commit(t.Context(), first)

	if other := affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess-2")); other.Admitted {
		t.Fatal("a second password was admitted inside the budget window")
	}

	*clock = clock.Add(2*time.Hour + time.Second)

	if later := affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess-2")); !later.Admitted {
		t.Fatalf("verdict after the configured window = %q, want admitted", later.Verdict)
	}
}

// TestAffinityKnownNetworksAreCapped pins that a login keeps at most max_known_networks networks, newest first.
func TestAffinityKnownNetworksAreCapped(t *testing.T) {
	affinity, clock, login := newTunedAffinityFixture(t, &config.BruteForceSection{
		Affinity: config.BruteForceAffinity{Enabled: true, MaxKnownNetworks: 2},
	})

	for _, clientIP := range []string{"203.0.113.9", "192.0.2.9"} {
		*clock = clock.Add(time.Minute)

		affinity.RecordSuccess(t.Context(), login, clientIP)
	}

	members, err := affinity.redis.GetReadHandle().ZRange(t.Context(), affinity.networksKey(login.identity()), 0, -1).Result()
	if err != nil {
		t.Fatalf("ZRange() error = %v", err)
	}

	if len(members) != 2 || members[0] != "203.0.113.0/24" || members[1] != "192.0.2.0/24" {
		t.Fatalf("known networks = %v, want the two newest", members)
	}
}

// TestAffinityRecordIntervalIsConfigurable pins that one instance refreshes a known network only once per configured
// record interval.
func TestAffinityRecordIntervalIsConfigurable(t *testing.T) {
	affinity, clock, login := newTunedAffinityFixture(t, &config.BruteForceSection{
		Affinity: config.BruteForceAffinity{Enabled: true, RecordInterval: 10 * time.Minute},
	})

	recorded := func() float64 {
		t.Helper()

		score, err := affinity.redis.GetReadHandle().ZScore(t.Context(), affinity.networksKey(login.identity()),
			"198.51.100.0/24").Result()
		if err != nil {
			t.Fatalf("ZScore() error = %v", err)
		}

		return score
	}

	learned := recorded()

	*clock = clock.Add(9 * time.Minute)

	affinity.RecordSuccess(t.Context(), login, affinityTestClientIP)

	if got := recorded(); got != learned {
		t.Fatalf("score refreshed inside the record interval: %v, want %v", got, learned)
	}

	*clock = clock.Add(2 * time.Minute)

	affinity.RecordSuccess(t.Context(), login, affinityTestClientIP)

	if got := recorded(); got != float64(clock.Unix()) {
		t.Fatalf("score after the record interval = %v, want %v", got, float64(clock.Unix()))
	}
}

// affinityMetricDelta reads a set of labelled affinity counters before and after a step.
type affinityMetricDelta struct {
	before map[string]float64
	read   map[string]func() float64
}

// newAffinityMetricDelta snapshots the budget, match, record and decision counters the affinity tests assert on.
func newAffinityMetricDelta() *affinityMetricDelta {
	metrics := stats.GetMetrics()
	budget := func(kind, outcome string) func() float64 {
		return func() float64 {
			return testutil.ToFloat64(metrics.GetAffinityBudgetTotal().WithLabelValues(kind, outcome))
		}
	}

	read := map[string]func() float64{
		"login reserved":    budget(AffinityBudgetLogin, AffinityBudgetReserved),
		"network reserved":  budget(AffinityBudgetNetwork, AffinityBudgetReserved),
		"login exhausted":   budget(AffinityBudgetLogin, AffinityBudgetExhausted),
		"network exhausted": budget(AffinityBudgetNetwork, AffinityBudgetExhausted),
		"login released":    budget(AffinityBudgetLogin, AffinityBudgetReleased),
		"login refunded":    budget(AffinityBudgetLogin, AffinityBudgetRefunded),
		"network refunded":  budget(AffinityBudgetNetwork, AffinityBudgetRefunded),
		"login committed":   budget(AffinityBudgetLogin, AffinityBudgetCommitted),
		"network committed": budget(AffinityBudgetNetwork, AffinityBudgetCommitted),
		"ipv4 match": func() float64 {
			return testutil.ToFloat64(metrics.GetAffinityMatchesTotal().WithLabelValues(AffinityKeyNetwork, "ipv4"))
		},
		"recorded": func() float64 {
			return testutil.ToFloat64(metrics.GetAffinityRecordsTotal().WithLabelValues(AffinityRecordRecorded,
				AffinityKeyNetwork))
		},
		"throttled": func() float64 {
			return testutil.ToFloat64(metrics.GetAffinityRecordsTotal().WithLabelValues(AffinityRecordThrottled,
				AffinityKeyNetwork))
		},
	}

	delta := &affinityMetricDelta{before: make(map[string]float64, len(read)), read: read}
	for name, value := range read {
		delta.before[name] = value()
	}

	return delta
}

// assert fails unless every named counter moved by its wanted delta; unnamed counters must not move.
func (d *affinityMetricDelta) assert(t *testing.T, want map[string]float64) {
	t.Helper()

	for name, value := range d.read {
		if got := value() - d.before[name]; got != want[name] {
			t.Errorf("%s delta = %v, want %v", name, got, want[name])
		}
	}
}

// TestAffinityBudgetMetricsFollowTheLifecycle pins the budget, match and record counters of one pass-through: a match
// reserves both budgets, a second password exhausts the login budget, a refund returns both units, and a verified
// failure commits them.
func TestAffinityBudgetMetricsFollowTheLifecycle(t *testing.T) {
	affinity, _, login := newAffinityClockFixture(t)
	delta := newAffinityMetricDelta()

	first := affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess-1"))
	_ = affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess-2"))
	affinity.Refund(t.Context(), first)

	again := affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess-3"))
	affinity.Commit(t.Context(), again)
	affinity.RecordSuccess(t.Context(), login, affinityTestClientIP)

	delta.assert(t, map[string]float64{
		"ipv4 match": 3, "login reserved": 2, "network reserved": 2, "login exhausted": 1,
		"login refunded": 1, "network refunded": 1, "login committed": 1, "network committed": 1, "throttled": 1,
	})
}

// TestAffinityNetworkRefusalCountsReleasedLoginUnit pins that a refused network reservation counts the rollback of the
// login unit as released, not as a refund of a finished request.
func TestAffinityNetworkRefusalCountsReleasedLoginUnit(t *testing.T) {
	affinity, _, login := newTunedAffinityFixture(t, &config.BruteForceSection{
		Affinity: config.BruteForceAffinity{Enabled: true, LoginFailureBudget: 5, NetworkFailureBudget: 1},
	})
	colleague := AffinityLogin{Username: "colleague@example.test", Protocol: "imap"}

	affinity.RecordSuccess(t.Context(), colleague, affinityTestClientIP)

	delta := newAffinityMetricDelta()

	_ = affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("guess-1"))
	refused := affinity.Admit(t.Context(), colleague, affinityTestClientIP, secret.New("guess-2"))

	if refused.Verdict != AffinityVerdictNetworkBudgetExhausted {
		t.Fatalf("verdict = %q, want %q", refused.Verdict, AffinityVerdictNetworkBudgetExhausted)
	}

	delta.assert(t, map[string]float64{
		"ipv4 match": 2, "login reserved": 2, "network reserved": 1, "network exhausted": 1, "login released": 1,
	})
}
