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
	"github.com/redis/go-redis/v9"
)

const affinityTestClientIP = "198.51.100.17"

// newAffinityClockFixture returns an affinity component with a settable clock, budget one, and one known network.
func newAffinityClockFixture(t *testing.T) (*Affinity, *time.Time, AffinityLogin) {
	t.Helper()

	storage := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: storage.Addr()})

	t.Cleanup(func() { _ = client.Close() })

	cfg := &config.FileSettings{
		Server:     &config.ServerSection{Redis: config.Redis{Prefix: "aff_"}},
		BruteForce: &config.BruteForceSection{Affinity: config.BruteForceAffinity{Enabled: true, LoginFailureBudget: 1}},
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
