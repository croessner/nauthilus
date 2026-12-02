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

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	affinityTestFact       = "plugin.geoip.asn"
	affinityTestOtherIP    = "203.0.113.50"
	affinityTestHomeASN    = "3320"
	affinityTestForeignASN = "64512"
)

// newFactAffinityFixture returns an affinity component with one ASN fact and a login that authenticated from
// affinityTestClientIP with affinityTestHomeASN.
func newFactAffinityFixture(t *testing.T, fact config.BruteForceAffinityFact) (*Affinity, *time.Time, AffinityLogin) {
	t.Helper()

	affinity, clock, login := newTunedAffinityFixture(t, &config.BruteForceSection{
		Affinity: config.BruteForceAffinity{
			Enabled: true, LoginFailureBudget: 3, Facts: []config.BruteForceAffinityFact{fact},
		},
	})

	affinity.RecordFacts(t.Context(), login, []AffinityFactValue{{Fact: affinityTestFact, Value: affinityTestHomeASN}})

	return affinity, clock, login
}

// TestAffinityFactAdmitsKnownValueFromAnotherNetwork reproduces the mobile-network case: a login that authenticated
// with an ASN passes a ban from an unknown network of the same ASN, and an unknown ASN stays blocked.
func TestAffinityFactAdmitsKnownValueFromAnotherNetwork(t *testing.T) {
	affinity, _, login := newFactAffinityFixture(t, config.BruteForceAffinityFact{Fact: affinityTestFact})

	if network := affinity.Admit(t.Context(), login, affinityTestOtherIP, secret.New("pw")); network.Admitted {
		t.Fatal("an unknown network was admitted by its network")
	}

	known, err := affinity.HasKnownFacts(t.Context(), login)
	if err != nil || !known {
		t.Fatalf("HasKnownFacts() = %t, %v; want true", known, err)
	}

	foreign := affinity.AdmitFacts(t.Context(), login, secret.New("pw"),
		[]AffinityFactValue{{Fact: affinityTestFact, Value: affinityTestForeignASN}})
	if foreign.Verdict != AffinityVerdictNoAffinity {
		t.Fatalf("foreign ASN verdict = %q, want %q", foreign.Verdict, AffinityVerdictNoAffinity)
	}

	home := affinity.AdmitFacts(t.Context(), login, secret.New("pw"),
		[]AffinityFactValue{{Fact: affinityTestFact, Value: affinityTestHomeASN}})
	if !home.Admitted || home.Verdict != AffinityVerdictAdmitted {
		t.Fatalf("home ASN verdict = %q, want admitted", home.Verdict)
	}
}

// TestAffinityFactBudgetIsSharedPerValue pins the per-value budget: all logins with one known fact value together get
// failure_budget wrong passwords per window, and the login budget still applies.
func TestAffinityFactBudgetIsSharedPerValue(t *testing.T) {
	affinity, _, login := newFactAffinityFixture(t, config.BruteForceAffinityFact{Fact: affinityTestFact, FailureBudget: 1})
	colleague := AffinityLogin{Username: "colleague@example.test", Protocol: "imap"}
	home := []AffinityFactValue{{Fact: affinityTestFact, Value: affinityTestHomeASN}}

	affinity.RecordFacts(t.Context(), colleague, home)

	first := affinity.AdmitFacts(t.Context(), login, secret.New("guess-1"), home)
	if !first.Admitted {
		t.Fatalf("first verdict = %q, want admitted", first.Verdict)
	}

	affinity.Commit(t.Context(), first)

	second := affinity.AdmitFacts(t.Context(), colleague, secret.New("guess-2"), home)
	if second.Verdict != AffinityVerdictFactBudgetExhausted {
		t.Fatalf("second verdict = %q, want %q", second.Verdict, AffinityVerdictFactBudgetExhausted)
	}
}

// TestAffinityFactValuesAreCappedPerFact pins that a login keeps at most max_known_values values of one fact and that
// fact values never take slots of known networks.
func TestAffinityFactValuesAreCappedPerFact(t *testing.T) {
	affinity, clock, login := newFactAffinityFixture(t, config.BruteForceAffinityFact{Fact: affinityTestFact, MaxKnownValues: 2})

	for _, asn := range []string{"64500", "64501"} {
		*clock = clock.Add(time.Minute)

		affinity.RecordFacts(t.Context(), login, []AffinityFactValue{{Fact: affinityTestFact, Value: asn}})
	}

	values, err := affinity.redis.GetReadHandle().ZCard(t.Context(), affinity.factsKey(login.identity(), affinityTestFact)).Result()
	if err != nil || values != 2 {
		t.Fatalf("known values = %d, %v; want 2", values, err)
	}

	if oldest := affinity.AdmitFacts(t.Context(), login, secret.New("pw"),
		[]AffinityFactValue{{Fact: affinityTestFact, Value: affinityTestHomeASN}}); oldest.Admitted {
		t.Fatal("the trimmed oldest value still admitted")
	}

	if network := affinity.Admit(t.Context(), login, affinityTestClientIP, secret.New("pw")); !network.Admitted {
		t.Fatalf("known network verdict = %q, want admitted", network.Verdict)
	}
}

// TestAffinityFactKeysHideValues pins that a fact value never appears in clear text in a key or member.
func TestAffinityFactKeysHideValues(t *testing.T) {
	affinity, _, login := newFactAffinityFixture(t, config.BruteForceAffinityFact{Fact: affinityTestFact})

	members, err := affinity.redis.GetReadHandle().ZRange(t.Context(), affinity.factsKey(login.identity(), affinityTestFact), 0, -1).Result()
	if err != nil || len(members) != 1 {
		t.Fatalf("members = %v, %v; want one", members, err)
	}

	if members[0] == affinityTestHomeASN || len(members[0]) != affinityFactHashLength {
		t.Fatalf("member = %q, want a value hash", members[0])
	}
}

// TestAffinityFactsIgnoreUnconfiguredFacts pins that only configured facts are learned and admitted.
func TestAffinityFactsIgnoreUnconfiguredFacts(t *testing.T) {
	affinity, _, login := newFactAffinityFixture(t, config.BruteForceAffinityFact{Fact: affinityTestFact})
	other := []AffinityFactValue{{Fact: "plugin.geoip.country_iso", Value: "DE"}}

	affinity.RecordFacts(t.Context(), login, other)

	if admission := affinity.AdmitFacts(t.Context(), login, secret.New("pw"), other); admission.Admitted {
		t.Fatal("an unconfigured fact admitted the login")
	}
}

// TestAffinityFactExhaustedValueYieldsToNextKnownValue pins that an exhausted fact-value budget does not end the
// admission while another configured fact has a known value with budget left.
func TestAffinityFactExhaustedValueYieldsToNextKnownValue(t *testing.T) {
	const countryFact = "plugin.geoip.country_iso"

	affinity, _, login := newTunedAffinityFixture(t, &config.BruteForceSection{
		Affinity: config.BruteForceAffinity{
			Enabled: true, LoginFailureBudget: 3,
			Facts: []config.BruteForceAffinityFact{
				{Fact: affinityTestFact, FailureBudget: 1}, {Fact: countryFact},
			},
		},
	})
	values := []AffinityFactValue{{Fact: affinityTestFact, Value: affinityTestHomeASN}, {Fact: countryFact, Value: "DE"}}

	affinity.RecordFacts(t.Context(), login, values)

	first := affinity.AdmitFacts(t.Context(), login, secret.New("guess-1"), values[:1])
	if !first.Admitted {
		t.Fatalf("first verdict = %q, want admitted", first.Verdict)
	}

	affinity.Commit(t.Context(), first)

	second := affinity.AdmitFacts(t.Context(), login, secret.New("guess-2"), values)
	if !second.Admitted {
		t.Fatalf("second verdict = %q, want admitted by the country", second.Verdict)
	}
}
