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

package config

import (
	"testing"
	"time"
)

// TestBruteForceAffinityDefaults pins the defaults of the opt-in account-affinity pass-through, also for a missing
// brute-force section.
func TestBruteForceAffinityDefaults(t *testing.T) {
	for _, section := range []*BruteForceSection{nil, {}} {
		if section.IsAffinityEnabled() {
			t.Fatal("affinity pass-through is enabled by default")
		}

		checks := []struct {
			name string
			got  any
			want any
		}{
			{name: "retention", got: section.GetAffinityRetention(), want: DefaultAffinityRetention},
			{name: "IPv4 prefix", got: section.GetAffinityIPv4CIDR(), want: DefaultAffinityIPv4CIDR},
			{name: "IPv6 prefix", got: section.GetAffinityIPv6CIDR(), want: DefaultAffinityIPv6CIDR},
			{name: "login budget", got: section.GetAffinityLoginFailureBudget(), want: DefaultAffinityLoginFailureBudget},
			{name: "network budget", got: section.GetAffinityNetworkFailureBudget(),
				want: DefaultAffinityNetworkFailureBudget},
			{name: "budget window", got: section.GetAffinityBudgetWindow(), want: DefaultAffinityBudgetWindow},
			{name: "max known networks", got: section.GetAffinityMaxKnownNetworks(),
				want: DefaultAffinityMaxKnownNetworks},
			{name: "record interval", got: section.GetAffinityRecordInterval(), want: DefaultAffinityRecordInterval},
			{name: "verification lease", got: section.GetVerificationLeaseTTL(), want: DefaultVerificationLeaseTTL},
		}

		for _, check := range checks {
			if check.got != check.want {
				t.Fatalf("%s = %v, want %v", check.name, check.got, check.want)
			}
		}
	}
}

// TestBruteForceAffinityFactDefaults pins the defaults of one configured affinity fact.
func TestBruteForceAffinityFactDefaults(t *testing.T) {
	fact := BruteForceAffinityFact{Fact: "plugin.geoip.asn"}

	if got := fact.GetFailureBudget(); got != DefaultAffinityFactFailureBudget {
		t.Fatalf("fact budget = %d, want %d", got, DefaultAffinityFactFailureBudget)
	}

	if got := fact.GetMaxKnownValues(); got != DefaultAffinityMaxKnownFactValues {
		t.Fatalf("known values = %d, want %d", got, DefaultAffinityMaxKnownFactValues)
	}

	if facts := (*BruteForceSection)(nil).GetAffinityFacts(); facts != nil {
		t.Fatalf("facts of a missing section = %v, want none", facts)
	}
}

// TestBruteForceAffinityConfiguredValues pins that every tuning value is read from the configuration.
func TestBruteForceAffinityConfiguredValues(t *testing.T) {
	section := &BruteForceSection{
		IPScoping: IPScoping{AffinityIPv4CIDR: 28, AffinityIPv6CIDR: 64},
		Affinity: BruteForceAffinity{
			BudgetWindow: 6 * time.Hour, MaxKnownNetworks: 7, RecordInterval: 10 * time.Minute,
		},
		VerificationLeaseTTL: 12 * time.Second,
	}

	checks := []struct {
		name string
		got  any
		want any
	}{
		{name: "IPv4 prefix", got: section.GetAffinityIPv4CIDR(), want: uint(28)},
		{name: "IPv6 prefix", got: section.GetAffinityIPv6CIDR(), want: uint(64)},
		{name: "budget window", got: section.GetAffinityBudgetWindow(), want: 6 * time.Hour},
		{name: "max known networks", got: section.GetAffinityMaxKnownNetworks(), want: uint(7)},
		{name: "record interval", got: section.GetAffinityRecordInterval(), want: 10 * time.Minute},
		{name: "verification lease", got: section.GetVerificationLeaseTTL(), want: 12 * time.Second},
	}

	for _, check := range checks {
		if check.got != check.want {
			t.Fatalf("%s = %v, want %v", check.name, check.got, check.want)
		}
	}
}

// TestBruteForceAffinityValidation pins the bounds: a retention below one day would let a known network expire while
// the per-instance record throttle still suppresses its refresh.
func TestBruteForceAffinityValidation(t *testing.T) {
	tests := []struct {
		name     string
		affinity BruteForceAffinity
		wantErr  bool
	}{
		{name: "defaults", affinity: BruteForceAffinity{Enabled: true}},
		{name: "explicit values", affinity: BruteForceAffinity{
			Enabled: true, Retention: 24 * time.Hour, LoginFailureBudget: 5, NetworkFailureBudget: 50,
			BudgetWindow: 12 * time.Hour, MaxKnownNetworks: 50, RecordInterval: 30 * time.Minute,
		}},
		{name: "retention below one day", affinity: BruteForceAffinity{Retention: time.Hour}, wantErr: true},
		{name: "login budget too large", affinity: BruteForceAffinity{LoginFailureBudget: 101}, wantErr: true},
		{name: "budget window too short", affinity: BruteForceAffinity{BudgetWindow: time.Minute}, wantErr: true},
		{name: "budget window too long", affinity: BruteForceAffinity{BudgetWindow: 721 * time.Hour}, wantErr: true},
		{name: "too many known networks", affinity: BruteForceAffinity{MaxKnownNetworks: 1001}, wantErr: true},
		{name: "record interval too short", affinity: BruteForceAffinity{RecordInterval: time.Second}, wantErr: true},
		{name: "record interval too long", affinity: BruteForceAffinity{RecordInterval: 25 * time.Hour},
			wantErr: true},
		{name: "fact", affinity: BruteForceAffinity{Facts: []BruteForceAffinityFact{
			{Fact: "plugin.geoip.asn", When: "affinity_asn_usable", FailureBudget: 20, MaxKnownValues: 3},
		}}},
		{name: "fact without name", affinity: BruteForceAffinity{Facts: []BruteForceAffinityFact{{When: "x"}}},
			wantErr: true},
		{name: "duplicate fact", affinity: BruteForceAffinity{Facts: []BruteForceAffinityFact{
			{Fact: "plugin.geoip.asn"}, {Fact: "plugin.geoip.asn"},
		}}, wantErr: true},
		{name: "fact budget too large", affinity: BruteForceAffinity{Facts: []BruteForceAffinityFact{
			{Fact: "plugin.geoip.asn", FailureBudget: 10001},
		}}, wantErr: true},
		{name: "too many known fact values", affinity: BruteForceAffinity{Facts: []BruteForceAffinityFact{
			{Fact: "plugin.geoip.asn", MaxKnownValues: 101},
		}}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertConfigValidation(t, tt.affinity, tt.wantErr)
		})
	}
}

// TestBruteForceScopingValidation pins the bounds of the affinity prefix lengths in ip_scoping and of the
// verification lease.
func TestBruteForceScopingValidation(t *testing.T) {
	tests := []struct {
		name    string
		section BruteForceSection
		wantErr bool
	}{
		{name: "explicit prefixes", section: BruteForceSection{
			IPScoping: IPScoping{AffinityIPv4CIDR: 24, AffinityIPv6CIDR: 64}, VerificationLeaseTTL: 10 * time.Second,
		}},
		{name: "IPv4 prefix too long", section: BruteForceSection{IPScoping: IPScoping{AffinityIPv4CIDR: 33}},
			wantErr: true},
		{name: "IPv4 prefix too short", section: BruteForceSection{IPScoping: IPScoping{AffinityIPv4CIDR: 7}},
			wantErr: true},
		{name: "IPv6 prefix too short", section: BruteForceSection{IPScoping: IPScoping{AffinityIPv6CIDR: 8}},
			wantErr: true},
		{name: "IPv6 prefix too long", section: BruteForceSection{IPScoping: IPScoping{AffinityIPv6CIDR: 129}},
			wantErr: true},
		{name: "lease too short", section: BruteForceSection{VerificationLeaseTTL: time.Millisecond}, wantErr: true},
		{name: "lease too long", section: BruteForceSection{VerificationLeaseTTL: 61 * time.Second}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.section.Buckets = []BruteForceRule{}
			assertConfigValidation(t, tt.section, tt.wantErr)
		})
	}
}

// assertConfigValidation validates value with the configuration validator and fails unless the outcome is wantErr.
func assertConfigValidation(t *testing.T, value any, wantErr bool) {
	t.Helper()

	validate, err := newConfigValidator()
	if err != nil {
		t.Fatalf("newConfigValidator() error = %v", err)
	}

	if err := validate.Struct(value); (err != nil) != wantErr {
		t.Fatalf("validate.Struct() error = %v, want error %t", err, wantErr)
	}
}
