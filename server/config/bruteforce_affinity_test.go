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

		if got := section.GetAffinityRetention(); got != DefaultAffinityRetention {
			t.Fatalf("retention = %s, want %s", got, DefaultAffinityRetention)
		}

		if got := section.GetAffinityCIDR(true); got != DefaultAffinityIPv4CIDR {
			t.Fatalf("IPv4 CIDR = %d, want %d", got, DefaultAffinityIPv4CIDR)
		}

		if got := section.GetAffinityCIDR(false); got != DefaultAffinityIPv6CIDR {
			t.Fatalf("IPv6 CIDR = %d, want %d", got, DefaultAffinityIPv6CIDR)
		}

		if got := section.GetAffinityLoginFailureBudget(); got != DefaultAffinityLoginFailureBudget {
			t.Fatalf("login budget = %d, want %d", got, DefaultAffinityLoginFailureBudget)
		}

		if got := section.GetAffinityNetworkFailureBudget(); got != DefaultAffinityNetworkFailureBudget {
			t.Fatalf("network budget = %d, want %d", got, DefaultAffinityNetworkFailureBudget)
		}
	}
}

// TestBruteForceAffinityValidation pins the bounds: a retention below one day would let a known network expire while
// the per-instance record throttle still suppresses its refresh.
func TestBruteForceAffinityValidation(t *testing.T) {
	validate, err := newConfigValidator()
	if err != nil {
		t.Fatalf("newConfigValidator() error = %v", err)
	}

	tests := []struct {
		name     string
		affinity BruteForceAffinity
		wantErr  bool
	}{
		{name: "defaults", affinity: BruteForceAffinity{Enabled: true}},
		{name: "explicit values", affinity: BruteForceAffinity{
			Enabled: true, Retention: 24 * time.Hour, IPv4CIDR: 24, IPv6CIDR: 64, LoginFailureBudget: 5,
			NetworkFailureBudget: 50,
		}},
		{name: "retention below one day", affinity: BruteForceAffinity{Retention: time.Hour}, wantErr: true},
		{name: "IPv4 prefix too long", affinity: BruteForceAffinity{IPv4CIDR: 33}, wantErr: true},
		{name: "IPv6 prefix too short", affinity: BruteForceAffinity{IPv6CIDR: 8}, wantErr: true},
		{name: "login budget too large", affinity: BruteForceAffinity{LoginFailureBudget: 101}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validate.Struct(tt.affinity); (err != nil) != tt.wantErr {
				t.Fatalf("validate.Struct() error = %v, want error %t", err, tt.wantErr)
			}
		})
	}
}
