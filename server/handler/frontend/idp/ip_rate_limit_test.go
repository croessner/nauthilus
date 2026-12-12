// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import "testing"

// TestRateLimitClientKeyGroupsIPv6Networks pins that one IPv6 /64 shares a bucket while IPv4 hosts stay apart.
func TestRateLimitClientKeyGroupsIPv6Networks(t *testing.T) {
	cases := map[string]string{
		"":                          "unknown",
		" 192.0.2.10 ":              "192.0.2.10",
		"::ffff:192.0.2.10":         "192.0.2.10",
		"2001:db8:1:2::1":           "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::9": "2001:db8:1:2::/64",
		"fe80::1%eth0":              "fe80::/64",
		"not-an-address":            "not-an-address",
	}

	for input, want := range cases {
		if got := rateLimitClientKey(input); got != want {
			t.Errorf("rateLimitClientKey(%q) = %q, want %q", input, got, want)
		}
	}
}
