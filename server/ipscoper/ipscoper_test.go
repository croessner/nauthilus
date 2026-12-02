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

package ipscoper

import (
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
)

// scopingTestConfig returns a configuration with distinct prefix lengths per scope context.
func scopingTestConfig() *config.FileSettings {
	return &config.FileSettings{
		BruteForce: &config.BruteForceSection{
			IPScoping: config.IPScoping{
				RepeatingWrongPasswordIPv6CIDR: 64,
				TolerationsIPv6CIDR:            48,
				AffinityIPv4CIDR:               28,
				AffinityIPv6CIDR:               60,
			},
		},
		Lua: &config.LuaSection{Config: &config.LuaConf{LuaIPv4CIDR: 16, LuaIPv6CIDR: 32}},
	}
}

// TestScopeUsesOneTablePerContext pins the prefix length every context applies per IP family, including the
// affinity context and the IPv4-mapped IPv6 form of an IPv4 address.
func TestScopeUsesOneTablePerContext(t *testing.T) {
	scoper := NewIPScoper().WithCfg(scopingTestConfig())

	tests := []struct {
		name string
		ctx  ScopeContext
		ip   string
		want string
	}{
		{name: "rwp IPv6", ctx: ScopeRepeatingWrongPassword, ip: "2001:db8:1:2:3::1", want: "2001:db8:1:2::/64"},
		{name: "rwp IPv4 unscoped", ctx: ScopeRepeatingWrongPassword, ip: "192.0.2.17", want: "192.0.2.17"},
		{name: "tolerations IPv6", ctx: ScopeTolerations, ip: "2001:db8:1:2:3::1", want: "2001:db8:1::/48"},
		{name: "lua IPv4", ctx: ScopeLuaGeneric, ip: "192.0.2.17", want: "192.0.0.0/16"},
		{name: "lua IPv6", ctx: ScopeLuaGeneric, ip: "2001:db8:1:2:3::1", want: "2001:db8::/32"},
		{name: "affinity IPv4", ctx: ScopeAffinity, ip: "192.0.2.17", want: "192.0.2.16/28"},
		{name: "affinity IPv4-mapped", ctx: ScopeAffinity, ip: "::ffff:192.0.2.17", want: "192.0.2.16/28"},
		{name: "affinity IPv6", ctx: ScopeAffinity, ip: "2001:db8:1:2:3::1", want: "2001:db8:1::/60"},
		{name: "invalid address unchanged", ctx: ScopeAffinity, ip: "not-an-ip", want: "not-an-ip"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := scoper.Scope(tt.ctx, tt.ip); got != tt.want {
				t.Fatalf("Scope(%s, %s) = %s, want %s", tt.ctx, tt.ip, got, tt.want)
			}
		})
	}
}

// TestScopeAffinityDefaults pins the affinity defaults (/24, /56) when ip_scoping leaves them unset.
func TestScopeAffinityDefaults(t *testing.T) {
	scoper := NewIPScoper().WithCfg(&config.FileSettings{BruteForce: &config.BruteForceSection{}})

	if got := scoper.Scope(ScopeAffinity, "198.51.100.77"); got != "198.51.100.0/24" {
		t.Fatalf("IPv4 affinity scope = %s, want 198.51.100.0/24", got)
	}

	if got := scoper.Scope(ScopeAffinity, "2001:db8:aa:bb::1"); got != "2001:db8:aa::/56" {
		t.Fatalf("IPv6 affinity scope = %s, want 2001:db8:aa::/56", got)
	}
}

// TestParseScopeContext pins the accepted context names and aliases; unknown names fall back to the generic context.
func TestParseScopeContext(t *testing.T) {
	tests := map[string]ScopeContext{
		"rwp":                      ScopeRepeatingWrongPassword,
		"repeating_wrong_password": ScopeRepeatingWrongPassword,
		"tolerations":              ScopeTolerations,
		"affinity":                 ScopeAffinity,
		"lua_generic":              ScopeLuaGeneric,
		"generic":                  ScopeLuaGeneric,
		"metrics":                  ScopeLuaGeneric,
		"unknown":                  ScopeLuaGeneric,
		"":                         ScopeLuaGeneric,
	}

	for name, want := range tests {
		if got := ParseScopeContext(name); got != want {
			t.Fatalf("ParseScopeContext(%q) = %s, want %s", name, got, want)
		}
	}
}

// TestScopingOptionsWithoutConfig pins that a missing configuration scopes nothing.
func TestScopingOptionsWithoutConfig(t *testing.T) {
	if got := NewIPScoper().Scope(ScopeLuaGeneric, "192.0.2.17"); got != "192.0.2.17" {
		t.Fatalf("Scope without config = %s, want the plain address", got)
	}
}
