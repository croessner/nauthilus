// Copyright (C) 2020-2025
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

// Package ipscoper provides ipscoper functionality.
package ipscoper

import (
	"github.com/croessner/nauthilus/v4/pluginapi/v1/helpers"
	"github.com/croessner/nauthilus/v4/server/config"
)

// ScopeContext identifies the control/context in which IP scoping is applied.
// It allows reusing the same mechanism for multiple controls (e.g., repeating-wrong-password, tolerations).
// Keep values stable as they may be used in logs.
type ScopeContext string

const (
	// ScopeRepeatingWrongPassword is used when operating on password-history keys and totals.
	ScopeRepeatingWrongPassword ScopeContext = "repeating_wrong_password"
	// ScopeTolerations is used when operating on tolerations keys.
	ScopeTolerations ScopeContext = "tolerations"
	// ScopeAffinity forms the known networks of the brute-force account affinity.
	ScopeAffinity ScopeContext = "affinity"
	// ScopeLuaGeneric is used for generic Lua-driven controls (metrics, dedup) outside brute-force.
	ScopeLuaGeneric ScopeContext = "lua_generic"
)

// scopeAliases maps every accepted context name, including the short aliases of Lua and native plugins, to its
// context. Unknown names resolve to ScopeLuaGeneric.
var scopeAliases = map[string]ScopeContext{
	"rwp":                               ScopeRepeatingWrongPassword,
	string(ScopeRepeatingWrongPassword): ScopeRepeatingWrongPassword,
	string(ScopeTolerations):            ScopeTolerations,
	string(ScopeAffinity):               ScopeAffinity,
	string(ScopeLuaGeneric):             ScopeLuaGeneric,
	"generic":                           ScopeLuaGeneric,
	"metrics":                           ScopeLuaGeneric,
}

// scopeRule reads the IPv4 and IPv6 prefix lengths of one context from the configuration; 0 keeps the address.
type scopeRule struct {
	ipv4 func(cfg config.File) uint
	ipv6 func(cfg config.File) uint
}

// scopeRules is the single table of prefix lengths per context, shared by the Go scoper, Lua and native plugins.
var scopeRules = map[ScopeContext]scopeRule{
	ScopeRepeatingWrongPassword: {
		ipv6: func(cfg config.File) uint { return cfg.GetBruteForce().GetRWPIPv6CIDR() },
	},
	ScopeTolerations: {
		ipv6: func(cfg config.File) uint { return cfg.GetBruteForce().GetTolerationsIPv6CIDR() },
	},
	ScopeAffinity: {
		ipv4: func(cfg config.File) uint { return cfg.GetBruteForce().GetAffinityIPv4CIDR() },
		ipv6: func(cfg config.File) uint { return cfg.GetBruteForce().GetAffinityIPv6CIDR() },
	},
	ScopeLuaGeneric: {
		ipv4: func(cfg config.File) uint { return luaConf(cfg).GetLuaIPv4CIDR() },
		ipv6: func(cfg config.File) uint { return luaConf(cfg).GetLuaIPv6CIDR() },
	},
}

// ParseScopeContext resolves a context name or alias such as "rwp" or "metrics"; unknown names resolve to
// ScopeLuaGeneric.
func ParseScopeContext(name string) ScopeContext {
	if ctx, ok := scopeAliases[name]; ok {
		return ctx
	}

	return ScopeLuaGeneric
}

// ScopingOptions returns the configured prefix lengths of ctx. A missing configuration scopes nothing.
func ScopingOptions(cfg config.File, ctx ScopeContext) helpers.IPScopingOptions {
	rule, ok := scopeRules[ctx]
	if !ok || cfg == nil {
		return helpers.IPScopingOptions{}
	}

	return helpers.IPScopingOptions{IPv4CIDR: int(rule.prefix(rule.ipv4, cfg)), IPv6CIDR: int(rule.prefix(rule.ipv6, cfg))}
}

// OptionsTable returns the configured prefix lengths of every context, for hosts that resolve them once.
func OptionsTable(cfg config.File) map[ScopeContext]helpers.IPScopingOptions {
	table := make(map[ScopeContext]helpers.IPScopingOptions, len(scopeRules))

	for ctx := range scopeRules {
		table[ctx] = ScopingOptions(cfg, ctx)
	}

	return table
}

// prefix reads one prefix length, or 0 when the rule does not scope that IP family.
func (scopeRule) prefix(read func(cfg config.File) uint, cfg config.File) uint {
	if read == nil {
		return 0
	}

	return read(cfg)
}

// luaConf returns the Lua configuration, or nil when none is loaded; its getters are nil-safe.
func luaConf(cfg config.File) *config.LuaConf {
	if conf, ok := cfg.GetLua().GetConfig().(*config.LuaConf); ok {
		return conf
	}

	return nil
}

// IPScoper abstracts normalization of IP addresses into a stable identifier for storage/lookup.
// Different contexts may apply different scoping rules.
type IPScoper interface {
	// Scope returns the identifier to use for the given context. The return value can be the plain IP
	// or a network string (e.g., 2001:db8::/64) depending on configuration and IP version.
	Scope(ctx ScopeContext, ip string) string

	WithCfg(cfg config.File) IPScoper
}

// configurableIPScoper implements IPScoper based on configuration values.
type configurableIPScoper struct {
	cfg config.File
}

// NewIPScoper returns a new IPScoper instance without touching configuration at init time.
// Configuration is consulted lazily during Scope calls to avoid early GetFile() usage in package init.
func NewIPScoper() IPScoper {
	return &configurableIPScoper{}
}

// WithCfg sets the configuration the scoper reads its prefix lengths from.
func (s *configurableIPScoper) WithCfg(cfg config.File) IPScoper {
	s.cfg = cfg

	return s
}

// Scope applies the prefix length of ctx for the IP family of ip. Invalid addresses are returned unchanged.
func (s *configurableIPScoper) Scope(ctx ScopeContext, ip string) string {
	return helpers.ScopedIP(ip, ScopingOptions(s.cfg, ctx))
}
