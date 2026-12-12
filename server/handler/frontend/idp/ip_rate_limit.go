// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"net/netip"
	"strings"

	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/middleware/limit"
)

// newCappedIPRateLimiter builds an in-process per-IP limiter with the given defaults. The server-wide rate settings may
// only lower them, so a generous global limit never loosens an endpoint-specific one.
func newCappedIPRateLimiter(d *deps.Deps, ratePerSecond float64, burst int) *limit.IPRateLimiter {
	if d != nil && d.Cfg != nil {
		if serverCfg := d.Cfg.GetServer(); serverCfg != nil {
			if configuredRate := serverCfg.GetRateLimitPerSecond(); configuredRate > 0 && configuredRate < ratePerSecond {
				ratePerSecond = configuredRate
			}

			if configuredBurst := serverCfg.GetRateLimitBurst(); configuredBurst > 0 && configuredBurst < burst {
				burst = configuredBurst
			}
		}
	}

	return limit.NewIPRateLimiter(limit.Rate(ratePerSecond), burst)
}

// ipv6RateLimitPrefixBits is the IPv6 prefix one rate-limit bucket covers: a single host usually owns a whole /64.
const ipv6RateLimitPrefixBits = 64

// allowIPRequest reports whether limiter admits one more request from clientIP; a missing limiter admits all.
func allowIPRequest(limiter *limit.IPRateLimiter, clientIP string) bool {
	if limiter == nil {
		return true
	}

	return limiter.GetLimiter(rateLimitClientKey(clientIP)).Allow()
}

// rateLimitClientKey maps a client address to its rate-limit bucket: IPv4 addresses count alone, IPv6 addresses by
// their /64 network, and unparsable values by their trimmed text.
func rateLimitClientKey(clientIP string) string {
	clientIP = strings.TrimSpace(clientIP)
	if clientIP == "" {
		return "unknown"
	}

	address, err := netip.ParseAddr(clientIP)
	if err != nil {
		return clientIP
	}

	address = address.Unmap()
	if address.Is4() {
		return address.String()
	}

	prefix, err := address.WithZone("").Prefix(ipv6RateLimitPrefixBits)
	if err != nil {
		return clientIP
	}

	return prefix.String()
}
