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

package bruteforce

import (
	"strings"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

// PasswordHistoryRedisKey returns the bounded password-history set key of one RWP-scoped address.
//
// With an account name the key is account-scoped and tagged by account and address
// (`<prefix>pw_hist:{<account>:<ip>}:<account>:<ip>`); without one it is the address-wide set
// (`<prefix>pw_hist:{<ip>}:<ip>`). Writers, readers, and flush paths must all use this builder.
func PasswordHistoryRedisKey(prefix string, accountName string, scopedIP string) string {
	hashTag := scopedIP
	suffix := scopedIP

	if accountName != "" {
		hashTag = accountName + ":" + scopedIP
		suffix = hashTag
	}

	var sb strings.Builder

	sb.WriteString(prefix)
	sb.WriteString(definitions.RedisPwHashKey)
	sb.WriteString(":{")
	sb.WriteString(hashTag)
	sb.WriteString("}:")
	sb.WriteString(suffix)

	return sb.String()
}

// RWPAllowanceRedisKey returns the repeating-wrong-password window key of one scoped address and login identity.
//
// The identity is the account-mapping field `<username>|<protocol>|<oidc_cid>` of a named login, or the
// account name when the request carried no username (see bucketManagerImpl.rwpIdentity).
func RWPAllowanceRedisKey(prefix string, scopedIP string, identity string) string {
	var sb strings.Builder

	sb.WriteString(prefix)
	sb.WriteString(definitions.RedisBFRWPAllowPrefix)
	sb.WriteString(scopedIP)
	sb.WriteByte(':')
	sb.WriteString(identity)

	return sb.String()
}

// VerificationLeaseRedisKey returns the key of the verification lease of one rule network: the single credential check
// in flight while the network's bucket is over its limit without an active ban.
func VerificationLeaseRedisKey(prefix string, network string) string {
	return prefix + definitions.RedisBFVerificationLeasePrefix + network
}

// AffinityNetworksRedisKey returns the key of the known networks of one login identity (account-mapping field).
func AffinityNetworksRedisKey(prefix string, identity string) string {
	return prefix + definitions.RedisBFAffinityPrefix + "{" + identity + "}"
}

// AffinityBudgetIdentity normalizes a username for the pass-through budgets, which are shared across protocols and
// OIDC clients.
func AffinityBudgetIdentity(username string) string {
	return strings.ToLower(username)
}

// AffinityLoginBudgetRedisKey returns the key of the pass-through failure budget of one username.
func AffinityLoginBudgetRedisKey(prefix string, username string) string {
	return prefix + definitions.RedisBFAffinityPrefix + "fail:{" + AffinityBudgetIdentity(username) + "}"
}

// AffinityBudgetHoldersRedisKey returns the hash that counts the requests holding uncommitted members of one budget
// set. It shares the budget set's hash tag, so both live in one Cluster slot.
func AffinityBudgetHoldersRedisKey(budgetKey string) string {
	return budgetKey + ":holders"
}

// AffinityNetworkBudgetRedisKey returns the key of the pass-through failure budget of one known client network.
func AffinityNetworkBudgetRedisKey(prefix string, network string) string {
	return prefix + definitions.RedisBFAffinityPrefix + "net:{" + network + "}"
}

// AffinityFactsRedisKey returns the key of the known values of one affinity fact of a login identity. It carries the
// identity's hash tag, so every fact key of one login lives in one Cluster slot.
func AffinityFactsRedisKey(prefix string, identity string, fact string) string {
	return prefix + definitions.RedisBFAffinityPrefix + "facts:{" + identity + "}:" + fact
}

// AffinityFactBudgetRedisKey returns the key of the pass-through failure budget of one fact value, given as its hash.
func AffinityFactBudgetRedisKey(prefix string, fact string, valueHash string) string {
	return prefix + definitions.RedisBFAffinityPrefix + "fact:{" + fact + ":" + valueHash + "}"
}
