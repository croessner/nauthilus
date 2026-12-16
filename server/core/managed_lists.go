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

package core

import (
	"net/netip"
	"strings"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/managedlist"
)

// resolveManagedList returns the live list of a name when it has the type a consumer reads. Without managed
// lists, every reference reads nothing.
func (a *AuthState) resolveManagedList(consumer managedlist.Consumer, name string, kind managedlist.Type) (*managedlist.List, bool) {
	if a.deps.ManagedLists == nil {
		return nil, false
	}

	return a.deps.ManagedLists.Resolve(consumer, name, kind)
}

// allowlistMatch says what admitted a client to an allowlist.
type allowlistMatch uint8

const (
	// allowlistNone admitted nobody.
	allowlistNone allowlistMatch = iota
	// allowlistLiteral is an address or network of the configuration, which changes only with it.
	allowlistLiteral
	// allowlistManaged is a managed list, which may change or go at any time.
	allowlistManaged
)

// admitted reports whether the client is admitted.
func (m allowlistMatch) admitted() bool {
	return m != allowlistNone
}

// cacheable reports whether a hit may be cached: one of a managed list may not outlive a change of the list.
func (m allowlistMatch) cacheable() bool {
	return m == allowlistLiteral
}

// isInAllowlist reports whether the client address is on an allowlist whose entries are addresses, networks or
// references to managed network lists.
func (a *AuthState) isInAllowlist(consumer managedlist.Consumer, entries []string) bool {
	return a.matchAllowlist(consumer, entries).admitted()
}

// matchAllowlist returns what admits the client address to an allowlist whose entries are addresses, networks
// or references to managed network lists. A literal entry is preferred, so that its hit can be cached. A
// referenced list that is missing or of another type admits nobody.
func (a *AuthState) matchAllowlist(consumer managedlist.Consumer, entries []string) allowlistMatch {
	if !hasManagedListEntry(entries) {
		return literalMatch(a.IsInNetwork(entries))
	}

	literals := make([]string, 0, len(entries))
	references := make([]string, 0, len(entries))

	for _, entry := range entries {
		if name, isReference := definitions.ManagedListReferenceName(entry); isReference {
			references = append(references, name)
		} else {
			literals = append(literals, entry)
		}
	}

	if len(literals) > 0 && a.IsInNetwork(literals) {
		return allowlistLiteral
	}

	for _, name := range references {
		if a.inManagedNetworkList(consumer, name) {
			return allowlistManaged
		}
	}

	return allowlistNone
}

// literalMatch returns the match of an allowlist of literal entries.
func literalMatch(admitted bool) allowlistMatch {
	if admitted {
		return allowlistLiteral
	}

	return allowlistNone
}

// hasManagedListEntry reports whether one entry of a list references a managed list, so that a list without
// references is checked without a copy.
func hasManagedListEntry(entries []string) bool {
	for _, entry := range entries {
		if _, isReference := definitions.ManagedListReferenceName(entry); isReference {
			return true
		}
	}

	return false
}

// inManagedNetworkList reports whether a network of the managed list of a name contains the client address.
func (a *AuthState) inManagedNetworkList(consumer managedlist.Consumer, name string) bool {
	list, found := a.resolveManagedList(consumer, name, managedlist.TypeNetworks)
	if !found {
		return false
	}

	address, err := netip.ParseAddr(a.Request.ClientIP)

	return err == nil && list.ContainsAddr(address)
}

// matchSoftAllowlist returns what admits the client address to the account allowlist of the login name.
func (a *AuthState) matchSoftAllowlist(consumer managedlist.Consumer, allowlist config.SoftWhitelist) allowlistMatch {
	entries := allowlist.Get(a.Request.Username)
	if len(entries) == 0 {
		return allowlistNone
	}

	return a.matchAllowlist(consumer, entries)
}

// matchRelayDomain reports whether a static relay domain entry admits a domain, and returns the domain it
// matched. An entry that references a managed domain list admits its domains; a missing list admits none.
func (a *AuthState) matchRelayDomain(entry string, domain string) (string, bool) {
	name, isReference := definitions.ManagedListReferenceName(entry)
	if !isReference {
		return entry, strings.EqualFold(entry, domain)
	}

	list, found := a.resolveManagedList(managedlist.ConsumerRelayDomains, name, managedlist.TypeDomains)
	if !found || !list.Contains(domain) {
		return "", false
	}

	return managedlist.Canonical(managedlist.TypeDomains, domain), true
}
