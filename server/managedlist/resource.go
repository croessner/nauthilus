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

package managedlist

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// KindPath is the kind segment of the record keys of managed lists.
	KindPath = "lists"

	// SchemaVersion is the newest schema version of the records this instance writes and understands.
	SchemaVersion = 1
)

// Type is what the elements of a list are. It is fixed when the list is created: a consumer reads a list of
// one type only.
type Type string

const (
	// TypeStrings is a list of exact, case-sensitive strings.
	TypeStrings Type = "strings"
	// TypeNetworks is a list of IP addresses and CIDR networks.
	TypeNetworks Type = "networks"
	// TypeDomains is a list of domain names, compared without regard to case.
	TypeDomains Type = "domains"
)

// Types are the types a list can have.
var Types = []Type{TypeStrings, TypeNetworks, TypeDomains}

// Settings are what a caller sets on a managed list: everything of its record but the times.
type Settings struct {
	Name        string   `json:"name,omitempty"`
	Type        Type     `json:"type,omitempty"`
	Description string   `json:"description,omitempty"`
	Elements    []string `json:"elements"`
}

// clone returns a copy that shares no slice with the receiver.
func (s *Settings) clone() Settings {
	copied := *s
	copied.Elements = slices.Clone(s.Elements)

	return copied
}

// Resource is the stored form of a managed list: its settings and when it was created and deleted. Additive
// fields do not raise the schema version, so an instance passes over fields it does not know.
type Resource struct {
	managedresource.Lifecycle
	Settings
}

// NewResource returns the resource of the settings a caller sent, without times: the service sets those. The
// elements are brought to their canonical form, so that two spellings of one element count as a duplicate and
// a list is stored the way a consumer compares it.
func NewResource(settings Settings) Resource {
	resource := Resource{Settings: settings.clone()}
	if resource.Elements == nil {
		resource.Elements = []string{}
	}

	for index, element := range resource.Elements {
		resource.Elements[index] = Canonical(resource.Type, element)
	}

	return resource
}

// clone returns a copy that shares no slice with the receiver.
func (r *Resource) clone() Resource {
	return Resource{Lifecycle: r.Lifecycle, Settings: r.Settings.clone()}
}

// Canonical returns the form an element of a type is stored and compared in: a domain in lower case without a
// final dot, a network as its masked prefix and an address in its standard form, an IPv4-mapped one as IPv4. A
// string stays as it is, and so does an element that does not parse: the check refuses it.
func Canonical(kind Type, element string) string {
	switch kind {
	case TypeDomains:
		return strings.TrimSuffix(strings.ToLower(element), ".")
	case TypeNetworks:
		if address, err := netip.ParseAddr(element); err == nil && address.Zone() == "" {
			return address.Unmap().String()
		}

		if prefix, err := netip.ParsePrefix(element); err == nil {
			return canonicalPrefix(prefix).String()
		}

		return element
	default:
		return element
	}
}

// canonicalPrefix returns a prefix masked, and an IPv4-mapped one as the IPv4 prefix it stands for: a lookup
// compares an IPv4-mapped address as IPv4, so the mapped form could never match. Masking leaves the mapped form
// only for a prefix of at least 96 bits.
func canonicalPrefix(prefix netip.Prefix) netip.Prefix {
	masked := prefix.Masked()
	if !masked.Addr().Is4In6() {
		return masked
	}

	return netip.PrefixFrom(masked.Addr().Unmap(), masked.Bits()-96)
}

// Entry is what the index keeps for one record of the kind: the list as the consumers read it and the resource
// it was built from. A tombstone has no list.
type Entry = managedresource.Entry[Resource, *List]

// Key returns the record key of a list. Lists belong to the default tenant.
func Key(name string) managedstore.Key {
	return names.Key(Tenant, name)
}
