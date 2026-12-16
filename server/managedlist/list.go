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
)

// List is a managed list as the consumers read it: its elements in canonical form and the sets a membership
// test looks up. A list is never changed after it was built; a write builds a new one.
type List struct {
	members map[string]struct{}
	// networks holds the masked prefixes of a network list by prefix length, so that a test masks an address
	// once per length the list uses instead of comparing it with every element.
	networks map[int]map[netip.Prefix]struct{}
	name     string
	kind     Type
	elements []string
	lengths  []int
}

// newList returns the list of a valid record.
func newList(name string, resource *Resource) *List {
	list := &List{name: name, kind: resource.Type, elements: slices.Clone(resource.Elements)}

	if list.kind != TypeNetworks {
		list.members = make(map[string]struct{}, len(list.elements))

		for _, element := range list.elements {
			list.members[element] = struct{}{}
		}

		return list
	}

	list.networks = map[int]map[netip.Prefix]struct{}{}

	for _, element := range list.elements {
		prefix, ok := networkPrefix(element)
		if !ok {
			continue
		}

		bucket := list.networks[prefix.Bits()]
		if bucket == nil {
			bucket = map[netip.Prefix]struct{}{}
			list.networks[prefix.Bits()] = bucket
			list.lengths = append(list.lengths, prefix.Bits())
		}

		bucket[prefix] = struct{}{}
	}

	return list
}

// networkPrefix returns the prefix an element of a network list stands for: an address is a prefix of its full
// length.
func networkPrefix(element string) (netip.Prefix, bool) {
	if address, err := netip.ParseAddr(element); err == nil {
		return netip.PrefixFrom(address, address.BitLen()), true
	}

	prefix, err := netip.ParsePrefix(element)

	return canonicalPrefix(prefix), err == nil
}

// Name returns the name of the list.
func (l *List) Name() string {
	return l.name
}

// Type returns the type of the elements of the list.
func (l *List) Type() Type {
	return l.kind
}

// Len returns the number of elements.
func (l *List) Len() int {
	return len(l.elements)
}

// Elements returns a copy of the elements in canonical form.
func (l *List) Elements() []string {
	return slices.Clone(l.elements)
}

// Contains reports whether a value is an element: a string exactly, a domain without regard to case and a
// final dot, and for a network list an address that one of its networks contains.
func (l *List) Contains(value string) bool {
	switch l.kind {
	case TypeNetworks:
		address, err := netip.ParseAddr(value)

		return err == nil && l.ContainsAddr(address)
	case TypeDomains:
		_, found := l.members[Canonical(TypeDomains, value)]

		return found
	default:
		_, found := l.members[value]

		return found
	}
}

// ContainsAddr reports whether one of the networks of a network list contains an address. A list of another
// type contains no address.
func (l *List) ContainsAddr(address netip.Addr) bool {
	if l.kind != TypeNetworks || !address.IsValid() {
		return false
	}

	address = address.Unmap().WithZone("")

	for _, bits := range l.lengths {
		prefix, err := address.Prefix(bits)
		if err != nil {
			continue
		}

		if _, found := l.networks[bits][prefix]; found {
			return true
		}
	}

	return false
}
