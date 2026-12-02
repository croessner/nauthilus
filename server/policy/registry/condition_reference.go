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

package registry

import (
	"strings"

	"github.com/croessner/nauthilus/v4/server/policy/decision"
)

const (
	// StringReferencePrefix identifies source-owned string condition-set references for in and not_in.
	StringReferencePrefix = "@string."
	// IntegerReferencePrefix identifies source-owned integer condition-set references for in and not_in.
	IntegerReferencePrefix = "@integer."
)

// membershipReference binds one typed in/not_in reference family to the fact kind its members carry.
type membershipReference struct {
	prefix string
	kind   decision.ValueKind
}

// membershipReferences is the single typed-prefix table shared by the registry and every config compiler.
var membershipReferences = []membershipReference{
	{prefix: StringReferencePrefix, kind: decision.ValueKindString},
	{prefix: IntegerReferencePrefix, kind: decision.ValueKindInteger},
}

// MembershipReferenceKind returns the fact kind of a typed in/not_in condition-set reference.
// It reports false for every value outside the membership reference families.
func MembershipReferenceKind(reference string) (decision.ValueKind, bool) {
	family, found := membershipReferenceFamily(reference)

	return family.kind, found
}

// membershipReferenceFamily resolves the table row whose prefix starts the reference.
func membershipReferenceFamily(reference string) (membershipReference, bool) {
	for _, family := range membershipReferences {
		if strings.HasPrefix(reference, family.prefix) {
			return family, true
		}
	}

	return membershipReference{}, false
}
