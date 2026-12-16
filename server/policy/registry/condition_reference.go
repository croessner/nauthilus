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

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/internal/identifier"
)

const (
	// StringReferencePrefix identifies source-owned string condition-set references for in and not_in.
	StringReferencePrefix = "@string."
	// IntegerReferencePrefix identifies source-owned integer condition-set references for in and not_in.
	IntegerReferencePrefix = "@integer."
	// TimeWindowReferencePrefix identifies source-owned time-window references for within_time_window.
	TimeWindowReferencePrefix = "@time_window."
	// ListReferencePrefix identifies references to managed lists for in, not_in and cidr_contains. The managed
	// resource store holds their content, which the runtime reads while it evaluates, so no condition set backs
	// them.
	ListReferencePrefix = definitions.ManagedListReferencePrefix
)

// referenceFamily binds one reference prefix to the fact kind its members carry and to the names it admits.
type referenceFamily struct {
	name   func(string) bool
	prefix string
	kind   decision.ValueKind
}

// listReferences is the family of managed list references.
var listReferences = referenceFamily{
	name: definitions.ValidManagedListName, prefix: ListReferencePrefix, kind: decision.ValueKindString,
}

// membershipReferences is the single typed-prefix table of in/not_in shared by the registry and every config
// compiler.
var membershipReferences = []referenceFamily{
	{name: identifier.Action, prefix: StringReferencePrefix, kind: decision.ValueKindString},
	{name: identifier.Action, prefix: IntegerReferencePrefix, kind: decision.ValueKindInteger},
	listReferences,
}

// networkReferences is the prefix table of cidr_contains.
var networkReferences = []referenceFamily{
	{name: identifier.Action, prefix: NetworkReferencePrefix, kind: decision.ValueKindString},
	listReferences,
}

// MembershipReferenceKind returns the fact kind of a typed in/not_in reference.
// It reports false for every value outside the membership reference families.
func MembershipReferenceKind(reference string) (decision.ValueKind, bool) {
	family, found := findReferenceFamily(membershipReferences, reference)

	return family.kind, found
}

// ListReference is one managed list a condition tree reads and the operator that reads it; the operator fixes
// the content the list must hold.
type ListReference struct {
	Name     string
	Operator ExpressionOperator
}

// ListReferenceName returns the name of the managed list a reference names. It reports false for a reference
// of another family.
func ListReferenceName(reference string) (string, bool) {
	return definitions.ManagedListReferenceName(reference)
}

// IsListReference reports whether a reference names a managed list.
func IsListReference(reference string) bool {
	_, isList := definitions.ManagedListReferenceName(reference)

	return isList
}

// findReferenceFamily resolves the table row whose prefix starts the reference.
func findReferenceFamily(families []referenceFamily, reference string) (referenceFamily, bool) {
	for _, family := range families {
		if strings.HasPrefix(reference, family.prefix) {
			return family, true
		}
	}

	return referenceFamily{}, false
}
