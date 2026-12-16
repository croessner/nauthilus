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

package definitions

import (
	"regexp"
	"strings"
)

const (
	// ManagedListNameMaxBytes bounds the name of a managed list.
	ManagedListNameMaxBytes = 64

	// ManagedListReferencePrefix starts the reference of a policy condition to a managed list.
	ManagedListReferencePrefix = "@list."
)

// managedListName is the form of the name of a managed list: lower-case letters and digits, joined by single
// underscores, starting with a letter.
var managedListName = regexp.MustCompile(`^[a-z](?:_?[a-z0-9])*$`)

// ManagedListReferenceName returns the name a managed list reference names. It reports false for a text that is
// no such reference; the name is not checked.
func ManagedListReferenceName(reference string) (string, bool) {
	return strings.CutPrefix(reference, ManagedListReferencePrefix)
}

// ValidManagedListName reports whether a text is the name a managed list can have. The management API and the
// @list references of the policy hold names to it, so that every list can be referenced.
func ValidManagedListName(name string) bool {
	return len(name) <= ManagedListNameMaxBytes && managedListName.MatchString(name)
}
