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

package managedstore

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

const (
	// DefaultRoot is the prefix below which an installation keeps its managed resources in the store.
	DefaultRoot = "/nauthilus/"

	// TenantsSegment starts every record location. A store watches and reads everything below it.
	TenantsSegment = "tenants/"

	// HistorySegment starts the location of every history entry. It lies beside the records, so that a store
	// neither lists nor watches the entries.
	HistorySegment = "history/"

	locationSeparator = "/"

	// historyEntryMark starts the last segment of every history entry. No key segment may start with it.
	historyEntryMark = "."

	// minLocationSegments is the tenant, at least one kind segment and the identifier.
	minLocationSegments = 3
)

var (
	// ErrInvalidKey reports a key or a location that names no record.
	ErrInvalidKey = errors.New("invalid managed resource key")

	// tenantSegmentPattern is the rule of tenant names; the default tenant uses its effective name.
	tenantSegmentPattern = regexp.MustCompile(definitions.TenantNameExpression)

	// kindPattern admits one or more lower-case path segments, such as "oidc/clients".
	kindPattern = regexp.MustCompile(`^[a-z0-9-]+(/[a-z0-9-]+)*$`)

	// rootPattern admits absolute roots of printable segments without spaces: "/", or "/a/b" with or without a
	// closing separator.
	rootPattern = regexp.MustCompile(`^/([A-Za-z0-9._~-]+/)*([A-Za-z0-9._~-]+)?$`)

	// dotSegmentPattern finds the segments "." and "..", which read as a path that moves and are refused in a
	// root.
	dotSegmentPattern = regexp.MustCompile(`/\.\.?(/|$)`)

	// identifierPattern keeps identifiers readable as one path segment, so that no encoding is needed.
	identifierPattern = regexp.MustCompile(definitions.ManagedIdentifierExpression)
)

// Key names one record: the tenant that owns it, the kind of resource and the identifier within both. Tenant is
// the effective tenant name, so the default tenant is "default".
type Key struct {
	Tenant string
	Kind   string
	ID     string
}

// Validate reports whether the key can name a record. An identifier is one to 128 characters of letters, digits
// and "._~-" and starts with a letter or a digit.
func (k Key) Validate() error {
	switch {
	case !tenantSegmentPattern.MatchString(k.Tenant):
		return fmt.Errorf("%w: tenant %q", ErrInvalidKey, k.Tenant)
	case !kindPattern.MatchString(k.Kind):
		return fmt.Errorf("%w: kind %q", ErrInvalidKey, k.Kind)
	case !identifierPattern.MatchString(k.ID):
		return fmt.Errorf("%w: identifier %q", ErrInvalidKey, k.ID)
	}

	return nil
}

// Location returns where a store keeps the record, relative to the root of the store:
// "tenants/<tenant>/<kind>/<identifier>". Every tenant prefix ends with a separator, so no tenant name reaches
// ValidIdentifier reports whether an identifier fits a record key.
func ValidIdentifier(id string) bool {
	return identifierPattern.MatchString(id)
}

// into the records of a tenant whose name it begins.
func (k Key) Location() string {
	return TenantsSegment + k.Tenant + locationSeparator + k.Kind + locationSeparator + k.ID
}

// String returns the location, for logs and errors.
func (k Key) String() string {
	return k.Location()
}

// ParseLocation returns the key of a location below the root of the store, or an error that matches
// ErrInvalidKey when the location names no record.
func ParseLocation(location string) (Key, error) {
	rest, found := strings.CutPrefix(location, TenantsSegment)
	if !found {
		return Key{}, fmt.Errorf("%w: location outside %q", ErrInvalidKey, TenantsSegment)
	}

	segments := strings.Split(rest, locationSeparator)
	if len(segments) < minLocationSegments {
		return Key{}, fmt.Errorf("%w: location names no tenant, kind and identifier", ErrInvalidKey)
	}

	last := len(segments) - 1
	key := Key{Tenant: segments[0], Kind: strings.Join(segments[1:last], locationSeparator), ID: segments[last]}

	if err := key.Validate(); err != nil {
		return Key{}, err
	}

	return key, nil
}

// NormalizeRoot returns the prefix of an installation in its one form: absolute and ending with a separator, so
// that no installation reaches into the records of one whose root begins like its own. An empty root selects
// DefaultRoot.
func NormalizeRoot(root string) (string, error) {
	if root == "" {
		return DefaultRoot, nil
	}

	if !rootPattern.MatchString(root) || dotSegmentPattern.MatchString(root) {
		return "", fmt.Errorf("managed resource root %q must be an absolute path of segments made of letters, digits and \"._~-\", none of them \".\" or \"..\"", root)
	}

	// A root below the tenants or the history of another root would put its records among those of that
	// installation.
	for _, reserved := range []string{TenantsSegment, HistorySegment} {
		segment := strings.TrimSuffix(reserved, locationSeparator)

		if slices.Contains(strings.Split(root, locationSeparator), segment) {
			return "", fmt.Errorf("managed resource root %q must not have a segment %q", root, segment)
		}
	}

	if !strings.HasSuffix(root, locationSeparator) {
		root += locationSeparator
	}

	return root, nil
}
