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
	"strings"
	"testing"
)

// TestLocationsNameRecords pins the layout of record locations: which ones name a record, and that a key and
// its location convert into each other.
func TestLocationsNameRecords(t *testing.T) {
	tests := []struct {
		name     string
		location string
		want     Key
		valid    bool
	}{
		{name: "record of the default tenant", location: "tenants/default/oidc/clients/portal", want: Key{Tenant: "default", Kind: "oidc/clients", ID: "portal"}, valid: true},
		{name: "kind of one segment", location: "tenants/acme/lists/office.net", want: Key{Tenant: "acme", Kind: "lists", ID: "office.net"}, valid: true},
		{name: "identifier of the longest length", location: "tenants/acme/lists/" + strings.Repeat("a", 128), want: Key{Tenant: "acme", Kind: "lists", ID: strings.Repeat("a", 128)}, valid: true},
		{name: "outside the tenants prefix", location: "other/default/lists/a"},
		{name: "no kind", location: "tenants/default/a"},
		{name: "empty identifier", location: "tenants/default/lists/"},
		{name: "empty kind segment", location: "tenants/default//a"},
		{name: "tenant in upper case", location: "tenants/Acme/lists/a"},
		{name: "kind in upper case", location: "tenants/acme/Lists/a"},
		{name: "identifier too long", location: "tenants/acme/lists/" + strings.Repeat("a", 129)},
		{name: "identifier with a space", location: "tenants/acme/lists/a b"},
		{name: "identifier that starts with a dot", location: "tenants/acme/lists/.hidden"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key, err := ParseLocation(test.location)
			if !test.valid {
				if !errors.Is(err, ErrInvalidKey) {
					t.Fatalf("ParseLocation(%q) = %+v, %v, want ErrInvalidKey", test.location, key, err)
				}

				return
			}

			if err != nil || key != test.want {
				t.Fatalf("ParseLocation(%q) = %+v, %v, want %+v", test.location, key, err, test.want)
			}

			if key.Location() != test.location {
				t.Fatalf("Location() = %q, want %q", key.Location(), test.location)
			}
		})
	}
}

// TestTenantPrefixesEndWithASeparator guards the isolation rule: the records of a tenant are not below the
// prefix of a tenant whose name begins its own.
func TestTenantPrefixesEndWithASeparator(t *testing.T) {
	short := Key{Tenant: "a", Kind: "lists", ID: "x"}
	long := Key{Tenant: "ab", Kind: "lists", ID: "x"}
	prefix := strings.TrimSuffix(short.Location(), "lists/x")

	if !strings.HasSuffix(prefix, "/") || strings.HasPrefix(long.Location(), prefix) {
		t.Fatalf("prefix %q of tenant a reaches %q", prefix, long.Location())
	}
}

// TestRootsHaveOneForm pins the form of the key prefix of an installation.
func TestRootsHaveOneForm(t *testing.T) {
	tests := []struct {
		root  string
		want  string
		valid bool
	}{
		{root: "", want: DefaultRoot, valid: true},
		{root: "/nauthilus", want: "/nauthilus/", valid: true},
		{root: "/nauthilus/", want: "/nauthilus/", valid: true},
		{root: "/prod/nauthilus", want: "/prod/nauthilus/", valid: true},
		{root: "/", want: "/", valid: true},
		{root: "nauthilus/"},
		{root: "/prod//nauthilus"},
		{root: "//"},
		{root: "/with space"},
		{root: "/."},
		{root: "/nauthilus/tenants/acme"},
		{root: "/tenants"},
		{root: "/prod/tenants-of-us", want: "/prod/tenants-of-us/", valid: true},
		{root: "/nauthilus/history"},
		{root: "/history/nauthilus"},
		{root: "/prod/history-of-us", want: "/prod/history-of-us/", valid: true},
		{root: "/prod/../other"},
		{root: "/prod/./nauthilus/"},
		{root: "/prod/.hidden/v1.2", want: "/prod/.hidden/v1.2/", valid: true},
		{root: "/line\nbreak"},
	}

	for _, test := range tests {
		t.Run(test.root, func(t *testing.T) {
			root, err := NormalizeRoot(test.root)
			if (err == nil) != test.valid || root != test.want {
				t.Fatalf("NormalizeRoot(%q) = %q, %v, want %q (valid %v)", test.root, root, err, test.want, test.valid)
			}
		})
	}
}
