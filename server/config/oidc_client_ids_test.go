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

package config

import (
	"fmt"
	"strings"
	"testing"
)

// TestGlobalOIDCClientIDsMustBeUniqueAndPresent pins the rule named tenants always had for the global identity
// section: every lookup returns the first client with an ID, so a second one would be dead without a message.
func TestGlobalOIDCClientIDsMustBeUniqueAndPresent(t *testing.T) {
	tests := []struct {
		name    string
		want    string
		clients []OIDCClient
		enabled bool
	}{
		{name: "unique", enabled: true, clients: []OIDCClient{{ClientID: "a"}, {ClientID: "b"}}},
		{
			name: "duplicate", enabled: true, clients: []OIDCClient{{ClientID: "a"}, {ClientID: "a"}},
			want: `field 'identity.oidc.clients[1].client_id' duplicate client_id "a"`,
		},
		{
			name: "missing", enabled: true, clients: []OIDCClient{{ClientID: "a"}, {}},
			want: "field 'identity.oidc.clients[1].client_id' is required",
		},
		{name: "OIDC switched off", clients: []OIDCClient{{ClientID: "a"}, {ClientID: "a"}}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			file := &FileSettings{IDP: &IDPSection{OIDC: OIDCConfig{Enabled: test.enabled, Clients: test.clients}}}

			err := file.validateIDPOIDCClientIDs()
			if test.want == "" {
				if err != nil {
					t.Fatalf("validateIDPOIDCClientIDs() error = %v, want none", err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validateIDPOIDCClientIDs() error = %v, want %q", err, test.want)
			}
		})
	}
}

// TestLoadingRejectsGlobalOIDCClientIDConflicts pins that the rule is part of loading a document, not only a
// function that could be left out of the validator list.
func TestLoadingRejectsGlobalOIDCClientIDConflicts(t *testing.T) {
	const client = "      - {client_id: %s, redirect_uris: [https://x.test/cb]}\n"

	tests := []struct {
		name, first, second, want string
	}{
		{name: "unique", first: "a", second: "b"},
		{name: "duplicate", first: "a", second: "a", want: `field 'identity.oidc.clients[1].client_id' duplicate client_id "a"`},
		{name: "missing", first: "a", second: `""`, want: "field 'identity.oidc.clients[1].client_id' is required"},
		{name: "IDs differing in case", first: "a", second: "A"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clients := "    clients:\n" + fmt.Sprintf(client, test.first) + fmt.Sprintf(client, test.second)

			_, err := handleFileFromContent(t, tenancyBaseConfig(t)+clients)
			if test.want == "" {
				if err != nil {
					t.Fatalf("loading error = %v, want none", err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("loading error = %v, want %q", err, test.want)
			}
		})
	}
}
