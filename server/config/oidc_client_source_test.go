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
	"testing"

	"github.com/croessner/nauthilus/v4/server/secret"
)

// TestOIDCClientSourceNamesTheOwner pins how readers tell the owners of a client apart: a client loaded from the
// file carries no explicit source and is file-owned, and only a client of dynamic registration is dynamic.
func TestOIDCClientSourceNamesTheOwner(t *testing.T) {
	tests := []struct {
		name      string
		client    *OIDCClient
		source    OIDCClientSource
		fileOwned bool
		dynamic   bool
	}{
		{name: "no client", source: OIDCClientSourceFile},
		{name: "loaded from the file", client: &OIDCClient{}, source: OIDCClientSourceFile, fileOwned: true},
		{name: "explicit file", client: &OIDCClient{Source: OIDCClientSourceFile}, source: OIDCClientSourceFile, fileOwned: true},
		{name: "managed", client: &OIDCClient{Source: OIDCClientSourceManaged}, source: OIDCClientSourceManaged},
		{name: "dynamic registration", client: &OIDCClient{Source: OIDCClientSourceDCR}, source: OIDCClientSourceDCR, dynamic: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.client.GetSource(); got != test.source {
				t.Fatalf("GetSource() = %q, want %q", got, test.source)
			}

			if got := test.client.IsFileOwned(); got != test.fileOwned {
				t.Fatalf("IsFileOwned() = %v, want %v", got, test.fileOwned)
			}

			if got := test.client.IsDynamic(); got != test.dynamic {
				t.Fatalf("IsDynamic() = %v, want %v", got, test.dynamic)
			}
		})
	}
}

// TestOnlyFileClientsMatchAnIntrospectionClientsList pins that the clients list of a resource server names file
// clients: a client of another owner under a listed ID is not admitted by it.
func TestOperatorClientsMatchAnIntrospectionClientsList(t *testing.T) {
	allowlist := OIDCTokenIntrospection{Clients: []string{"webmail"}, DynamicClientProfiles: []string{"mail-client-v1"}}

	tests := []struct {
		name    string
		issuing *OIDCClient
		want    bool
	}{
		{name: "file client", issuing: &OIDCClient{ClientID: "webmail"}, want: true},
		{name: "managed client under a listed ID", issuing: &OIDCClient{ClientID: "webmail", Source: OIDCClientSourceManaged}, want: true},
		{name: "dynamic client under a listed ID", issuing: &OIDCClient{ClientID: "webmail", Source: OIDCClientSourceDCR}},
		{
			name:    "dynamic client of a listed profile",
			issuing: &OIDCClient{ClientID: "dcr_native", Source: OIDCClientSourceDCR, DynamicProfile: "mail-client-v1"},
			want:    true,
		},
		{
			name:    "managed client claiming a listed profile",
			issuing: &OIDCClient{ClientID: "native", Source: OIDCClientSourceManaged, DynamicProfile: "mail-client-v1"},
		},
		{name: "no client"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := allowlist.AllowsIssuingClient(test.issuing); got != test.want {
				t.Fatalf("AllowsIssuingClient() = %v, want %v", got, test.want)
			}
		})
	}
}

// TestTheManagedClientsSwitchAdmitsManagedClientsOnly pins the switch of a resource server for managed clients:
// it admits every managed client of the tenant and no client of another owner, and without it a managed client
// is admitted only when the clients list names it.
func TestTheManagedClientsSwitchAdmitsManagedClientsOnly(t *testing.T) {
	managed := &OIDCClient{ClientID: "portal", Source: OIDCClientSourceManaged}
	others := []*OIDCClient{
		{ClientID: "webmail"},
		{ClientID: "dcr_native", Source: OIDCClientSourceDCR, DynamicProfile: "mail-client-v1"},
		nil,
	}

	with := OIDCTokenIntrospection{ManagedClients: true}
	if !with.IsConfigured() || !with.AllowsIssuingClient(managed) {
		t.Fatal("the switch does not admit a managed client")
	}

	for _, other := range others {
		if with.AllowsIssuingClient(other) {
			t.Fatalf("the switch admits %+v", other)
		}
	}

	without := OIDCTokenIntrospection{Clients: []string{"webmail"}, DynamicClientProfiles: []string{"mail-client-v1"}}
	if without.AllowsIssuingClient(managed) {
		t.Fatal("a managed client the list does not name is admitted without the switch")
	}
}

// TestOperatorClientsHoldIntrospectionAuthority pins that the authority to inspect tokens follows the operator: a
// confidential client of the file or of the management API may hold it, a dynamically registered client never
// does, whatever credentials and switches it carries.
func TestOperatorClientsHoldIntrospectionAuthority(t *testing.T) {
	wants := map[OIDCClientSource]bool{
		"":                      true,
		OIDCClientSourceFile:    true,
		OIDCClientSourceManaged: true,
		OIDCClientSourceDCR:     false,
	}

	for source, want := range wants {
		client := &OIDCClient{
			ClientID:                      "inspector",
			ClientSecret:                  secret.New("inspector-secret"),
			Source:                        source,
			AllowBackchannelIntrospection: true,
			TokenIntrospection:            OIDCTokenIntrospection{Resources: []string{"https://mail.example.org/jmap"}},
		}
		withDigest := *client
		withDigest.ClientSecret = secret.Value{}
		withDigest.ClientSecretDigest = NewOIDCClientSecretDigest("inspector-secret")

		for _, candidate := range []*OIDCClient{client, &withDigest} {
			if got := candidate.AllowsBackchannelIntrospection(); got != want {
				t.Fatalf("AllowsBackchannelIntrospection() = %v for source %q, want %v", got, source, want)
			}

			if got := candidate.AllowsTokenIntrospection(); got != want {
				t.Fatalf("AllowsTokenIntrospection() = %v for source %q, want %v", got, source, want)
			}
		}
	}
}
