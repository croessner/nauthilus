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
	"path/filepath"
	"testing"
	"time"
)

// managedClientsExportSecret is the secret behind the digest of the confidential client of the document in
// testdata/managed_oidc_clients_export.json.
const managedClientsExportSecret = "transfer-test-secret-0123456789abcdef"

// TestAnExportOfManagedClientsLoadsAsAnInclude includes the document the management API exports into a
// configuration file. The test of the API pins its export to the same document, so what the server writes is
// what the file schema reads: the digest accepts the secret, the lifetimes are durations, and every kind of
// client keeps its way to sign in.
func TestAnExportOfManagedClientsLoadsAsAnInclude(t *testing.T) {
	document, err := filepath.Abs(filepath.Join("testdata", "managed_oidc_clients_export.json"))
	if err != nil {
		t.Fatal(err)
	}

	settings, err := handleFileFromContent(t, "includes:\n  required:\n    - "+document+"\n"+tenancyBaseConfig(t))
	if err != nil {
		t.Fatalf("loading error = %v, want none", err)
	}

	clients := settings.GetIDP().OIDC.Clients
	if len(clients) != 3 {
		t.Fatalf("loaded %d clients, want the three of the document", len(clients))
	}

	expectIncludedKeyedClient(t, &clients[0])
	expectIncludedPublicClient(t, &clients[1])
	expectIncludedSecretClient(t, &clients[2])

	for index := range clients {
		if clients[index].IsManaged() {
			t.Fatalf("an included client counts as managed: %s", clients[index].ClientID)
		}
	}
}

// expectIncludedSecretClient checks the confidential client of the document: its digest accepts the secret
// and its lifetimes are the durations of the document.
func expectIncludedSecretClient(t *testing.T, client *OIDCClient) {
	t.Helper()

	if client.ClientID != "app-secret" || !client.VerifyClientSecret(managedClientsExportSecret) || client.RequirePKCE {
		t.Fatalf("the confidential client = %+v", client)
	}

	if client.AccessTokenLifetime != 30*time.Minute || client.RefreshTokenLifetime != 24*time.Hour ||
		len(client.PostLogoutRedirectURIs) != 1 {
		t.Fatalf("the lifetimes and logout addresses of the confidential client = %+v", client)
	}
}

// expectIncludedPublicClient checks the public client of the document, which keeps its PKCE requirement.
func expectIncludedPublicClient(t *testing.T, client *OIDCClient) {
	t.Helper()

	if client.ClientID != "app-public" || !client.IsPublicClient() || !client.RequirePKCE {
		t.Fatalf("the public client = %+v", client)
	}
}

// expectIncludedKeyedClient checks the client of the document that signs in with a key and has no secret.
func expectIncludedKeyedClient(t *testing.T, client *OIDCClient) {
	t.Helper()

	if client.ClientID != "app-keyed" || client.TokenEndpointAuthMethod != AuthorityPrivateKeyJWTAuth || client.HasClientSecret() {
		t.Fatalf("the key based client = %+v", client)
	}

	if client.ClientPublicKey == "" || client.ClientPublicKeyAlgorithm != "EdDSA" {
		t.Fatalf("the key of the key based client = %+v", client)
	}
}
