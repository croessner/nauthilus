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

package backend

import (
	"testing"

	"github.com/croessner/nauthilus/v4/server/model/mfa"

	"github.com/go-webauthn/webauthn/webauthn"
)

// TestUserWebAuthnCredentialsFollowRelyingParty hands the WebAuthn library only the credentials of the serving relying
// party, while the stored list keeps every credential of the shared backend.
func TestUserWebAuthnCredentialsFollowRelyingParty(t *testing.T) {
	user := NewUser("alice", "Alice", "alice-id")
	user.Credentials = []mfa.PersistentCredential{
		{Credential: webauthn.Credential{ID: []byte("legacy")}},
		{Credential: webauthn.Credential{ID: []byte("foreign")}, RPID: "login.example.test"},
		{Credential: webauthn.Credential{ID: []byte("own")}, RPID: "login.acme.test"},
	}

	if got := len(user.WebAuthnCredentials()); got != 3 {
		t.Fatalf("unscoped WebAuthnCredentials() = %d credentials, want 3", got)
	}

	user.RelyingParty = "login.acme.test"

	got := user.WebAuthnCredentials()
	if len(got) != 2 || string(got[0].ID) != "legacy" || string(got[1].ID) != "own" {
		t.Fatalf("scoped WebAuthnCredentials() = %v, want legacy and own", got)
	}

	if !user.HasOwnedCredentials() {
		t.Fatal("HasOwnedCredentials() = false, want true")
	}

	if len(user.Credentials) != 3 {
		t.Fatalf("stored credentials = %d, want 3", len(user.Credentials))
	}
}

// TestUserWithOnlyForeignCredentialsHasNoOwnedCredentials keeps WebAuthn unavailable on a relying party where the
// user registered nothing.
func TestUserWithOnlyForeignCredentialsHasNoOwnedCredentials(t *testing.T) {
	user := NewUser("alice", "Alice", "alice-id")
	user.RelyingParty = "login.acme.test"
	user.Credentials = []mfa.PersistentCredential{
		{Credential: webauthn.Credential{ID: []byte("foreign")}, RPID: "login.example.test"},
	}

	if user.HasOwnedCredentials() {
		t.Fatal("HasOwnedCredentials() = true, want false")
	}
}

// TestUserAddCredentialKeepsRelyingParty stores the registered credential with its relying party.
func TestUserAddCredentialKeepsRelyingParty(t *testing.T) {
	user := NewUser("alice", "Alice", "alice-id")
	user.AddCredential(mfa.PersistentCredential{
		Credential: webauthn.Credential{ID: []byte("new")}, Name: "laptop", RPID: "login.acme.test",
	})

	if len(user.Credentials) != 1 || user.Credentials[0].RPID != "login.acme.test" || user.Credentials[0].Name != "laptop" {
		t.Fatalf("credentials = %+v", user.Credentials)
	}
}
