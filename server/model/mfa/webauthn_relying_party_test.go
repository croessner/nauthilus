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

package mfa

import (
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
)

// TestPersistentCredentialRoundTripsRelyingPartyID keeps the RP ID in the JSON form that LDAP and Lua backends store.
func TestPersistentCredentialRoundTripsRelyingPartyID(t *testing.T) {
	credential := PersistentCredential{
		Credential: webauthn.Credential{ID: []byte{0x01}},
		Name:       "laptop",
		RPID:       "login.acme.test",
	}

	data, err := json.Marshal(&credential)
	if err != nil {
		t.Fatalf("marshal credential: %v", err)
	}

	var raw map[string]any
	if err = json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal credential to map: %v", err)
	}

	if raw["rpId"] != "login.acme.test" {
		t.Fatalf("rpId = %#v, want login.acme.test", raw["rpId"])
	}

	var decoded PersistentCredential
	if err = json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal credential: %v", err)
	}

	if decoded.RPID != "login.acme.test" {
		t.Fatalf("decoded RPID = %q, want login.acme.test", decoded.RPID)
	}
}

// TestPersistentCredentialWithoutRelyingPartyOmitsField keeps credentials stored before RP binding unchanged.
func TestPersistentCredentialWithoutRelyingPartyOmitsField(t *testing.T) {
	data, err := json.Marshal(&PersistentCredential{Credential: webauthn.Credential{ID: []byte{0x01}}})
	if err != nil {
		t.Fatalf("marshal credential: %v", err)
	}

	var raw map[string]any
	if err = json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal credential to map: %v", err)
	}

	if _, ok := raw["rpId"]; ok {
		t.Fatalf("rpId present for a credential without relying party: %s", data)
	}
}

func TestRelyingPartyScopeOwnership(t *testing.T) {
	tests := []struct {
		name  string
		scope RelyingPartyScope
		rpID  string
		want  bool
	}{
		{name: "same relying party", scope: "login.acme.test", rpID: "login.acme.test", want: true},
		{name: "case and trailing dot are ignored", scope: "Login.Acme.Test.", rpID: "login.acme.test", want: true},
		{name: "other relying party", scope: "login.acme.test", rpID: "login.example.test", want: false},
		{name: "credential stored before RP binding", scope: "login.acme.test", rpID: "", want: true},
		{name: "unscoped view owns everything", scope: "", rpID: "login.example.test", want: true},
		{name: "tenant without relying party owns no passkey", scope: NoRelyingParty, rpID: "login.example.test", want: false},
		{name: "tenant without relying party owns no legacy passkey", scope: NoRelyingParty, rpID: "", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			credential := &PersistentCredential{RPID: test.rpID}
			if got := test.scope.Owns(credential); got != test.want {
				t.Fatalf("Owns() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestRelyingPartyScopeOwnedKeepsOrder(t *testing.T) {
	credentials := []PersistentCredential{
		{Name: "legacy"},
		{Name: "foreign", RPID: "login.example.test"},
		{Name: "own", RPID: "login.acme.test"},
	}

	owned := RelyingPartyScope("login.acme.test").Owned(credentials)
	if len(owned) != 2 || owned[0].Name != "legacy" || owned[1].Name != "own" {
		t.Fatalf("Owned() = %+v, want legacy and own", owned)
	}
}

func TestRelyingPartyScopeBindFillsOnlyMissingRelyingParty(t *testing.T) {
	scope := RelyingPartyScope("login.acme.test")

	legacy := scope.Bind(PersistentCredential{Name: "legacy"})
	if legacy.RPID != "login.acme.test" {
		t.Fatalf("legacy RPID = %q, want login.acme.test", legacy.RPID)
	}

	bound := scope.Bind(PersistentCredential{Name: "bound", RPID: "login.example.test"})
	if bound.RPID != "login.example.test" {
		t.Fatalf("bound RPID = %q, want login.example.test", bound.RPID)
	}
}

// TestNoRelyingPartyNeverBindsCredentials keeps a tenant without WebAuthn from claiming stored passkeys.
func TestNoRelyingPartyNeverBindsCredentials(t *testing.T) {
	if bound := NoRelyingParty.Bind(PersistentCredential{Name: "legacy"}); bound.RPID != "" {
		t.Fatalf("RPID = %q, want empty", bound.RPID)
	}
}
