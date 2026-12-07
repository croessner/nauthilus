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
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

func TestWebAuthnDeviceDescribesCredentialWithoutKeyMaterial(t *testing.T) {
	lastUsed := time.Date(2026, 12, 1, 10, 30, 0, 0, time.UTC)
	credential := PersistentCredential{
		Credential: webauthn.Credential{
			ID:              []byte{0xfb, 0xff, 0x01},
			PublicKey:       []byte("public-key-material"),
			AttestationType: "packed",
			Transport:       []protocol.AuthenticatorTransport{protocol.USB, protocol.NFC},
			Flags:           webauthn.CredentialFlags{BackupEligible: true, BackupState: true},
			Authenticator: webauthn.Authenticator{
				AAGUID:       []byte{0xcb, 0x69, 0x48, 0x1e, 0x8f, 0xf7, 0x40, 0x39, 0x93, 0xec, 0x0a, 0x27, 0x29, 0xa1, 0x54, 0xa8},
				SignCount:    42,
				CloneWarning: true,
			},
		},
		Name:     "YubiKey",
		RPID:     "login.acme.test",
		LastUsed: lastUsed,
	}

	device := credential.Device()
	want := WebAuthnDevice{
		LastUsed:        &lastUsed,
		Transports:      []string{"usb", "nfc"},
		ID:              "-_8B",
		Name:            "YubiKey",
		RPID:            "login.acme.test",
		AAGUID:          "cb69481e-8ff7-4039-93ec-0a2729a154a8",
		AttestationType: "packed",
		SignCount:       42,
		BackupEligible:  true,
		BackupState:     true,
		CloneWarning:    true,
	}

	if !reflect.DeepEqual(device, want) {
		t.Fatalf("Device() = %#v, want %#v", device, want)
	}

	encoded, err := json.Marshal(device)
	if err != nil {
		t.Fatalf("json.Marshal(device) error = %v", err)
	}

	if strings.Contains(string(encoded), "public") || strings.Contains(strings.ToLower(string(encoded)), "publickey") {
		t.Fatalf("device JSON leaks key material: %s", encoded)
	}
}

func TestWebAuthnDeviceOmitsUnknownValues(t *testing.T) {
	credential := PersistentCredential{Credential: webauthn.Credential{
		ID:            []byte{0x01},
		Authenticator: webauthn.Authenticator{AAGUID: make([]byte, 16)},
	}}

	device := credential.Device()

	if device.LastUsed != nil {
		t.Fatalf("device last use = %v, want none for a never used credential", device.LastUsed)
	}

	if device.AAGUID != "" {
		t.Fatalf("device AAGUID = %q, want none for the all-zero AAGUID", device.AAGUID)
	}
}

func TestParseWebAuthnDeviceID(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    []byte
		wantErr bool
	}{
		{name: "unpadded base64url", raw: "-_8B", want: []byte{0xfb, 0xff, 0x01}},
		{name: "padded base64url", raw: "AQ==", want: []byte{0x01}},
		{name: "surrounding space", raw: " AQ ", want: []byte{0x01}},
		{name: "empty", raw: "", wantErr: true},
		{name: "standard base64 alphabet", raw: "+/8B", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseWebAuthnDeviceID(tc.raw)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidWebAuthnDeviceID) {
					t.Fatalf("ParseWebAuthnDeviceID(%q) error = %v, want ErrInvalidWebAuthnDeviceID", tc.raw, err)
				}

				return
			}

			if err != nil || string(got) != string(tc.want) {
				t.Fatalf("ParseWebAuthnDeviceID(%q) = %x, %v; want %x", tc.raw, got, err, tc.want)
			}
		})
	}
}
