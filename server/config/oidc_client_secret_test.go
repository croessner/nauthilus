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

// clientSecretTestValue is the secret behind the confidential clients of the client secret tests.
const clientSecretTestValue = "correct horse battery staple"

// clientSecretVerificationCase is one client with the secrets it accepts and refuses.
type clientSecretVerificationCase struct {
	client     *OIDCClient
	name       string
	accepted   []string
	refused    []string
	length     int
	hasSecret  bool
	lengthSeen bool
}

// clientSecretVerificationCases lists the forms in which a client holds a secret.
func clientSecretVerificationCases() []clientSecretVerificationCase {
	others := []string{"", "correct horse", clientSecretTestValue + " ", "CORRECT HORSE BATTERY STAPLE"}

	return []clientSecretVerificationCase{
		{name: "no client", refused: append([]string{clientSecretTestValue}, others...)},
		{name: "client without a secret", client: &OIDCClient{}, refused: append([]string{clientSecretTestValue}, others...)},
		{
			name:      "plain-text secret",
			client:    &OIDCClient{ClientSecret: secret.New(clientSecretTestValue)},
			accepted:  []string{clientSecretTestValue},
			refused:   others,
			hasSecret: true, length: len(clientSecretTestValue), lengthSeen: true,
		},
	}
}

// TestClientSecretVerification pins the one comparison of client secrets: only the secret of the client matches,
// and a client that holds none matches nothing, not even an empty secret.
func TestClientSecretVerification(t *testing.T) {
	for _, test := range clientSecretVerificationCases() {
		t.Run(test.name, func(t *testing.T) {
			if got := test.client.HasClientSecret(); got != test.hasSecret {
				t.Fatalf("HasClientSecret() = %v, want %v", got, test.hasSecret)
			}

			for _, presented := range test.accepted {
				if !test.client.VerifyClientSecret(presented) {
					t.Fatalf("VerifyClientSecret(%q) = false, want true", presented)
				}
			}

			for _, presented := range test.refused {
				if test.client.VerifyClientSecret(presented) {
					t.Fatalf("VerifyClientSecret(%q) = true, want false", presented)
				}
			}

			if length, seen := test.client.ClientSecretLength(); length != test.length || seen != test.lengthSeen {
				t.Fatalf("ClientSecretLength() = %d, %v; want %d, %v", length, seen, test.length, test.lengthSeen)
			}
		})
	}
}

// TestAClientIsPublicExactlyWhenItHoldsNoSecretOrDeclaresNone pins the reader that decides whether a presented
// secret is checked at all.
func TestAClientIsPublicExactlyWhenItHoldsNoSecretOrDeclaresNone(t *testing.T) {
	for _, test := range clientSecretVerificationCases() {
		if test.client == nil {
			continue
		}

		if got := test.client.IsPublicClient(); got == test.hasSecret {
			t.Fatalf("%s: IsPublicClient() = %v, want %v", test.name, got, !test.hasSecret)
		}

		declared := *test.client
		declared.TokenEndpointAuthMethod = oidcAuthMethodNone

		if !declared.IsPublicClient() {
			t.Fatalf("%s: a client that declares \"none\" is not public", test.name)
		}
	}
}
