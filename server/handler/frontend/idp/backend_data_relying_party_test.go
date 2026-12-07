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

package idp

import (
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/model/mfa"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
)

// TestScopeBackendDataWebAuthnFollowsServingRelyingParty offers WebAuthn as a factor only when the user holds a
// passkey of the relying party that serves the portal.
func TestScopeBackendDataWebAuthnFollowsServingRelyingParty(t *testing.T) {
	tests := []struct {
		name string
		rpID string
		want bool
	}{
		{name: "passkey of the serving relying party", rpID: "login.acme.test", want: true},
		{name: "passkey stored before RP binding", rpID: "", want: true},
		{name: "only a passkey of another tenant", rpID: "login.example.test", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := &FrontendHandler{
				webAuthnRelyingPartyResolver: func(*gin.Context) mfa.RelyingPartyScope { return "login.acme.test" },
			}
			data := &UserBackendData{
				HaveWebAuthn: true,
				WebAuthnUser: &backend.User{Credentials: []mfa.PersistentCredential{
					{Credential: webauthn.Credential{ID: []byte("cred")}, RPID: test.rpID},
				}},
			}
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())

			handler.scopeBackendDataWebAuthn(ctx, data)

			if data.HaveWebAuthn != test.want {
				t.Fatalf("HaveWebAuthn = %v, want %v", data.HaveWebAuthn, test.want)
			}

			if data.WebAuthnUser.RelyingParty != "login.acme.test" {
				t.Fatalf("relying party = %q, want login.acme.test", data.WebAuthnUser.RelyingParty)
			}
		})
	}
}

// TestScopeBackendDataWebAuthnWithoutRelyingParty keeps a tenant without WebAuthn from offering stored passkeys that
// belong to other tenants or predate RP binding.
func TestScopeBackendDataWebAuthnWithoutRelyingParty(t *testing.T) {
	handler := &FrontendHandler{
		webAuthnRelyingPartyResolver: func(*gin.Context) mfa.RelyingPartyScope { return mfa.NoRelyingParty },
	}
	data := &UserBackendData{
		HaveWebAuthn: true,
		WebAuthnUser: &backend.User{Credentials: []mfa.PersistentCredential{
			{Credential: webauthn.Credential{ID: []byte("legacy")}},
			{Credential: webauthn.Credential{ID: []byte("foreign")}, RPID: "login.example.test"},
		}},
	}
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())

	handler.scopeBackendDataWebAuthn(ctx, data)

	if data.HaveWebAuthn || len(data.WebAuthnUser.OwnedCredentials()) != 0 {
		t.Fatalf("HaveWebAuthn = %v, owned = %d, want no usable passkey", data.HaveWebAuthn, len(data.WebAuthnUser.OwnedCredentials()))
	}
}

// TestPasswordLoginOffersNoForeignPasskey pins the decided behavior for tenants that share a user backend: a passkey
// registered for another tenant's relying party cannot sign in here, so it is no second factor here. A user whose
// only factor is such a passkey signs in with the password unless require_mfa sends them through enrollment.
func TestPasswordLoginOffersNoForeignPasskey(t *testing.T) {
	tests := []struct {
		name string
		rpID string
		want []string
	}{
		{name: "passkey of this tenant", rpID: "login.acme.test", want: []string{definitions.MFAMethodWebAuthn}},
		{name: "only a passkey of another tenant", rpID: "login.example.test", want: []string{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := &FrontendHandler{
				webAuthnRelyingPartyResolver: func(*gin.Context) mfa.RelyingPartyScope { return "login.acme.test" },
			}
			user := &backend.User{Credentials: []mfa.PersistentCredential{
				{Credential: webauthn.Credential{ID: []byte("cred")}, RPID: test.rpID},
			}}
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())

			if got := handler.canonicalPasswordMFAMethods(ctx, user); !slices.Equal(got, test.want) {
				t.Fatalf("methods = %v, want %v", got, test.want)
			}
		})
	}
}
