// Copyright (C) 2024 Christian Rößner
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
	"slices"

	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/go-webauthn/webauthn/webauthn"
)

// User represents the user model
type User struct {
	ID          string `redis:"Id"`
	Name        string `redis:"name"`
	DisplayName string `redis:"display_name"`

	Credentials []mfa.PersistentCredential `redis:"credentials"`
	// RelyingParty limits WebAuthnCredentials to the credentials of the relying party serving the request. It is
	// request state, never cached; the zero value hands out every stored credential.
	RelyingParty            mfa.RelyingPartyScope   `redis:"-"`
	Attributes              bktype.AttributeMapping `redis:"-"`
	Groups                  []string                `redis:"-"`
	GroupDistinguishedNames []string                `redis:"-"`
	TOTPSecretField         string                  `redis:"totp_secret_field"`
	TOTPRecoveryField       string                  `redis:"totp_recovery_field"`
}

// NewUser creates and returns a new User
func NewUser(name string, displayName string, id string) *User {
	user := &User{}
	user.ID = id
	user.Name = name
	user.DisplayName = displayName
	// user.Credentials = []webauthn.Credential{}

	return user
}

// WebAuthnID returns the user's ID
func (u *User) WebAuthnID() []byte {
	return []byte(u.ID)
}

// WebAuthnName returns the user's username
func (u *User) WebAuthnName() string {
	return u.Name
}

// WebAuthnDisplayName returns the user's display name
func (u *User) WebAuthnDisplayName() string {
	return u.DisplayName
}

// WebAuthnIcon is not (yet) implemented
func (u *User) WebAuthnIcon() string {
	return ""
}

// AddCredential associates a newly registered credential, including its name and relying party, to the user.
func (u *User) AddCredential(credential mfa.PersistentCredential) {
	u.Credentials = append(u.Credentials, credential)
}

// OwnedCredentials returns the stored credentials that belong to the relying party of the user's scope.
func (u *User) OwnedCredentials() []mfa.PersistentCredential {
	return u.RelyingParty.Owned(u.Credentials)
}

// HasOwnedCredentials reports whether the user can use WebAuthn with the relying party of the scope.
func (u *User) HasOwnedCredentials() bool {
	return slices.ContainsFunc(u.Credentials, func(credential mfa.PersistentCredential) bool {
		return u.RelyingParty.Owns(&credential)
	})
}

// WebAuthnCredentials returns the credentials the WebAuthn library may use: those of the scoped relying party.
func (u *User) WebAuthnCredentials() []webauthn.Credential {
	owned := u.OwnedCredentials()
	creds := make([]webauthn.Credential, len(owned))

	for i, c := range owned {
		creds[i] = c.Credential
	}

	return creds
}
