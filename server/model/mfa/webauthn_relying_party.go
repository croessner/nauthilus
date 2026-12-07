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

import "strings"

// RelyingPartyScope is the WebAuthn relying party ID that serves a request. Tenants that share a user backend see the
// same stored credentials, but a credential only works for the relying party it was registered for. The scope decides
// which stored credentials belong to the serving relying party.
//
// The zero value is an unscoped view that owns every credential. Credentials without a recorded RP ID were stored
// before Nauthilus recorded it; every relying party owns them, so existing passkeys keep working and stay manageable.
// NoRelyingParty is the scope of a tenant without WebAuthn: it cannot use any passkey and owns none.
type RelyingPartyScope string

// NoRelyingParty scopes a request whose tenant has no WebAuthn relying party. The NUL byte never occurs in an RP ID,
// which is a host name, so the value cannot collide with a configured relying party.
const NoRelyingParty RelyingPartyScope = "\x00"

// Owns reports whether credential belongs to the relying party of the scope.
func (s RelyingPartyScope) Owns(credential *PersistentCredential) bool {
	if credential == nil || s == NoRelyingParty {
		return false
	}

	scope := s.normalized()
	if scope == "" || credential.RPID == "" {
		return true
	}

	return normalizeRelyingPartyID(credential.RPID) == scope
}

// Owned returns the credentials that belong to the relying party of the scope, in their stored order.
func (s RelyingPartyScope) Owned(credentials []PersistentCredential) []PersistentCredential {
	owned := make([]PersistentCredential, 0, len(credentials))

	for index := range credentials {
		if s.Owns(&credentials[index]) {
			owned = append(owned, credentials[index])
		}
	}

	return owned
}

// OwnsAny reports whether any of the credentials belongs to the relying party of the scope.
func (s RelyingPartyScope) OwnsAny(credentials []PersistentCredential) bool {
	for index := range credentials {
		if s.Owns(&credentials[index]) {
			return true
		}
	}

	return false
}

// Bind records the relying party of the scope on a credential that has none yet. A credential that already names a
// relying party keeps it, and NoRelyingParty binds nothing.
func (s RelyingPartyScope) Bind(credential PersistentCredential) PersistentCredential {
	if credential.RPID == "" && s != NoRelyingParty {
		credential.RPID = s.normalized()
	}

	return credential
}

// normalized returns the scope in the canonical RP ID form.
func (s RelyingPartyScope) normalized() string {
	return normalizeRelyingPartyID(string(s))
}

// normalizeRelyingPartyID compares RP IDs as host names: case-insensitive and without a trailing dot.
func normalizeRelyingPartyID(rpID string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rpID)), ".")
}
