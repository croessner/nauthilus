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
	"crypto/subtle"
)

// HasClientSecret reports whether the client holds a shared secret to authenticate with. A client without one
// is public, and a secret it presents is not checked at all, so every reader that asks "is there a secret"
// must ask here.
func (c *OIDCClient) HasClientSecret() bool {
	return c != nil && !c.ClientSecret.IsZero()
}

// VerifyClientSecret reports whether the presented secret is the shared secret of the client. It is the one
// place that compares client secrets. A client that holds no secret matches nothing, not even an empty one.
// The comparison takes constant time for a presented secret of the right length.
func (c *OIDCClient) VerifyClientSecret(presented string) bool {
	if !c.HasClientSecret() {
		return false
	}

	matched := false

	c.ClientSecret.WithBytes(func(expected []byte) {
		matched = subtle.ConstantTimeCompare(expected, []byte(presented)) == 1
	})

	return matched
}

// ClientSecretLength returns the length of the shared secret for mismatch diagnostics, and whether it is known.
func (c *OIDCClient) ClientSecretLength() (int, bool) {
	if !c.HasClientSecret() {
		return 0, false
	}

	return c.ClientSecret.Len(), true
}
