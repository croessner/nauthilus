// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package cookie

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

// pseudonymDomain separates pseudonyms from every other use of the envelope authentication key.
const pseudonymDomain = "nauthilus.pseudonym.v1\x00"

// Pseudonym returns a stable, keyed and non-reversible identifier for value under purpose. It stays the same across
// sessions and requests while the envelope key does not change, and nobody without the key can derive or predict it.
// It returns "" without a runtime.
func (s *CanonicalSession) Pseudonym(purpose string, value string) string {
	if s == nil || s.runtime == nil || s.runtime.codec == nil || s.runtime.codec.secure == nil {
		return ""
	}

	mac := hmac.New(sha256.New, s.runtime.codec.secure.authKey)
	_, _ = mac.Write([]byte(pseudonymDomain))
	_, _ = mac.Write([]byte(purpose))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(value))

	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
