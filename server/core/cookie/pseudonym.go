// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package cookie

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
)

const (
	// pseudonymDomain separates pseudonyms from every other use of the envelope authentication key.
	pseudonymDomain = "nauthilus.pseudonym.v1\x00"

	// pseudonymSize is the byte length behind one textual pseudonym.
	pseudonymSize = sha256.Size
)

// PseudonymBytes returns size stable, keyed and non-reversible bytes for value under purpose. They are derived with
// HKDF from the envelope authentication key, stay the same across sessions and requests while that key does not
// change, and nobody without the key can derive or predict them. The size is part of the derivation, so outputs of
// different sizes are unrelated. It returns nil without a runtime or a positive size.
func (s *CanonicalSession) PseudonymBytes(purpose string, value string, size int) []byte {
	if s == nil || s.runtime == nil || s.runtime.codec == nil || s.runtime.codec.secure == nil || size <= 0 {
		return nil
	}

	info := pseudonymDomain + purpose + "\x00" + strconv.Itoa(size) + "\x00" + value

	derived, err := hkdf.Key(sha256.New, s.runtime.codec.secure.authKey, nil, info, size)
	if err != nil {
		return nil
	}

	return derived
}

// Pseudonym returns the textual form of PseudonymBytes, or "" without a runtime.
func (s *CanonicalSession) Pseudonym(purpose string, value string) string {
	derived := s.PseudonymBytes(purpose, value, pseudonymSize)
	if derived == nil {
		return ""
	}

	return base64.RawURLEncoding.EncodeToString(derived)
}
