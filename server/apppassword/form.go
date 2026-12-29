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

// Package apppassword owns the form of app passwords and the records stored for them. It has no access to backends,
// configuration or requests, so every rule that decides about a password can be tested on its own.
package apppassword

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	// Prefix starts every app password.
	Prefix = "nap-"

	// Length is the exact number of characters of an app password.
	Length = len(Prefix) + randomLength + checksumLength

	randomLength   = 20
	checksumLength = 5

	// alphabet is lower-case Crockford base32; it leaves out i, l, o and u.
	alphabet = "0123456789abcdefghjkmnpqrstvwxyz"

	symbolBits = 5
	symbolMask = 1<<symbolBits - 1

	checksumDomain = "nauthilus app password checksum v1\x00"
)

// Generate returns a new app password with 100 random bits.
func Generate() (secret.Value, error) {
	random := make([]byte, randomLength)
	if _, err := rand.Read(random); err != nil {
		return secret.Value{}, fmt.Errorf("generate app password: %w", err)
	}

	defer clear(random)

	password := make([]byte, 0, Length)
	password = append(password, Prefix...)
	password = appendSymbols(password, random)
	password = appendChecksum(password)

	defer clear(password)

	return secret.FromBytes(password), nil
}

// HasForm reports whether the password has the exact form of an app password. The answer needs no lookup and says
// nothing about whether the password is valid: anyone can compute a well-formed one.
func HasForm(password secret.Value) bool {
	if password.Len() != Length {
		return false
	}

	matches := false

	password.WithBytes(func(value []byte) {
		matches = hasForm(value)
	})

	return matches
}

// hasForm checks prefix, alphabet and checksum of a candidate with the right length.
func hasForm(value []byte) bool {
	if len(value) != Length || string(value[:len(Prefix)]) != Prefix {
		return false
	}

	for _, symbol := range value[len(Prefix):] {
		if strings.IndexByte(alphabet, symbol) < 0 {
			return false
		}
	}

	body := value[:Length-checksumLength]
	expected := appendChecksum(append(make([]byte, 0, Length), body...))

	defer clear(expected)

	return string(expected) == string(value)
}

// appendSymbols appends one alphabet character per byte; the lower five bits of a random byte are uniform.
func appendSymbols(target []byte, values []byte) []byte {
	for _, value := range values {
		target = append(target, alphabet[value&symbolMask])
	}

	return target
}

// appendChecksum appends the leading 25 bits of the domain-separated digest over the body.
func appendChecksum(body []byte) []byte {
	digest := sha256.New()
	digest.Write([]byte(checksumDomain))
	digest.Write(body)

	leading := binary.BigEndian.Uint32(digest.Sum(nil)[:4])

	for index := range checksumLength {
		body = append(body, alphabet[leading>>(32-symbolBits*(index+1))&symbolMask])
	}

	return body
}
