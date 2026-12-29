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

package apppassword

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/secret"
)

// knownChecksum belongs to the fixed body of the vector test.
const knownChecksum = "dmycp"

// plain returns the characters of a generated test password.
func plain(t *testing.T, password secret.Value) string {
	t.Helper()

	var value string

	password.WithString(func(text string) { value = strings.Clone(text) })

	return value
}

// generate returns a new password and fails the test on an error.
func generate(t *testing.T) secret.Value {
	t.Helper()

	password, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	return password
}

// TestGenerateProducesRecognizedPasswords checks form and uniqueness of new passwords.
func TestGenerateProducesRecognizedPasswords(t *testing.T) {
	seen := make(map[string]bool)

	for range 200 {
		password := generate(t)
		text := plain(t, password)

		if len(text) != 29 || !strings.HasPrefix(text, "nap-") || !HasForm(password) {
			t.Fatal("generated password does not have the documented form")
		}

		if seen[text] {
			t.Fatal("generated password repeats")
		}

		seen[text] = true
	}
}

// TestHasFormKeepsKnownVector pins the checksum, because stored passwords must stay recognizable in later releases.
func TestHasFormKeepsKnownVector(t *testing.T) {
	const body = "nap-0123456789abcdefghjk"

	known := string(appendChecksum([]byte(body)))

	if known != body+knownChecksum {
		t.Fatalf("checksum changed: got %q", known[len(body):])
	}
}

// TestHasFormTreatsOtherPasswordsAsNormal covers normal passwords that share parts of the form.
func TestHasFormTreatsOtherPasswordsAsNormal(t *testing.T) {
	valid := plain(t, generate(t))

	replacement := byte('0')
	if valid[10] == replacement {
		replacement = '1'
	}

	candidates := map[string]string{
		"empty":               "",
		"prefix only":         "nap-",
		"word with prefix":    "nap-time-is-the-best-time-all",
		"too short":           valid[:len(valid)-1],
		"too long":            valid + "0",
		"trailing space":      valid[:len(valid)-1] + " ",
		"wrong checksum":      valid[:10] + string(replacement) + valid[11:],
		"upper case":          strings.ToUpper(valid),
		"upper-case prefix":   "NAP-" + valid[4:],
		"excluded characters": "nap-ilouilouilouilouilouilou0",
	}

	for name, candidate := range candidates {
		t.Run(name, func(t *testing.T) {
			if HasForm(secret.New(candidate)) {
				t.Fatal("normal password recognized as an app password")
			}
		})
	}
}

// TestRecordRoundTripMatchesOnlyItsPassword checks storage, matching and the binding to the record ID.
func TestRecordRoundTripMatchesOnlyItsPassword(t *testing.T) {
	password := generate(t)

	record, err := NewRecord(password, Draft{Name: " Phone ", Areas: []string{"mail"}, Created: time.Unix(1000, 0)})
	if err != nil {
		t.Fatal(err)
	}

	serialized, err := record.Encode()
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(serialized, plain(t, password)) {
		t.Fatal("record contains the password")
	}

	stored, err := ParseRecord(serialized)
	if err != nil {
		t.Fatal(err)
	}

	if stored.Name != "Phone" || !stored.Matches(password) || stored.Matches(generate(t)) {
		t.Fatal("stored record does not match exactly its own password")
	}

	other, err := NewRecord(password, Draft{Name: "Tablet", Areas: []string{"mail"}, Created: time.Unix(1000, 0)})
	if err != nil {
		t.Fatal(err)
	}

	stored.ID = other.ID
	if stored.Matches(password) {
		t.Fatal("hash is not bound to the record ID")
	}
}

// TestRecordExpiry checks the boundary and the unlimited case.
func TestRecordExpiry(t *testing.T) {
	now := time.Unix(5000, 0)

	for name, test := range map[string]struct {
		expires int64
		expired bool
	}{
		"never":     {expires: 0},
		"later":     {expires: 5001},
		"right now": {expires: 5000, expired: true},
		"earlier":   {expires: 4999, expired: true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := (Record{Expires: test.expires}).IsExpired(now); got != test.expired {
				t.Fatalf("expired = %t, want %t", got, test.expired)
			}
		})
	}
}

// TestParseRecordRejectsUnusableRecords makes sure that nothing half understood can grant a login.
func TestParseRecordRejectsUnusableRecords(t *testing.T) {
	id, hash := strings.Repeat("ab", 16), strings.Repeat("cd", 32)
	build := func(version, id, name, hash, areas string) string {
		return `{"v":` + version + `,"id":"` + id + `","name":"` + name + `","hash":"` + hash + `","areas":` + areas + `,"created":1,"expires":0}`
	}

	if _, err := ParseRecord(build("1", id, "Phone", hash, `["mail"]`)); err != nil {
		t.Fatalf("valid record rejected: %v", err)
	}

	for name, serialized := range map[string]string{
		"not JSON":        "phone",
		"unknown field":   strings.Replace(build("1", id, "Phone", hash, `["mail"]`), `{`, `{"only_from":"home",`, 1),
		"trailing text":   build("1", id, "Phone", hash, `["mail"]`) + "}",
		"unknown version": build("2", id, "Phone", hash, `["mail"]`),
		"short ID":        build("1", "ab", "Phone", hash, `["mail"]`),
		"upper-case hash": build("1", id, "Phone", strings.ToUpper(hash), `["mail"]`),
		"no hash":         build("1", id, "Phone", "", `["mail"]`),
		"no area":         build("1", id, "Phone", hash, `[]`),
		"no name":         build("1", id, "", hash, `["mail"]`),
		"control in name": build("1", id, `a\u0007b`, hash, `["mail"]`),
		"too long":        build("1", id, strings.Repeat("x", 5000), hash, `["mail"]`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRecord(serialized); !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("error = %v, want an invalid record", err)
			}
		})
	}
}
