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
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	// RecordVersion is the only record version this release understands.
	RecordVersion = 1

	// MaxNameLength limits the name of an app password in characters.
	MaxNameLength = 64

	// maxRecordBytes bounds one serialized record read from a backend.
	maxRecordBytes = 4096

	idBytes    = 16
	hashDomain = "nauthilus app password record v1\x00"
)

var (
	// ErrInvalidRecord marks a stored or received record that this release cannot use.
	ErrInvalidRecord = errors.New("invalid app password record")

	// ErrInvalidName marks a name that is empty, too long or contains control characters.
	ErrInvalidName = errors.New("invalid app password name")
)

// Record is the stored form of one app password. It never contains the password itself.
type Record struct {
	Version int      `json:"v"`
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Hash    string   `json:"hash"`
	Areas   []string `json:"areas"`
	Created int64    `json:"created"`
	Expires int64    `json:"expires"`
}

// Draft contains the caller's choices for a new app password.
type Draft struct {
	Name    string
	Areas   []string
	Created time.Time
	Expires time.Time
}

// NewRecord binds a password to a new random record ID. A zero expiry means that the password does not expire.
func NewRecord(password secret.Value, draft Draft) (Record, error) {
	name, err := normalizeName(draft.Name)
	if err != nil {
		return Record{}, err
	}

	random := make([]byte, idBytes)
	if _, err = rand.Read(random); err != nil {
		return Record{}, fmt.Errorf("generate app password record ID: %w", err)
	}

	record := Record{
		Version: RecordVersion,
		ID:      hex.EncodeToString(random),
		Name:    name,
		Areas:   slices.Clone(draft.Areas),
		Created: draft.Created.Unix(),
	}

	if !draft.Expires.IsZero() {
		record.Expires = draft.Expires.Unix()
	}

	record.Hash = hex.EncodeToString(record.digest(password))

	return record, record.Validate()
}

// ParseRecord reads one stored record and rejects everything this release does not fully understand.
func ParseRecord(serialized string) (Record, error) {
	if len(serialized) > maxRecordBytes {
		return Record{}, fmt.Errorf("%w: too long", ErrInvalidRecord)
	}

	var record Record

	decoder := json.NewDecoder(strings.NewReader(serialized))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&record); err != nil {
		return Record{}, fmt.Errorf("%w: not a JSON record", ErrInvalidRecord)
	}

	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Record{}, fmt.Errorf("%w: text after the record", ErrInvalidRecord)
	}

	return record, record.Validate()
}

// Encode returns the stored form of the record.
func (r Record) Encode() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}

	serialized, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("encode app password record: %w", err)
	}

	if len(serialized) > maxRecordBytes {
		return "", fmt.Errorf("%w: too long", ErrInvalidRecord)
	}

	return string(serialized), nil
}

// Validate checks everything about the record that does not depend on the configuration.
func (r Record) Validate() error {
	switch {
	case r.Version != RecordVersion:
		return fmt.Errorf("%w: unknown version", ErrInvalidRecord)
	case !IsRecordID(r.ID):
		return fmt.Errorf("%w: malformed ID", ErrInvalidRecord)
	case !isLowerHex(r.Hash, sha256.Size):
		return fmt.Errorf("%w: malformed hash", ErrInvalidRecord)
	case len(r.Areas) == 0:
		return fmt.Errorf("%w: no area", ErrInvalidRecord)
	case r.Created < 0 || r.Expires < 0:
		return fmt.Errorf("%w: negative time", ErrInvalidRecord)
	}

	if name, err := normalizeName(r.Name); err != nil || name != r.Name {
		return fmt.Errorf("%w: malformed name", ErrInvalidRecord)
	}

	return nil
}

// Matches compares the password with the stored hash in constant time.
func (r Record) Matches(password secret.Value) bool {
	stored, err := hex.DecodeString(r.Hash)
	if err != nil {
		return false
	}

	return subtle.ConstantTimeCompare(stored, r.digest(password)) == 1
}

// IsExpired reports whether the password is no longer valid at the given time.
func (r Record) IsExpired(now time.Time) bool {
	return r.Expires != 0 && now.Unix() >= r.Expires
}

// digest hashes the password; the record ID acts as salt and binds the hash to this record.
func (r Record) digest(password secret.Value) []byte {
	digest := sha256.New()
	digest.Write([]byte(hashDomain))
	digest.Write([]byte(r.ID))
	digest.Write([]byte{0})

	password.WithBytes(func(value []byte) {
		digest.Write(value)
	})

	return digest.Sum(nil)
}

// IsRecordID reports whether the value has the form of a record ID.
func IsRecordID(value string) bool {
	return isLowerHex(value, idBytes)
}

// isLowerHex accepts exactly one lower-case hexadecimal spelling of the given number of bytes.
func isLowerHex(value string, size int) bool {
	decoded, err := hex.DecodeString(value)

	return err == nil && len(decoded) == size && strings.ToLower(value) == value
}

// normalizeName trims the name and rejects values that could not be shown safely in a list or a log line.
func normalizeName(name string) (string, error) {
	name = strings.TrimSpace(name)

	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxNameLength {
		return "", ErrInvalidName
	}

	if strings.ContainsFunc(name, func(symbol rune) bool { return !unicode.IsPrint(symbol) }) {
		return "", ErrInvalidName
	}

	return name, nil
}
