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

package managedstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

const (
	// maxReasonLength bounds what a rejected record contributes to logs and status; store content is not trusted.
	maxReasonLength = 200

	envelopeFieldResource      = "resource"
	envelopeFieldSchemaVersion = "schema_version"
	jsonNull                   = "null"

	reasonUnknownKind = "no resource kind is registered for this location"
)

// Kind is one sort of managed resource. It owns the validation of its records, which needs nothing but the
// record and the immutable file configuration, so that every instance reaches the same verdict.
type Kind interface {
	// Path is the kind segment of a record key, such as "oidc/clients".
	Path() string

	// SchemaVersion is the newest schema version of the kind that this instance understands.
	SchemaVersion() int

	// Decode validates the resource of one record and returns the value the index keeps for it. The text of its
	// error becomes the reason that the log and the status report for a refused record, so it names fields and
	// rules and never repeats a value of the resource, which may be a secret.
	Decode(key Key, schemaVersion int, resource json.RawMessage) (any, error)
}

// Envelope is the stored form of every record: the schema version of its kind and the resource itself.
// Additive fields do not raise the schema version.
type Envelope struct {
	Resource      json.RawMessage `json:"resource"`
	SchemaVersion int             `json:"schema_version"`
}

// Kinds is the set of resource kinds an instance knows. It is filled while the process is wired and read-only
// afterwards.
type Kinds struct {
	byPath map[string]Kind
}

// NewKinds returns the set of the given kinds. Two kinds with one path are a programming error.
func NewKinds(kinds ...Kind) (*Kinds, error) {
	set := &Kinds{byPath: make(map[string]Kind, len(kinds))}

	for _, kind := range kinds {
		path := kind.Path()
		if !kindPattern.MatchString(path) {
			return nil, fmt.Errorf("%w: kind %q", ErrInvalidKey, path)
		}

		if _, duplicate := set.byPath[path]; duplicate {
			return nil, fmt.Errorf("managed resource kind %q is registered twice", path)
		}

		set.byPath[path] = kind
	}

	return set, nil
}

// evaluate applies the one rule for records to a record that a repository read: it returns the value of a
// valid record, or the reason why the record must not be in the index. Every read path uses it, so that two
// instances never answer differently for the same record.
func (k *Kinds) evaluate(record Record) (any, string) {
	if record.KeyError != "" {
		return nil, boundedReason(record.KeyError)
	}

	kind, known := k.byPath[record.Key.Kind]
	if !known {
		return nil, reasonUnknownKind
	}

	if len(record.Value) > MaxValueBytes {
		return nil, fmt.Sprintf("value of %d bytes exceeds the limit of %d", len(record.Value), MaxValueBytes)
	}

	envelope, err := OpenEnvelope(record.Value, kind.SchemaVersion())
	if err != nil {
		return nil, boundedReason(err.Error())
	}

	value, err := kind.Decode(record.Key, envelope.SchemaVersion, envelope.Resource)
	if err != nil {
		return nil, boundedReason(err.Error())
	}

	return value, ""
}

// ErrNewerSchema reports a record whose schema version is newer than the newest an instance understands. Such a
// record belongs to a newer version of the server: an older one neither serves it nor writes over it.
var ErrNewerSchema = errors.New("newer schema version")

// OpenEnvelope reads the envelope of a stored value the way the index does: strictly, with a schema version and
// a resource, and with a schema version no newer than newest. A newer one is ErrNewerSchema. Every writer reads a
// record through it, so that the index and a write agree on which records an instance may touch.
func OpenEnvelope(value []byte, newest int) (Envelope, error) {
	envelope, err := decodeEnvelope(value)

	switch {
	case err != nil:
		return envelope, fmt.Errorf("malformed record: %w", err)
	case envelope.SchemaVersion < 1:
		return envelope, errors.New("record carries no schema version")
	case len(envelope.Resource) == 0 || string(envelope.Resource) == jsonNull:
		return envelope, errors.New("record carries no resource")
	case envelope.SchemaVersion > newest:
		return envelope, newerSchemaError{version: envelope.SchemaVersion, newest: newest}
	}

	return envelope, nil
}

// newerSchemaError is ErrNewerSchema with the versions it compared.
type newerSchemaError struct {
	version int
	newest  int
}

// Error names both versions.
func (e newerSchemaError) Error() string {
	return fmt.Sprintf("schema version %d is newer than %d, the newest this instance understands", e.version, e.newest)
}

// Is makes the error match ErrNewerSchema.
func (e newerSchemaError) Is(target error) bool {
	return target == ErrNewerSchema
}

// decodeEnvelope reads the envelope of a record strictly: names match exactly, none occurs twice, and nothing
// follows the object. A lenient reader would let the last of two schema versions win and match names without
// regard to case, so that two readers of one record could disagree. Names the envelope does not know are
// passed over.
func decodeEnvelope(value []byte) (Envelope, error) {
	var envelope Envelope

	decoder := json.NewDecoder(bytes.NewReader(value))

	if token, err := decoder.Token(); err != nil {
		return envelope, invalidJSON(decoder)
	} else if token != json.Delim('{') {
		return envelope, errors.New("the record is no JSON object")
	}

	seen := map[string]struct{}{}

	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return envelope, invalidJSON(decoder)
		}

		name, _ := token.(string)
		if _, twice := seen[name]; twice {
			return envelope, duplicateField(name)
		}

		seen[name] = struct{}{}

		if err = decodeEnvelopeField(decoder, name, &envelope); err != nil {
			return envelope, err
		}
	}

	if _, err := decoder.Token(); err != nil {
		return envelope, invalidJSON(decoder)
	}

	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return envelope, errors.New("data follows the record")
	}

	return envelope, nil
}

// invalidJSON reports where a record stopped being JSON. The error of the decoder is not passed on, because it
// repeats characters of the record.
func invalidJSON(decoder *json.Decoder) error {
	return fmt.Errorf("the record is no valid JSON near byte %d", decoder.InputOffset())
}

// duplicateField reports a field that occurs twice. Only a field of the envelope is named: any other name is
// text of the record.
func duplicateField(name string) error {
	if name == envelopeFieldSchemaVersion || name == envelopeFieldResource {
		return fmt.Errorf("field %q occurs twice", name)
	}

	return errors.New("a field occurs twice")
}

// decodeEnvelopeField reads the value of one envelope field into its place and passes over any other field.
// Its errors repeat nothing of the record.
func decodeEnvelopeField(decoder *json.Decoder, name string, envelope *Envelope) error {
	var passedOver json.RawMessage

	switch name {
	case envelopeFieldSchemaVersion:
		var syntax *json.SyntaxError

		if err := decoder.Decode(&envelope.SchemaVersion); errors.As(err, &syntax) {
			return invalidJSON(decoder)
		} else if err != nil {
			return errors.New(envelopeFieldSchemaVersion + " is no whole number")
		}

		return nil
	case envelopeFieldResource:
		if err := decoder.Decode(&envelope.Resource); err != nil {
			return invalidJSON(decoder)
		}

		return nil
	}

	if err := decoder.Decode(&passedOver); err != nil {
		return invalidJSON(decoder)
	}

	return nil
}

// boundedReason cuts a reason that store content may have shaped to a bounded length.
func boundedReason(reason string) string {
	return boundedText(reason, maxReasonLength)
}

// boundedText cuts text to a number of bytes without splitting a character.
func boundedText(text string, limit int) string {
	if len(text) <= limit {
		return text
	}

	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}

	return text[:limit]
}
