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

package v1

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

// importListShape names the list of one kind of managed resource in a document. Its zero value is enough, so a
// list type carries its shape as a type parameter.
type importListShape interface {
	// listField returns the place of the list, such as identity.oidc.clients.
	listField() string
	// entryField names a field of one entry, or the entry itself for an empty field, by its place.
	entryField(index int, field string) string
	// boundFinding returns the finding of a list with more entries than an import takes.
	boundFinding() managedresource.FieldError
	// missingDetail says what a document without the list lacks.
	missingDetail() string
}

// importList is the list of a document that is read. It keeps at most one entry more than an import takes: a
// body of empty entries would otherwise grow into memory many times its size before the bound is looked at.
type importList[E any, S importListShape] struct {
	entries []E
	listed  bool
}

// UnmarshalJSON reads the list entry by entry and stops above the bound. A list that is null counts as
// missing. A value of the wrong type is reported by its place in the document.
func (l *importList[E, S]) UnmarshalJSON(raw []byte) error {
	var shape S

	// The first byte tells the type: reading a token of another type first could fail on its value, such
	// as a number too large for a float, and the error would not name the place.
	value := bytes.TrimLeft(raw, jsonSpace)

	switch {
	case bytes.Equal(value, []byte("null")):
		return nil
	case len(value) == 0 || value[0] != '[':
		return &wrongTypeError{place: shape.listField()}
	}

	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.DisallowUnknownFields()

	if _, err := decoder.Token(); err != nil {
		return err
	}

	l.listed, l.entries = true, []E{}

	for decoder.More() && len(l.entries) <= managedresource.MaxImportEntries {
		var (
			entry    E
			mismatch *json.UnmarshalTypeError
		)

		// The place is named here: the decoder of the whole document does not name the place of an error of
		// this method the same way every time.
		err := decoder.Decode(&entry)
		if errors.As(err, &mismatch) {
			return &wrongTypeError{place: shape.entryField(len(l.entries), fieldPlace(mismatch.Field))}
		}

		if err != nil {
			return err
		}

		l.entries = append(l.entries, entry)
	}

	return nil
}

// refusal returns the finding of a list the import cannot take: a document without it, which is refused
// instead of read as an empty list because an empty one removes everything when the import prunes, and a list
// above the bound. It returns nil for a list the import takes.
func (l *importList[E, S]) refusal() []managedresource.FieldError {
	var shape S

	switch {
	case !l.listed:
		return []managedresource.FieldError{{Field: shape.listField(), Detail: shape.missingDetail()}}
	case len(l.entries) > managedresource.MaxImportEntries:
		return []managedresource.FieldError{shape.boundFinding()}
	default:
		return nil
	}
}
