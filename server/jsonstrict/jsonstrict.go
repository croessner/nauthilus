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

// Package jsonstrict holds JSON checks for untrusted request bodies that the standard decoder does not perform.
// Duplicate object member names are accepted by encoding/json (last one wins) but may be read differently by
// another parser in the same request path; refusing them closes that parser differential.
package jsonstrict

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"
)

// maxDepth bounds the nesting the duplicate check walks; deeper bodies count as having duplicates.
const maxDepth = 64

// HasDuplicateNames reports whether any JSON object in body, at any depth, repeats a member name. Malformed JSON is
// reported as false; the caller's decoder rejects it.
func HasDuplicateNames(body []byte) bool {
	return newScanner(body, exactName).hasDuplicate()
}

// HasDuplicateNamesFold reports the same for a body that is decoded into Go structs. That decoder matches a member
// name to a field without regard to case, so names that differ only in case are one name to it, and the last one
// wins there as well. Use it only where no object of the body is a map whose keys may differ in case.
func HasDuplicateNamesFold(body []byte) bool {
	return newScanner(body, foldedName).hasDuplicate()
}

// exactName keeps a member name as it is written.
func exactName(name string) string {
	return name
}

// foldedName returns one spelling for all names the struct decoder takes for the same. The decoder compares
// names with strings.EqualFold, which treats two runes as one when they share an orbit of unicode.SimpleFold, so
// every rune is replaced by the smallest member of its orbit.
func foldedName(name string) string {
	return strings.Map(smallestFold, name)
}

// smallestFold returns the smallest rune of the fold orbit of r.
func smallestFold(r rune) rune {
	smallest := r

	for other := unicode.SimpleFold(r); other != r; other = unicode.SimpleFold(other) {
		smallest = min(smallest, other)
	}

	return smallest
}

// scanner walks one JSON text and compares the member names of each object in the spelling its rule gives them.
type scanner struct {
	decoder *json.Decoder
	spell   func(name string) string
}

// newScanner returns a scanner over body.
func newScanner(body []byte, spell func(name string) string) *scanner {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()

	return &scanner{decoder: decoder, spell: spell}
}

// hasDuplicate walks the text and reports whether an object repeats a name.
func (s *scanner) hasDuplicate() bool {
	duplicate, _ := s.value(0)

	return duplicate
}

// value walks one JSON value; it returns whether a duplicate was found and whether the walk stayed well-formed.
func (s *scanner) value(depth int) (bool, bool) {
	if depth > maxDepth {
		return true, false
	}

	token, err := s.decoder.Token()
	if err != nil {
		return false, false
	}

	switch token {
	case json.Delim('{'):
		return s.object(depth)
	case json.Delim('['):
		return s.array(depth)
	default:
		return false, true
	}
}

// object walks the members of one object after its opening delimiter.
func (s *scanner) object(depth int) (bool, bool) {
	seen := make(map[string]struct{})

	for s.decoder.More() {
		nameToken, err := s.decoder.Token()
		if err != nil {
			return false, false
		}

		name, ok := nameToken.(string)
		if !ok {
			return false, false
		}

		name = s.spell(name)
		if _, exists := seen[name]; exists {
			return true, true
		}

		seen[name] = struct{}{}

		if duplicate, wellFormed := s.value(depth + 1); duplicate || !wellFormed {
			return duplicate, wellFormed
		}
	}

	_, err := s.decoder.Token()

	return false, err == nil
}

// array walks the elements of one array after its opening delimiter.
func (s *scanner) array(depth int) (bool, bool) {
	for s.decoder.More() {
		if duplicate, wellFormed := s.value(depth + 1); duplicate || !wellFormed {
			return duplicate, wellFormed
		}
	}

	_, err := s.decoder.Token()

	return false, err == nil
}
