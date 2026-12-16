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
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// itemKind is a resource kind for tests: an item with a mandatory name.
//
// storetest.ItemKind is the same idea for tests outside this package; it cannot be used here, because storetest
// imports this package.
type itemKind struct{}

// item is the value the test kind decodes.
type item struct {
	Name string `json:"name"`
}

// Path places the test kind below "test/items".
func (itemKind) Path() string { return "test/items" }

// SchemaVersion makes the test kind understand two versions.
func (itemKind) SchemaVersion() int { return 2 }

// Decode reads an item and requires its name.
func (itemKind) Decode(_ Key, _ int, resource json.RawMessage) (any, error) {
	var value item

	if err := json.Unmarshal(resource, &value); err != nil {
		return nil, err
	}

	if value.Name == "" {
		return nil, errors.New("name is required " + strings.Repeat("x", 2*maxReasonLength))
	}

	return value, nil
}

// TestOneRuleDecidesWhichRecordsAreValid pins the rule every read path applies to a record.
func TestOneRuleDecidesWhichRecordsAreValid(t *testing.T) {
	kinds, err := NewKinds(itemKind{})
	if err != nil {
		t.Fatalf("NewKinds() error = %v", err)
	}

	const location = "tenants/default/test/items/one"

	tests := []struct {
		name       string
		location   string
		value      string
		wantReason string
		wantName   string
	}{
		{name: "valid record", location: location, value: `{"schema_version":1,"resource":{"name":"One"}}`, wantName: "One"},
		{name: "newest known schema version", location: location, value: `{"schema_version":2,"resource":{"name":"One"}}`, wantName: "One"},
		{name: "additive envelope field", location: location, value: `{"schema_version":1,"resource":{"name":"One"},"later":true}`, wantName: "One"},
		{name: "newer schema version", location: location, value: `{"schema_version":3,"resource":{"name":"One"}}`, wantReason: "schema version 3 is newer than 2"},
		{name: "no schema version", location: location, value: `{"resource":{"name":"One"}}`, wantReason: "no schema version"},
		{name: "not JSON", location: location, value: `name: One`, wantReason: "no valid JSON"},
		{name: "unknown field twice", location: location, value: `{"schema_version":1,"later":1,"later":2,"resource":{"name":"One"}}`, wantReason: "a field occurs twice"},
		{name: "trailing data", location: location, value: `{"schema_version":1,"resource":{"name":"One"}} x`, wantReason: "data follows the record"},
		{name: "second object", location: location, value: `{"schema_version":1,"resource":{"name":"One"}}{}`, wantReason: "data follows the record"},
		{name: "no object", location: location, value: `[1]`, wantReason: "no JSON object"},
		{name: "schema version twice", location: location, value: `{"schema_version":9,"schema_version":1,"resource":{"name":"One"}}`, wantReason: `"schema_version" occurs twice`},
		{name: "resource twice", location: location, value: `{"schema_version":1,"resource":{},"resource":{"name":"One"}}`, wantReason: `"resource" occurs twice`},
		{name: "name in another case", location: location, value: `{"Schema_Version":1,"resource":{"name":"One"}}`, wantReason: "no schema version"},
		{name: "schema version as text", location: location, value: `{"schema_version":"1","resource":{"name":"One"}}`, wantReason: "schema_version is no whole number"},
		{name: "schema version as fraction", location: location, value: `{"schema_version":1.5,"resource":{"name":"One"}}`, wantReason: "schema_version is no whole number"},
		{name: "no resource", location: location, value: `{"schema_version":1}`, wantReason: "no resource"},
		{name: "null resource", location: location, value: `{"schema_version":1,"resource":null}`, wantReason: "no resource"},
		{name: "rejected by the kind", location: location, value: `{"schema_version":1,"resource":{}}`, wantReason: "name is required"},
		{name: "unknown kind", location: "tenants/default/other/one", value: `{"schema_version":1,"resource":{}}`, wantReason: reasonUnknownKind},
		{name: "no record key", location: "tenants/default/stray", value: `{}`, wantReason: "invalid managed resource key"},
		{name: "oversized value", location: location, value: strings.Repeat(" ", MaxValueBytes+1), wantReason: "exceeds the limit"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value, reason := kinds.evaluate(NewRecord(test.location, []byte(test.value), 7))

			if test.wantReason == "" {
				if got, ok := value.(item); reason != "" || !ok || got.Name != test.wantName {
					t.Fatalf("evaluate() = %#v, %q, want the item %q", value, reason, test.wantName)
				}

				return
			}

			if value != nil || !strings.Contains(reason, test.wantReason) || len(reason) > maxReasonLength {
				t.Fatalf("evaluate() = %#v, %q, want a bounded reason with %q", value, reason, test.wantReason)
			}
		})
	}
}

// TestEnvelopeReasonsRepeatNothingOfTheRecord verifies that the reason for a refused envelope carries no text of
// the record: reasons reach the log and the status, and a record may hold a secret at any place.
func TestEnvelopeReasonsRepeatNothingOfTheRecord(t *testing.T) {
	const marker = "ZQXW"

	kinds, err := NewKinds(itemKind{})
	if err != nil {
		t.Fatalf("NewKinds() error = %v", err)
	}

	for name, value := range map[string]string{
		"unknown field twice":    `{"schema_version":1,"resource":{"name":"One"},"` + marker + `":1,"` + marker + `":2}`,
		"broken after a field":   `{"schema_version":1 ` + marker + `}`,
		"text for the version":   `{"schema_version":"` + marker + `","resource":{"name":"One"}}`,
		"broken in the resource": `{"schema_version":1,"resource":{"name":` + marker + `}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, reason := kinds.evaluate(NewRecord(itemKey("one").Location(), []byte(value), 7))
			if reason == "" || strings.ContainsAny(reason, marker) {
				t.Fatalf("evaluate() reason = %q, want a reason without any text of the record", reason)
			}
		})
	}
}

// TestBoundedTextKeepsCharactersWhole verifies that cutting untrusted text never leaves half a character.
func TestBoundedTextKeepsCharactersWhole(t *testing.T) {
	for text, want := range map[string]string{"short": "short", "abcdefgh": "abcdef", "abcde\u00e9gh": "abcde", "abcd\u20acgh": "abcd"} {
		if got := boundedText(text, 6); got != want || !utf8.ValidString(got) {
			t.Fatalf("boundedText(%q, 6) = %q, want %q", text, got, want)
		}
	}
}

// TestKindsRefuseAmbiguousRegistrations verifies that a kind path names exactly one kind.
func TestKindsRefuseAmbiguousRegistrations(t *testing.T) {
	if _, err := NewKinds(itemKind{}, itemKind{}); err == nil {
		t.Fatal("NewKinds() accepted one path twice")
	}
}
