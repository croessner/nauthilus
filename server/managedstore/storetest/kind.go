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

package storetest

import (
	"encoding/json"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// ItemKind is the resource kind of the keys that Key returns, for tests that put a synchronizer over a store.
// It accepts every resource and yields its JSON text.
type ItemKind struct{}

var _ managedstore.Kind = ItemKind{}

// Path places the kind where Key puts its records.
func (ItemKind) Path() string { return testKind }

// SchemaVersion makes the kind understand one version.
func (ItemKind) SchemaVersion() int { return 1 }

// Decode returns the JSON text of the resource.
func (ItemKind) Decode(_ managedstore.Key, _ int, resource json.RawMessage) (any, error) {
	return string(resource), nil
}

// Item returns the value of a record of the kind whose resource is the given text.
func Item(text string) []byte {
	resource, _ := json.Marshal(text)

	return append(append([]byte(`{"schema_version":1,"resource":`), resource...), '}')
}
