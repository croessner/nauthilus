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

package policyprovider_test

import (
	"errors"
	"testing"

	"github.com/croessner/nauthilus/v4/server/lualib/policyprovider"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
)

// TestLuaFactOutputProvenanceMatchesNativeDescriptors proves Lua fact capabilities carry the native provenance
// property into the host provider definition and reject unknown values.
func TestLuaFactOutputProvenanceMatchesNativeDescriptors(t *testing.T) {
	adapter, err := policyprovider.NewDefinitionAdapter(mustNamespaceOwnership(t, "lua.risk", []string{"mail"}), "risk")
	if err != nil {
		t.Fatalf("NewDefinitionAdapter() error = %v", err)
	}

	descriptor := validFactProviderDescriptor()
	descriptor.Outputs[0].Provenance = registry.FactProvenanceServerObserved

	contribution, err := adapter.Adapt([]policyprovider.FactProviderDescriptor{descriptor}, nil)
	if err != nil {
		t.Fatalf("Adapt() error = %v", err)
	}

	outputs := contribution.Providers()[0].Outputs()
	if len(outputs) != 1 || outputs[0].Provenance() != registry.FactProvenanceServerObserved {
		t.Fatalf("adapted outputs = %#v, want one server_observed output", outputs)
	}

	descriptor.Outputs[0].Provenance = "client_observed"
	if err = descriptor.Validate(); !errors.Is(err, policyprovider.ErrInvalidDescriptor) {
		t.Fatalf("Validate(unknown provenance) error = %v, want ErrInvalidDescriptor", err)
	}

	if _, err = adapter.Adapt([]policyprovider.FactProviderDescriptor{descriptor}, nil); err == nil {
		t.Fatal("Adapt(unknown provenance) error = nil")
	}
}
