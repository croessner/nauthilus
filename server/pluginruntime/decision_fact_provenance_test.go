// Copyright (C) 2026 Christian Roessner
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

package pluginruntime

import (
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
)

// TestNativeFactOutputMatchesRequiresFrozenProvenance rejects a runtime descriptor whose provenance claim differs from
// the one captured in the generation catalog.
func TestNativeFactOutputMatchesRequiresFrozenProvenance(t *testing.T) {
	configured, err := registry.NewProviderFactOutput(registry.ProviderFactOutputInput{
		ID: "plugin.geoip.asn", Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindInteger,
		Provenance: registry.FactProvenanceServerObserved,
	})
	if err != nil {
		t.Fatal(err)
	}

	declared := pluginapi.DecisionFactOutputDescriptor{
		Name: "asn", Category: pluginapi.DecisionFactCategoryEnvironment, Kind: pluginapi.DecisionValueKindInteger,
		Provenance: pluginapi.FactProvenanceServerObserved,
	}

	if !nativeFactOutputMatches(configured, declared) {
		t.Fatal("matching provenance was rejected")
	}

	for _, provenance := range []pluginapi.FactProvenance{
		pluginapi.FactProvenanceUnspecified, pluginapi.FactProvenanceRequestDerived, "client_observed",
	} {
		changed := declared
		changed.Provenance = provenance

		if nativeFactOutputMatches(configured, changed) {
			t.Fatalf("provenance %q matched the frozen server_observed capability", provenance)
		}
	}
}
