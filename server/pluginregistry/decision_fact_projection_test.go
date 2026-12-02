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

package pluginregistry

import (
	"errors"
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	policyregistry "github.com/croessner/nauthilus/v4/server/policy/registry"
)

const invalidTestPluginProvenance pluginapi.FactProvenance = "client_observed"

// TestProjectFactProvenanceMapsTheClosedVocabulary pins the public-to-internal provenance mapping.
func TestProjectFactProvenanceMapsTheClosedVocabulary(t *testing.T) {
	tests := map[pluginapi.FactProvenance]policyregistry.FactProvenance{
		pluginapi.FactProvenanceUnspecified:    policyregistry.FactProvenanceUnspecified,
		pluginapi.FactProvenanceServerObserved: policyregistry.FactProvenanceServerObserved,
		pluginapi.FactProvenanceRequestDerived: policyregistry.FactProvenanceRequestDerived,
	}

	for public, want := range tests {
		got, err := ProjectFactProvenance(public)
		if err != nil || got != want {
			t.Fatalf("ProjectFactProvenance(%q) = (%q, %v), want %q", public, got, err, want)
		}
	}

	if _, err := ProjectFactProvenance(invalidTestPluginProvenance); !errors.Is(err, policyregistry.ErrInvalidFactProvenance) {
		t.Fatalf("ProjectFactProvenance(invalid) error = %v, want ErrInvalidFactProvenance", err)
	}
}

// TestNativeDecisionFactOutputsKeepDescriptorProvenance proves both native projections carry the descriptor value.
func TestNativeDecisionFactOutputsKeepDescriptorProvenance(t *testing.T) {
	descriptors := []pluginapi.DecisionFactOutputDescriptor{{
		Name: "asn", Category: pluginapi.DecisionFactCategoryEnvironment, Kind: pluginapi.DecisionValueKindInteger,
		Provenance: pluginapi.FactProvenanceServerObserved,
	}}

	capabilities, err := ProjectDecisionFactOutputCapabilities(descriptors)
	if err != nil || len(capabilities) != 1 || capabilities[0].Provenance != policyregistry.FactProvenanceServerObserved {
		t.Fatalf("ProjectDecisionFactOutputCapabilities() = (%#v, %v), want server_observed", capabilities, err)
	}

	outputs, err := nativeDecisionFactOutputs("geoip", descriptors)
	if err != nil || len(outputs) != 1 || outputs[0].ID() != "plugin.geoip.asn" ||
		outputs[0].Provenance() != policyregistry.FactProvenanceServerObserved {
		t.Fatalf("nativeDecisionFactOutputs() = (%#v, %v), want server_observed plugin.geoip.asn", outputs, err)
	}

	descriptors[0].Provenance = invalidTestPluginProvenance
	if _, err = ProjectDecisionFactOutputCapabilities(descriptors); !errors.Is(err, policyregistry.ErrInvalidFactProvenance) {
		t.Fatalf("ProjectDecisionFactOutputCapabilities(invalid) error = %v, want ErrInvalidFactProvenance", err)
	}

	if _, err = nativeDecisionFactOutputs("geoip", descriptors); !errors.Is(err, policyregistry.ErrInvalidFactProvenance) {
		t.Fatalf("nativeDecisionFactOutputs(invalid) error = %v, want ErrInvalidFactProvenance", err)
	}
}

// TestConvertPolicyAttributeKeepsProvenance covers native environment source attribute registration.
func TestConvertPolicyAttributeKeepsProvenance(t *testing.T) {
	attribute := validPluginPolicyAttribute()
	attribute.Provenance = pluginapi.FactProvenanceRequestDerived

	converted, err := convertPolicyAttribute(attribute)
	if err != nil || converted.Provenance != policyregistry.FactProvenanceRequestDerived {
		t.Fatalf("convertPolicyAttribute() = (%#v, %v), want request_derived", converted, err)
	}

	attribute.Provenance = invalidTestPluginProvenance
	if _, err = convertPolicyAttribute(attribute); !errors.Is(err, ErrInvalidPolicyAttribute) ||
		!errors.Is(err, policyregistry.ErrInvalidFactProvenance) {
		t.Fatalf("convertPolicyAttribute(invalid) error = %v, want ErrInvalidPolicyAttribute and ErrInvalidFactProvenance", err)
	}
}
