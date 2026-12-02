// Copyright (C) 2026 Christian Roessner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package main

import (
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/pluginregistry"
)

// TestDecisionBindingDeclaresServerObservedProvenanceForHostClientAddress proves the geoip outputs, including asn,
// are declared server_observed only when the lookup is keyed by the host-resolved client address.
func TestDecisionBindingDeclaresServerObservedProvenanceForHostClientAddress(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  pluginapi.FactProvenance
	}{
		{name: "host client address", input: geoIPServerObservedInputFact, want: pluginapi.FactProvenanceServerObserved},
		{name: "other input fact", input: decisionInputClientIP, want: pluginapi.FactProvenanceUnspecified},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			descriptor := testProvenanceDecisionDescriptor(t, testCase.input)
			if len(descriptor.Outputs) != len(geoIPDecisionOutputSpecifications()) {
				t.Fatalf("outputs = %d, want the full scalar vocabulary", len(descriptor.Outputs))
			}

			for _, output := range descriptor.Outputs {
				if output.Provenance != testCase.want {
					t.Fatalf("output %s provenance = %q, want %q", output.Name, output.Provenance, testCase.want)
				}
			}

			asn, found := testDecisionOutput(descriptor, factASN)
			if !found || asn.Kind != pluginapi.DecisionValueKindInteger || asn.Provenance != testCase.want {
				t.Fatalf("asn output = %#v (found %t), want integer with provenance %q", asn, found, testCase.want)
			}

			if err := pluginapi.ValidateDecisionFactProviderDescriptor(descriptor); err != nil {
				t.Fatalf("ValidateDecisionFactProviderDescriptor() error = %v", err)
			}
		})
	}
}

// TestDecisionRecordBindingMakesNoProvenanceClaim keeps correlated record collections out of affinity keys.
func TestDecisionRecordBindingMakesNoProvenanceClaim(t *testing.T) {
	module, _ := testGeoIPObservationExample(t)

	config, err := decodeModuleConfig(pluginregistry.NewConfigView(module.Config))
	if err != nil {
		t.Fatal(err)
	}

	records := 0

	for _, binding := range config.DecisionBindings {
		if binding.input.Records == nil {
			continue
		}

		records++

		for _, output := range binding.descriptor.Outputs {
			if output.Provenance != pluginapi.FactProvenanceUnspecified {
				t.Fatalf("record output %s provenance = %q, want unspecified", output.Name, output.Provenance)
			}
		}
	}

	if records == 0 {
		t.Fatal("observation example declares no record binding")
	}
}

// testProvenanceDecisionDescriptor compiles one authn scalar binding through the production configuration parser.
func testProvenanceDecisionDescriptor(t *testing.T, input string) pluginapi.DecisionFactProviderDescriptor {
	t.Helper()

	config, err := decodeModuleConfig(pluginregistry.NewConfigView(map[string]any{
		"database_path": testDatabasePath(t, "geoip.json"),
		"decision_bindings": []any{map[string]any{
			"component": componentSource, "targets": []string{"authn/authenticate"},
			"input":         map[string]any{"fact": input, "category": "environment"},
			"output_schema": geoIPFactsSchema,
		}},
	}))
	if err != nil {
		t.Fatal(err)
	}

	return geoIPDecisionFactProvider{binding: config.DecisionBindings[0]}.Descriptor()
}

// testDecisionOutput resolves one declared local output by name.
func testDecisionOutput(
	descriptor pluginapi.DecisionFactProviderDescriptor,
	name string,
) (pluginapi.DecisionFactOutputDescriptor, bool) {
	for _, output := range descriptor.Outputs {
		if output.Name == name {
			return output, true
		}
	}

	return pluginapi.DecisionFactOutputDescriptor{}, false
}
