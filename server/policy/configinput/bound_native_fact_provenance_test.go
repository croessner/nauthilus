// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package configinput

import (
	"strings"
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// TestBoundNativeFactGenerationCarriesDescriptorProvenance proves a server_observed asn output reaches the compiled
// catalog and that a runtime descriptor with a different claim cannot bind to the captured capability.
func TestBoundNativeFactGenerationCarriesDescriptorProvenance(t *testing.T) {
	configured := decodePolicy(t, strings.Replace(boundNativeAuthnPolicyFixture,
		"            - plugin.geoip.country_iso\n",
		"            - plugin.geoip.country_iso\n            - plugin.geoip.asn\n", 1)).Policy

	preparedPolicy, err := PreparePolicy(t.Context(), 23, configured)
	if err != nil {
		t.Fatalf("PreparePolicy() error = %v", err)
	}

	captured := boundGeoIPProvenanceDescriptor(pluginapi.FactProvenanceServerObserved)
	acceptor := &nativeGenerationAcceptor{}

	preparation, err := prepareBoundNativeProvenance(t, configured, captured, captured, acceptor)
	if err != nil {
		t.Fatalf("PrepareBoundNativeFactGeneration() error = %v", err)
	}

	catalog, _, err := preparedPolicy.CompileWithExtensions(t.Context(), acceptor, preparation.Definitions)
	if err != nil {
		t.Fatalf("PreparedPolicy.CompileWithExtensions() error = %v", err)
	}

	target := mustBoundNativeAuthnTarget(t, string(policy.OperationAuthenticate))
	if got, declared := catalog.FactProvenance(target, "plugin.geoip.asn"); !declared || got != registry.FactProvenanceServerObserved {
		t.Fatalf("FactProvenance(plugin.geoip.asn) = (%q, %t), want server_observed", got, declared)
	}

	drifted := boundGeoIPProvenanceDescriptor(pluginapi.FactProvenanceUnspecified)
	if _, err = prepareBoundNativeProvenance(t, configured, captured, drifted, &nativeGenerationAcceptor{}); err == nil {
		t.Fatal("runtime descriptor with a different provenance claim was bound")
	}
}

// boundGeoIPProvenanceDescriptor adds one integer asn output with the given claim to the GeoIP-like fixture.
func boundGeoIPProvenanceDescriptor(provenance pluginapi.FactProvenance) pluginapi.DecisionFactProviderDescriptor {
	descriptor := boundGeoIPFactDescriptor()
	descriptor.Outputs = append(descriptor.Outputs, pluginapi.DecisionFactOutputDescriptor{
		Name: "asn", Category: pluginapi.DecisionFactCategoryEnvironment, Kind: pluginapi.DecisionValueKindInteger,
		Provenance: provenance,
	})

	return descriptor
}

// prepareBoundNativeProvenance captures the capability and the runtime binding from separate descriptors.
func prepareBoundNativeProvenance(
	t *testing.T,
	configured policyconfig.PolicyConfig,
	captured pluginapi.DecisionFactProviderDescriptor,
	bound pluginapi.DecisionFactProviderDescriptor,
	acceptor *nativeGenerationAcceptor,
) (policyruntime.ExtensionPreparation, error) {
	t.Helper()

	bindings, nativeModule := boundGeoIPGenerationBindings(t, bound)

	return PrepareBoundNativeFactGeneration(t.Context(), BoundNativeFactGenerationInput{
		Policy:       configured,
		Capabilities: []registry.NativeFactProviderCapability{mustBoundNativeCapability(t, "geoip", captured)},
		Bindings:     bindings, PostActionAcceptance: acceptor,
		NativeModules: []policyruntime.NativeModuleBindingInput{nativeModule},
		Resources:     []policyruntime.CandidateResource{&boundNativeCandidateResource{}},
	})
}
