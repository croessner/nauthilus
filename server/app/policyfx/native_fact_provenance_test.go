// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package policyfx

import (
	"fmt"
	"strings"
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
)

// TestProductionNativeFactProvenanceReachesGenerationCatalog proves a GeoIP-shaped descriptor declaring asn
// server_observed keeps that claim through plugin loading, native capability capture, binding, and catalog
// compilation of the active generation.
func TestProductionNativeFactProvenanceReachesGenerationCatalog(t *testing.T) {
	provider := &grpcPeerGeoIPProvider{
		inputFact: policy.AuthnFactRequestClientIP,
		extraOutputs: []pluginapi.DecisionFactOutputDescriptor{{
			Name: "asn", Category: pluginapi.DecisionFactCategoryEnvironment, Kind: pluginapi.DecisionValueKindInteger,
			Provenance: pluginapi.FactProvenanceServerObserved,
		}},
	}
	fixture := strings.Replace(
		fmt.Sprintf(grpcPeerClientIPFixture, grpcPeerExemptGuard),
		"produced_facts: [plugin.geoip.lookup_state]",
		"produced_facts: [plugin.geoip.lookup_state, plugin.geoip.asn]",
		1,
	)

	configured, state := nativeGenerationCandidateFromFixture(t, fixture, "geoip", grpcPeerGeoIPOpener{provider: provider})
	runtime := newNativeAuthGenerationRuntime(t, configured, state)

	active := runtime.store.Active()
	if active == nil {
		t.Fatal("no active generation")
	}

	for _, action := range []policy.Operation{policy.OperationAuthenticate, policy.OperationLookupIdentity} {
		target, err := decision.NewTarget(policy.AuthnNamespace, string(action))
		if err != nil {
			t.Fatalf("NewTarget() error = %v", err)
		}

		got, declared := active.TargetCatalog().FactProvenance(target, "plugin.geoip.asn")
		if !declared || got != registry.FactProvenanceServerObserved {
			t.Fatalf("%s FactProvenance(plugin.geoip.asn) = (%q, %t), want server_observed", action, got, declared)
		}

		got, declared = active.TargetCatalog().FactProvenance(target, "plugin.geoip.lookup_state")
		if !declared || got != registry.FactProvenanceUnspecified {
			t.Fatalf("%s FactProvenance(plugin.geoip.lookup_state) = (%q, %t), want unspecified", action, got, declared)
		}
	}
}
