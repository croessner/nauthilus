// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package configinput

import (
	"context"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
)

const staticProvenanceFact = "lua.reputation.base_score"

// TestStaticSchemaProvenanceReachesCatalogAndLuaProvider proves one static fact declaration carries its provenance
// into the compiled catalog, the Lua provider capability, and the generated Lua fact descriptor.
func TestStaticSchemaProvenanceReachesCatalogAndLuaProvider(t *testing.T) {
	source := strings.Replace(genericLuaProviderFixture,
		"- attribute: "+staticProvenanceFact+"\n",
		"- attribute: "+staticProvenanceFact+"\n                    provenance: server_observed\n", 1)

	input, err := Normalize(context.Background(), decodePolicy(t, source))
	requireNoError(t, err)

	base, _ := findProviderAndEffectOptional(input, "delivery/lua.reputation.base", "")

	outputs := base.Outputs()
	if len(outputs) != 1 || outputs[0].Provenance() != registry.FactProvenanceServerObserved {
		t.Fatalf("base outputs = %#v, want one server_observed output", outputs)
	}

	descriptor, err := configuredFactDescriptor("delivery", "base", "reputation", base)
	requireNoError(t, err)

	if len(descriptor.Outputs) != 1 || descriptor.Outputs[0].Provenance != registry.FactProvenanceServerObserved {
		t.Fatalf("Lua fact descriptor outputs = %#v, want server_observed", descriptor.Outputs)
	}

	projected, err := LuaProviderOutputs(input.Policy, "delivery", "base")
	requireNoError(t, err)

	if len(projected) != 1 || projected[0].Provenance != registry.FactProvenanceServerObserved {
		t.Fatalf("LuaProviderOutputs() = %#v, want server_observed", projected)
	}

	catalog, err := input.Compile(context.Background(), testAcceptanceCapability{})
	requireNoError(t, err)

	target, err := decision.NewTarget("delivery", "sign-message-instance")
	requireNoError(t, err)

	if got, declared := catalog.FactProvenance(target, staticProvenanceFact); !declared ||
		got != registry.FactProvenanceServerObserved {
		t.Fatalf("FactProvenance(%s) = (%q, %t), want server_observed", staticProvenanceFact, got, declared)
	}
}

// TestStaticSchemaProvenanceRejectsUnknownValue proves an unknown static provenance fails normalization.
func TestStaticSchemaProvenanceRejectsUnknownValue(t *testing.T) {
	source := strings.Replace(genericLuaProviderFixture,
		"- attribute: "+staticProvenanceFact+"\n",
		"- attribute: "+staticProvenanceFact+"\n                    provenance: client_observed\n", 1)

	if _, err := Normalize(context.Background(), decodePolicy(t, source)); err == nil ||
		!strings.Contains(err.Error(), "provenance") {
		t.Fatalf("Normalize() error = %v, want provenance failure", err)
	}
}
