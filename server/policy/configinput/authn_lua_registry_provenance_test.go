// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package configinput

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	lua "github.com/croessner/gopher-lua-jit"
	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
)

const authnLuaProvenanceFact = "lua.contract.asn"

// TestPrepareConfiguredAuthnLuaFactsCarriesProvenance proves register_attribute provenance reaches the compiled catalog.
func TestPrepareConfiguredAuthnLuaFactsCarriesProvenance(t *testing.T) {
	configured, artifacts := authnLuaProvenanceCandidate(t, `"server_observed"`)

	declarations, err := PrepareConfiguredAuthnLuaFacts(t.Context(), configured, artifacts)
	if err != nil {
		t.Fatalf("PrepareConfiguredAuthnLuaFacts() error = %v", err)
	}

	if len(declarations) != 1 || declarations[0].Provenance() != registry.FactProvenanceServerObserved {
		t.Fatalf("declarations = %#v, want one server_observed declaration", declarations)
	}

	prepared, err := PreparePolicy(t.Context(), 1, configured)
	if err != nil {
		t.Fatalf("PreparePolicy() error = %v", err)
	}

	catalog, _, err := prepared.CompileCandidate(t.Context(), &nativeGenerationAcceptor{}, nil, declarations)
	if err != nil {
		t.Fatalf("CompileCandidate() error = %v", err)
	}

	target, err := decision.NewTarget(policy.AuthnNamespace, string(policy.OperationAuthenticate))
	if err != nil {
		t.Fatalf("NewTarget() error = %v", err)
	}

	if got, declared := catalog.FactProvenance(target, authnLuaProvenanceFact); !declared ||
		got != registry.FactProvenanceServerObserved {
		t.Fatalf("FactProvenance(%s) = (%q, %t), want server_observed", authnLuaProvenanceFact, got, declared)
	}
}

// TestPrepareConfiguredAuthnLuaFactsRejectsUnknownProvenance proves an invalid claim fails the candidate load.
func TestPrepareConfiguredAuthnLuaFactsRejectsUnknownProvenance(t *testing.T) {
	for name, value := range map[string]string{"unknown value": `"client_observed"`, "non-string": `true`} {
		t.Run(name, func(t *testing.T) {
			configured, artifacts := authnLuaProvenanceCandidate(t, value)

			if _, err := PrepareConfiguredAuthnLuaFacts(t.Context(), configured, artifacts); err == nil {
				t.Fatalf("PrepareConfiguredAuthnLuaFacts(provenance = %s) error = nil", value)
			}
		})
	}
}

// TestParseAuthnLuaFactProvenanceRejectsNonStrings keeps a mistyped claim from silently becoming unspecified.
func TestParseAuthnLuaFactProvenanceRejectsNonStrings(t *testing.T) {
	if got, err := parseAuthnLuaFactProvenance(lua.LNil); err != nil || got != registry.FactProvenanceUnspecified {
		t.Fatalf("parseAuthnLuaFactProvenance(nil) = (%q, %v), want unspecified", got, err)
	}

	if _, err := parseAuthnLuaFactProvenance(lua.LBool(true)); !errors.Is(err, registry.ErrInvalidFactProvenance) {
		t.Fatalf("parseAuthnLuaFactProvenance(true) error = %v, want ErrInvalidFactProvenance", err)
	}
}

// authnLuaProvenanceCandidate writes one registry script whose declaration carries the given Lua provenance literal.
func authnLuaProvenanceCandidate(t *testing.T, provenance string) (policyconfig.PolicyConfig, LuaArtifactReader) {
	t.Helper()

	scriptPath := filepath.Join(t.TempDir(), "registry.lua")

	script := `
nauthilus_policy.register_attribute({
    id = "` + authnLuaProvenanceFact + `",
    stage = "pre_auth",
    category = "environment",
    type = "string",
    provenance = ` + provenance + `,
})
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	configured := policyconfig.PolicyConfig{
		Namespaces: map[string]policyconfig.NamespaceConfig{
			policy.AuthnNamespace: {
				SchemaContributions: policyconfig.SchemaContributionsConfig{
					Lua: policyconfig.LuaSchemaContributionsConfig{RegistryScripts: []string{scriptPath}},
				},
			},
		},
	}

	return configured, capturePolicyLuaTestArtifacts(t, configured)
}
