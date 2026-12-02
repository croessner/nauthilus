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

package runtime

import (
	"context"
	"testing"
	"time"

	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
)

const (
	provenanceNativeASNFact = "plugin.geoip.asn"
	provenanceNativeUAFact  = "plugin.geoip.user_agent_family"
	provenanceLuaASNFact    = "lua.provenance.asn"
)

// TestTargetCatalogFactProvenanceExposesDeclaredProvenance proves native and Lua declarations reach the compiled
// catalog accessor that generation-time host features use to admit only server-observed facts.
func TestTargetCatalogFactProvenanceExposesDeclaredProvenance(t *testing.T) {
	record, policySets := completionBuiltinAuthRuntimeRecord(t)
	record.Schema = completionContributionSchema(t, provenanceExtendedBuiltinContribution(t), "authn/authenticate/v1")

	catalog, err := NewTargetCatalog([]TargetCatalogRecord{record}, policySets)
	if err != nil {
		t.Fatalf("NewTargetCatalog() error = %v", err)
	}

	unknownTarget, err := decision.NewTarget(policy.AuthnNamespace, "list_accounts")
	if err != nil {
		t.Fatalf("decision.NewTarget() error = %v", err)
	}

	tests := []struct {
		target   decision.Target
		name     string
		id       string
		want     registry.FactProvenance
		declared bool
	}{
		{name: "native server observed", target: record.Target, id: provenanceNativeASNFact, want: registry.FactProvenanceServerObserved, declared: true},
		{name: "native request derived", target: record.Target, id: provenanceNativeUAFact, want: registry.FactProvenanceRequestDerived, declared: true},
		{name: "lua server observed", target: record.Target, id: provenanceLuaASNFact, want: registry.FactProvenanceServerObserved, declared: true},
		{name: "builtin unspecified", target: record.Target, id: policy.AuthnFactUserAgent, want: registry.FactProvenanceUnspecified, declared: true},
		{name: "undeclared fact", target: record.Target, id: "plugin.geoip.unknown", want: registry.FactProvenanceUnspecified},
		{name: "inactive target", target: unknownTarget, id: provenanceNativeASNFact, want: registry.FactProvenanceUnspecified},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			got, declared := catalog.FactProvenance(testCase.target, testCase.id)
			if got != testCase.want || declared != testCase.declared {
				t.Fatalf("FactProvenance(%s) = (%q, %t), want (%q, %t)", testCase.id, got, declared, testCase.want, testCase.declared)
			}
		})
	}

	var empty *TargetCatalog
	if got, declared := empty.FactProvenance(record.Target, provenanceNativeASNFact); declared || got != registry.FactProvenanceUnspecified {
		t.Fatalf("nil catalog FactProvenance() = (%q, %t), want unspecified and undeclared", got, declared)
	}
}

// provenanceExtendedBuiltinContribution adds one native capability and one Lua registry declaration to builtin authn.
func provenanceExtendedBuiltinContribution(t *testing.T) registry.DefinitionContribution {
	t.Helper()

	builtin, err := registry.NewBuiltinTargetContributor(runtimeNilAcceptance{"owner": "runtime"}).Contribute(context.Background())
	if err != nil {
		t.Fatalf("Contribute() error = %v", err)
	}

	extended, err := registry.ExtendBuiltinAuthnSchemas(builtin, provenanceNativeExtension(t))
	if err != nil {
		t.Fatalf("ExtendBuiltinAuthnSchemas() error = %v", err)
	}

	declaration, err := registry.NewAuthnLuaFactDeclaration(registry.AuthnLuaFactDeclarationInput{
		ID: provenanceLuaASNFact, Stage: string(policy.StagePreAuth),
		Actions:  []string{string(policy.OperationAuthenticate)},
		Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindString,
		Provenance: registry.FactProvenanceServerObserved,
	})
	if err != nil {
		t.Fatalf("NewAuthnLuaFactDeclaration() error = %v", err)
	}

	extended, err = registry.ExtendBuiltinAuthnSchemasWithLuaFacts(extended, []registry.AuthnLuaFactDeclaration{declaration})
	if err != nil {
		t.Fatalf("ExtendBuiltinAuthnSchemasWithLuaFacts() error = %v", err)
	}

	return extended
}

// provenanceNativeExtension selects a native capability the way a configured plugin fact provider is bound.
func provenanceNativeExtension(t *testing.T) registry.DefinitionContribution {
	t.Helper()

	authenticate, err := decision.NewTarget(policy.AuthnNamespace, "authenticate")
	if err != nil {
		t.Fatalf("decision.NewTarget() error = %v", err)
	}

	capability, err := registry.NewNativeFactProviderCapability(registry.NativeFactProviderCapabilityInput{
		Targets: []decision.Target{authenticate},
		Outputs: []registry.NativeFactOutputCapabilityInput{
			{
				Name: "asn", Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindInteger,
				Provenance: registry.FactProvenanceServerObserved,
			},
			{
				Name: "user_agent_family", Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindString,
				Provenance: registry.FactProvenanceRequestDerived, MaxLength: 64,
			},
		},
		ModuleName: "geoip", Namespace: policy.AuthnNamespace, ComponentName: "environment",
		MaximumTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewNativeFactProviderCapability() error = %v", err)
	}

	selected, err := capability.Select(registry.NativeFactProviderSelectionInput{
		Targets:       []decision.Target{authenticate},
		ProducedFacts: []string{provenanceNativeASNFact, provenanceNativeUAFact},
		Failure:       registry.ProviderFailureIndeterminate,
		Timeout:       time.Second,
	})
	if err != nil {
		t.Fatalf("Select() error = %v", err)
	}

	ownership, err := registry.NewNamespaceOwnership("plugin.geoip", []string{policy.AuthnNamespace})
	if err != nil {
		t.Fatalf("NewNamespaceOwnership() error = %v", err)
	}

	extension, err := registry.NewExtensionDefinitionContribution(registry.ExtensionDefinitionContributionInput{
		Ownership: ownership, Providers: []registry.ExtensionProviderDefinition{selected},
	})
	if err != nil {
		t.Fatalf("NewExtensionDefinitionContribution() error = %v", err)
	}

	return extension
}
