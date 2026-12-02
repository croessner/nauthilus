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

package registry

import (
	"context"
	"errors"
	"testing"
	"time"

	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
)

const invalidTestFactProvenance FactProvenance = "client_observed"

// TestFactProvenanceVocabularyIsClosed pins the accepted declaration values.
func TestFactProvenanceVocabularyIsClosed(t *testing.T) {
	tests := []struct {
		provenance FactProvenance
		valid      bool
	}{
		{provenance: FactProvenanceUnspecified, valid: true},
		{provenance: FactProvenanceServerObserved, valid: true},
		{provenance: FactProvenanceRequestDerived, valid: true},
		{provenance: invalidTestFactProvenance, valid: false},
		{provenance: "Server_Observed", valid: false},
	}

	for _, testCase := range tests {
		if got := testCase.provenance.IsValid(); got != testCase.valid {
			t.Fatalf("FactProvenance(%q).IsValid() = %t, want %t", testCase.provenance, got, testCase.valid)
		}
	}
}

// TestFactDeclarationsRejectUnknownProvenance proves every declaration constructor fails the load on unknown values.
func TestFactDeclarationsRejectUnknownProvenance(t *testing.T) {
	tests := []struct {
		declare func() error
		name    string
	}{
		{name: "fact schema", declare: func() error {
			_, err := NewFactSchema(FactSchemaInput{
				ID: "plugin.geoip.asn", AllowedSources: []decision.FactSource{decision.FactSourcePlugin},
				Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindInteger,
				Provenance: invalidTestFactProvenance,
			})

			return err
		}},
		{name: "provider output", declare: func() error {
			_, err := NewProviderFactOutput(ProviderFactOutputInput{
				ID: "plugin.geoip.asn", Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindInteger,
				Provenance: invalidTestFactProvenance,
			})

			return err
		}},
		{name: "native capability", declare: func() error {
			_, err := NewNativeFactProviderCapability(provenanceNativeCapabilityInput(invalidTestFactProvenance))

			return err
		}},
		{name: "policy attribute", declare: func() error {
			return NewAttributeRegistry().Register(provenancePolicyAttribute(invalidTestFactProvenance))
		}},
		{name: "lua registry declaration", declare: func() error {
			_, err := NewAuthnLuaFactDeclaration(provenanceLuaDeclarationInput(invalidTestFactProvenance))

			return err
		}},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			if err := testCase.declare(); !errors.Is(err, ErrInvalidFactProvenance) {
				t.Fatalf("declaration error = %v, want ErrInvalidFactProvenance", err)
			}
		})
	}
}

// TestNativeCapabilityProvenanceReachesAuthnSchema follows the production native fact provider projection.
func TestNativeCapabilityProvenanceReachesAuthnSchema(t *testing.T) {
	capability, err := NewNativeFactProviderCapability(provenanceNativeCapabilityInput(FactProvenanceServerObserved))
	if err != nil {
		t.Fatalf("NewNativeFactProviderCapability() error = %v", err)
	}

	selected, err := capability.Select(NativeFactProviderSelectionInput{
		Targets:       []decision.Target{mustExtensionTarget(t, policy.AuthnNamespace, builtinActionAuthenticate)},
		ProducedFacts: []string{"plugin.geoip.asn", "plugin.geoip.user_agent_family"},
		Failure:       ProviderFailureIndeterminate,
		Timeout:       time.Second,
	})
	if err != nil {
		t.Fatalf("Select() error = %v", err)
	}

	extension, err := NewExtensionDefinitionContribution(ExtensionDefinitionContributionInput{
		Ownership: mustOwnership(t, "plugin.geoip", policy.AuthnNamespace),
		Providers: []ExtensionProviderDefinition{selected},
	})
	if err != nil {
		t.Fatalf("NewExtensionDefinitionContribution() error = %v", err)
	}

	extended, err := ExtendBuiltinAuthnSchemas(mustBuiltinAuthnContribution(t), extension)
	if err != nil {
		t.Fatalf("ExtendBuiltinAuthnSchemas() error = %v", err)
	}

	schema := findBuiltinAuthnSchema(t, extended, builtinActionAuthenticate)
	assertFactSchemaProvenance(t, schema, "plugin.geoip.asn", FactProvenanceServerObserved)
	assertFactSchemaProvenance(t, schema, "plugin.geoip.user_agent_family", FactProvenanceRequestDerived)
}

// TestLuaFactDeclarationProvenanceReachesAuthnSchema proves registry-script declarations carry the same property.
func TestLuaFactDeclarationProvenanceReachesAuthnSchema(t *testing.T) {
	input := provenanceLuaDeclarationInput(FactProvenanceServerObserved)
	input.Details = map[string]DetailDefinition{"status_message": {
		Type: AttributeTypeString, Sensitivity: DetailSensitivityPublic, Purpose: DetailPurposeResponseMessage,
	}}

	declaration, err := NewAuthnLuaFactDeclaration(input)
	if err != nil {
		t.Fatalf("NewAuthnLuaFactDeclaration() error = %v", err)
	}

	if declaration.Provenance() != FactProvenanceServerObserved || declaration.Clone().Provenance() != FactProvenanceServerObserved {
		t.Fatalf("declaration provenance = %q, want server_observed", declaration.Provenance())
	}

	extended, err := ExtendBuiltinAuthnSchemasWithLuaFacts(mustBuiltinAuthnContribution(t), []AuthnLuaFactDeclaration{declaration})
	if err != nil {
		t.Fatalf("ExtendBuiltinAuthnSchemasWithLuaFacts() error = %v", err)
	}

	schema := findBuiltinAuthnSchema(t, extended, builtinActionAuthenticate)
	assertFactSchemaProvenance(t, schema, input.ID, FactProvenanceServerObserved)
	assertFactSchemaProvenance(t, schema, policy.AuthnResponseDetailFactID(input.ID, "status_message"), FactProvenanceUnspecified)
}

// TestPolicyAttributeProvenanceReachesAuthnSchema covers native and Lua environment source attributes.
func TestPolicyAttributeProvenanceReachesAuthnSchema(t *testing.T) {
	attribute := provenancePolicyAttribute(FactProvenanceServerObserved)

	contribution, err := NewBuiltinTargetContributorWithAuthnPolicy(
		map[string]AttributeDefinition{attribute.ID: attribute},
	).Contribute(context.Background())
	if err != nil {
		t.Fatalf("Contribute() error = %v", err)
	}

	schema := findBuiltinAuthnSchema(t, contribution, builtinActionAuthenticate)
	assertFactSchemaProvenance(t, schema, attribute.ID, FactProvenanceServerObserved)
	assertFactSchemaProvenance(t, schema, policy.AuthnFactUserAgent, FactProvenanceUnspecified)
}

// TestExtensionFactProvenanceIsPartOfTheSchemaShape rejects two declarations that disagree only on provenance.
func TestExtensionFactProvenanceIsPartOfTheSchemaShape(t *testing.T) {
	left := mustFactSchemaWithProvenance(t, FactProvenanceServerObserved)
	right := mustFactSchemaWithProvenance(t, FactProvenanceRequestDerived)

	if sameFactSchemaShape(left, right) {
		t.Fatal("sameFactSchemaShape() ignored a provenance difference")
	}

	if !sameFactSchemaShape(left, left.clone()) {
		t.Fatal("sameFactSchemaShape() rejected an identical declaration")
	}
}

// provenanceNativeCapabilityInput declares one IP-derived and one client-influenced native output.
func provenanceNativeCapabilityInput(asnProvenance FactProvenance) NativeFactProviderCapabilityInput {
	authenticate, _ := decision.NewTarget(policy.AuthnNamespace, builtinActionAuthenticate)

	return NativeFactProviderCapabilityInput{
		Targets: []decision.Target{authenticate},
		Outputs: []NativeFactOutputCapabilityInput{
			{
				Name: "asn", Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindInteger,
				Provenance: asnProvenance,
			},
			{
				Name: "user_agent_family", Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindString,
				Provenance: FactProvenanceRequestDerived, MaxLength: 64,
			},
		},
		ModuleName: "geoip", Namespace: policy.AuthnNamespace, ComponentName: "environment",
		MaximumTimeout: time.Second,
	}
}

// provenancePolicyAttribute declares one native environment source attribute.
func provenancePolicyAttribute(provenance FactProvenance) AttributeDefinition {
	return AttributeDefinition{
		ID: "plugin.envsource.asn", Stage: policy.StagePreAuth,
		Operations: []policy.Operation{policy.OperationAuthenticate},
		Category:   AttributeCategoryEnvironment, Type: AttributeTypeNumber, Source: SourcePlugin,
		Provenance: provenance,
	}
}

// provenanceLuaDeclarationInput declares one registry-script fact for authenticate.
func provenanceLuaDeclarationInput(provenance FactProvenance) AuthnLuaFactDeclarationInput {
	return AuthnLuaFactDeclarationInput{
		ID: "lua.provenance.asn", Stage: string(policy.StagePreAuth),
		Actions:  []string{string(policy.OperationAuthenticate)},
		Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindString,
		Provenance: provenance,
	}
}

// mustFactSchemaWithProvenance constructs one plugin fact that differs only by provenance.
func mustFactSchemaWithProvenance(t *testing.T, provenance FactProvenance) FactSchema {
	t.Helper()

	fact, err := NewFactSchema(FactSchemaInput{
		ID: "plugin.geoip.asn", AllowedSources: []decision.FactSource{decision.FactSourcePlugin},
		Category: decision.FactCategoryEnvironment, Kind: decision.ValueKindInteger, Provenance: provenance,
	})
	if err != nil {
		t.Fatalf("NewFactSchema() error = %v", err)
	}

	return fact
}

// assertFactSchemaProvenance verifies one declared schema fact and its provenance.
func assertFactSchemaProvenance(t *testing.T, schema SchemaDefinition, id string, want FactProvenance) {
	t.Helper()

	fact, found := findFactSchema(schema.Facts(), id)
	if !found {
		t.Fatalf("schema %s does not declare %s", schema.Identity().String(), id)
	}

	if fact.Provenance() != want {
		t.Fatalf("fact %s provenance = %q, want %q", id, fact.Provenance(), want)
	}
}
