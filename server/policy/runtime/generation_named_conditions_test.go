// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package runtime_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/policy/configinput"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// namedConditionBindingFixture extends the condition-material fixture with one integer-backed named condition.
var namedConditionBindingFixture = strings.NewReplacer(
	"      condition_sets:\n",
	"      conditions:\n        submission_port: {attribute: input.port, in: \"@integer.submission_ports\"}\n"+
		"      condition_sets:\n        integers:\n          submission_ports: [587]\n",
	"                  - {attribute: input.protocol,",
	"                  - {attribute: input.port, category: environment, type: integer, allowed_sources: [caller]}\n"+
		"                  - {attribute: input.protocol,",
).Replace(conditionMaterialBindingFixture)

// TestBindingSetExposesNamedConditionsForHostBuildChecks proves the build-time lookup and reference validation.
func TestBindingSetExposesNamedConditionsForHostBuildChecks(t *testing.T) {
	document, err := policyconfig.Decode("yaml", strings.NewReader(namedConditionBindingFixture))
	if err != nil {
		t.Fatalf("policyconfig.Decode() error = %v", err)
	}

	input, err := configinput.Normalize(t.Context(), document)
	if err != nil {
		t.Fatalf("configinput.Normalize() error = %v", err)
	}

	catalog, err := input.Compile(t.Context(), &conditionMaterialAcceptor{})
	if err != nil {
		t.Fatalf("UnifiedPolicyInput.Compile() error = %v", err)
	}

	sets, windows, err := configinput.PrepareConditionMaterial(input.Policy)
	if err != nil {
		t.Fatalf("PrepareConditionMaterial() error = %v", err)
	}

	conditions, err := configinput.PrepareNamedConditions(input.Policy)
	if err != nil {
		t.Fatalf("PrepareNamedConditions() error = %v", err)
	}

	complete := newNamedConditionBindingSet(t, policyruntime.BindingSetInput{
		ConditionSets: sets, TimeWindows: windows, NamedConditions: conditions,
	})
	if err = complete.ValidateCatalog(catalog); err != nil {
		t.Fatalf("complete BindingSet.ValidateCatalog() error = %v", err)
	}

	condition, found := complete.NamedCondition("mail", "submission_port")
	if !found || !slices.Equal(condition.FactIDs(), []string{"input.port"}) {
		t.Fatalf("NamedCondition(submission_port) = %v/%t, want input.port", condition.FactIDs(), found)
	}

	if _, found = complete.NamedCondition("mail", "missing"); found {
		t.Fatal("NamedCondition(missing) resolved")
	}

	delete(sets, policyruntime.ConditionMaterialKey("mail", "@integer.submission_ports"))

	candidate := newNamedConditionBindingSet(t, policyruntime.BindingSetInput{
		ConditionSets: sets, TimeWindows: windows, NamedConditions: conditions,
	})
	if err = candidate.ValidateCatalog(catalog); !errors.Is(err, policyruntime.ErrInvalidGenerationBinding) {
		t.Fatalf("BindingSet.ValidateCatalog() error = %v, want ErrInvalidGenerationBinding", err)
	}
}

// TestBindingSetRejectsMisplacedNamedCondition keeps the lookup key bound to the condition identity.
func TestBindingSetRejectsMisplacedNamedCondition(t *testing.T) {
	expression, err := registry.NewPolicyExpression(registry.PolicyExpressionInput{Kind: registry.ExpressionKindAlways})
	if err != nil {
		t.Fatalf("NewPolicyExpression() error = %v", err)
	}

	condition, err := registry.NewNamedConditionDefinition(registry.NamedConditionDefinitionInput{
		Path: "policy.namespaces.mail.conditions.always", Namespace: "mail", Name: "always", Expression: expression,
	})
	if err != nil {
		t.Fatalf("NewNamedConditionDefinition() error = %v", err)
	}

	syncEffects, postActions := core.AuthnStandardEffectBindings()

	_, err = policyruntime.NewBindingSet(policyruntime.BindingSetInput{
		NamedConditions:      map[string]registry.NamedConditionDefinition{policyruntime.NamedConditionKey("mail", "other"): condition},
		PostActionAcceptance: &conditionMaterialAcceptor{}, SyncEffects: syncEffects, PostActions: postActions,
	})
	if !errors.Is(err, policyruntime.ErrInvalidGenerationBinding) {
		t.Fatalf("NewBindingSet() error = %v, want ErrInvalidGenerationBinding", err)
	}
}

// newNamedConditionBindingSet constructs one candidate with the standard effect owners and condition material.
func newNamedConditionBindingSet(t *testing.T, input policyruntime.BindingSetInput) *policyruntime.BindingSet {
	t.Helper()

	input.SyncEffects, input.PostActions = core.AuthnStandardEffectBindings()
	input.PostActionAcceptance = &conditionMaterialAcceptor{}

	bindings, err := policyruntime.NewBindingSet(input)
	if err != nil {
		t.Fatalf("NewBindingSet() error = %v", err)
	}

	return bindings
}
