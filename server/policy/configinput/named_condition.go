// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package configinput

import (
	"fmt"

	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// PrepareNamedConditions compiles namespace-owned named conditions for one generation, keyed by
// policyruntime.NamedConditionKey. They share the scheduler-guard normalization, so record quantifiers are rejected.
func PrepareNamedConditions(
	configured policyconfig.PolicyConfig,
) (map[string]registry.NamedConditionDefinition, error) {
	document, err := validatedConditionDocument(configured)
	if err != nil {
		return nil, err
	}

	result := make(map[string]registry.NamedConditionDefinition)

	for _, namespace := range sortedKeys(document.Policy.Namespaces) {
		conditions := document.Policy.Namespaces[namespace].Conditions
		basePath := "policy.namespaces." + namespace + ".conditions"

		for _, name := range sortedKeys(conditions) {
			condition, conditionErr := newNamedCondition(basePath+"."+name, namespace, name, conditions[name])
			if conditionErr != nil {
				return nil, conditionErr
			}

			result[policyruntime.NamedConditionKey(namespace, name)] = condition
		}
	}

	return result, nil
}

// newNamedCondition normalizes one authored condition into its immutable registry definition.
func newNamedCondition(
	path string,
	namespace string,
	name string,
	configured policyconfig.ConditionConfig,
) (registry.NamedConditionDefinition, error) {
	expression, err := normalizeHostCondition(path, namespace, configured)
	if err != nil {
		return registry.NamedConditionDefinition{}, err
	}

	// The registry validation error already carries the source path.
	return registry.NewNamedConditionDefinition(registry.NamedConditionDefinitionInput{
		Path: path, Namespace: namespace, Name: name, Expression: expression,
	})
}

// validateCompiledNamedConditions checks every named condition against the fact schema of its namespace targets.
// Unlike host scheduler guards, named conditions may read plugin, Lua, and backend facts: the host evaluating
// them proves separately that those facts exist at its call site.
func validateCompiledNamedConditions(
	catalog *policyruntime.TargetCatalog,
	conditions map[string]registry.NamedConditionDefinition,
	conditionSets map[string][]decision.Value,
	timeWindows map[string]policyruntime.CompiledTimeWindow,
) error {
	if len(conditions) == 0 {
		return nil
	}

	schemas := newNamespaceFactSchemas(catalog)

	for _, key := range sortedKeys(conditions) {
		condition := conditions[key]

		schema, err := schemas.forCondition(condition)
		if err != nil {
			return fmt.Errorf("named condition %s/%s: %w", condition.Namespace(), condition.Name(), err)
		}

		if err = validateCandidateExpression(
			condition.Namespace(), condition.Expression(), schema, conditionSets, timeWindows,
		); err != nil {
			return fmt.Errorf("named condition %s/%s: %w", condition.Namespace(), condition.Name(), err)
		}
	}

	return nil
}

// namespaceFactSchemas is the union of target fact schemas per namespace, with facts whose kind differs between
// targets marked as conflicting.
type namespaceFactSchemas struct {
	facts     map[string]map[string]registry.FactSchema
	conflicts map[string]map[string]struct{}
}

// newNamespaceFactSchemas indexes every compiled target schema by its namespace.
func newNamespaceFactSchemas(catalog *policyruntime.TargetCatalog) namespaceFactSchemas {
	result := namespaceFactSchemas{
		facts:     make(map[string]map[string]registry.FactSchema),
		conflicts: make(map[string]map[string]struct{}),
	}

	for _, target := range catalog.Targets() {
		namespace := target.Target().Namespace()
		if result.facts[namespace] == nil {
			result.facts[namespace] = make(map[string]registry.FactSchema)
			result.conflicts[namespace] = make(map[string]struct{})
		}

		for _, fact := range target.Schema().Facts() {
			existing, exists := result.facts[namespace][fact.ID()]
			if exists && existing.Kind() != fact.Kind() {
				result.conflicts[namespace][fact.ID()] = struct{}{}

				continue
			}

			result.facts[namespace][fact.ID()] = fact
		}
	}

	return result
}

// forCondition returns the namespace schema after rejecting facts with conflicting kinds across targets.
func (s namespaceFactSchemas) forCondition(
	condition registry.NamedConditionDefinition,
) (map[string]registry.FactSchema, error) {
	for _, factID := range condition.FactIDs() {
		if _, conflicting := s.conflicts[condition.Namespace()][factID]; conflicting {
			return nil, fmt.Errorf("fact %s has conflicting kinds across namespace targets", factID)
		}
	}

	return s.facts[condition.Namespace()], nil
}
