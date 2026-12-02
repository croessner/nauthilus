// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package configinput

import (
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// TestNamedConditionsShareTheSchedulerGuardValidation proves named conditions fail the load on bad facts or sets,
// reject record quantifiers, and admit plugin, Lua, and backend facts.
func TestNamedConditionsShareTheSchedulerGuardValidation(t *testing.T) {
	tests := []struct {
		name       string
		conditions string
		want       string
	}{
		{
			name: "plugin, Lua, and backend facts with typed sets",
			conditions: `
        usable:
          all:
            - {attribute: backend.account.ok, is: true}
            - {attribute: lua.geo.country, in: "@string.dach"}
            - {attribute: plugin.geoip.asn, in: "@integer.residential_isps"}
            - not: {attribute: lua.geo.country, exists: false}`,
		},
		{
			name:       "unknown fact",
			conditions: `{missing: {attribute: input.unknown, is: true}}`,
			want:       "named condition mail/missing: fact input.unknown is absent from the selected schema",
		},
		{
			name:       "integer set on string fact",
			conditions: `{wrong_kind: {attribute: lua.geo.country, in: "@integer.residential_isps"}}`,
			want:       "fact lua.geo.country has kind string, guard requires integer",
		},
		{
			name:       "string set on integer fact",
			conditions: `{wrong_kind: {attribute: plugin.geoip.asn, not_in: "@string.dach"}}`,
			want:       "fact plugin.geoip.asn has kind integer, guard requires string",
		},
		{
			name:       "missing integer set",
			conditions: `{missing_set: {attribute: plugin.geoip.asn, in: "@integer.missing"}}`,
			want:       "condition-set reference @integer.missing is unavailable",
		},
		{
			name: "record quantifier",
			conditions: `
        records_only:
          records:
            attribute: input.records
            quantifier: any
            where: {field: name, is: x}`,
			want: "records_only: must declare an exact source path, namespace, local name, and a condition without record quantifiers",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requireCompileOutcome(t, compilePolicyFixture(t, conditionMaterialFixture(test.conditions, `{always: true}`)), test.want)
		})
	}
}

// TestPrepareNamedConditionsExposesNameAndFactIDs keeps the host build-time lookup small and exact.
func TestPrepareNamedConditionsExposesNameAndFactIDs(t *testing.T) {
	document, err := policyconfig.Decode("yaml", strings.NewReader(conditionMaterialFixture(`
        usable:
          any:
            - {attribute: plugin.geoip.asn, in: "@integer.residential_isps"}
            - all:
                - {attribute: backend.account.ok, is: true}
                - not: {attribute: lua.geo.country, exists: true}`, `{always: true}`)))
	if err != nil {
		t.Fatalf("policyconfig.Decode() error = %v", err)
	}

	conditions, err := PrepareNamedConditions(document.Policy)
	if err != nil {
		t.Fatalf("PrepareNamedConditions() error = %v", err)
	}

	condition, found := conditions[policyruntime.NamedConditionKey("mail", "usable")]
	if !found || condition.Name() != "usable" || condition.Namespace() != "mail" {
		t.Fatalf("named condition = %#v/%t, want mail/usable", condition, found)
	}

	want := []string{"backend.account.ok", "lua.geo.country", "plugin.geoip.asn"}
	if got := condition.FactIDs(); !slices.Equal(got, want) {
		t.Fatalf("FactIDs() = %v, want %v", got, want)
	}

	if _, found = conditions[policyruntime.NamedConditionKey("mail", "unknown")]; found {
		t.Fatal("unknown named condition resolved")
	}
}

// TestNamedConditionConfigRejectsNonCanonicalNames keeps the reference vocabulary of hosts exact.
func TestNamedConditionConfigRejectsNonCanonicalNames(t *testing.T) {
	configured := policyconfig.PolicyConfig{Namespaces: map[string]policyconfig.NamespaceConfig{
		"mail": {Conditions: map[string]policyconfig.ConditionConfig{"Not-Canonical": {Always: new(true)}}},
	}}

	_, err := PrepareNamedConditions(configured)
	if err == nil || !strings.Contains(err.Error(), "policy.namespaces.mail.conditions.Not-Canonical") {
		t.Fatalf("PrepareNamedConditions() error = %v, want non-canonical name rejection", err)
	}
}
