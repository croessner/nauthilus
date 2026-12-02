// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package configinput

import (
	"fmt"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// typedConditionSetFixture builds one mail target whose single rule applies an authored leaf condition.
func typedConditionSetFixture(condition string) string {
	return conditionMaterialFixture("{}", condition)
}

// conditionMaterialFixture builds one mail target with typed sets, named conditions, and one rule condition.
func conditionMaterialFixture(namedConditions string, ruleCondition string) string {
	return fmt.Sprintf(`policy:
  namespaces:
    mail:
      conditions: %s
      condition_sets:
        integers:
          residential_isps: [3320, 4294967295]
        strings:
          dach: [DE, AT, CH]
      schema_contributions:
        static:
          submit:
            versions:
              v1:
                facts:
                  - attribute: input.asn
                    category: environment
                    type: integer
                    allowed_sources: [caller]
                  - attribute: input.country
                    category: environment
                    type: string
                    allowed_sources: [caller]
                  - attribute: plugin.geoip.asn
                    category: environment
                    type: integer
                    allowed_sources: [plugin]
                  - attribute: lua.geo.country
                    category: environment
                    type: string
                    allowed_sources: [lua]
                  - attribute: backend.account.ok
                    category: environment
                    type: boolean
                    allowed_sources: [backend]
      domain_plans:
        default:
          checkpoints:
            final_decision: {providers: []}
      policy_sets:
        default:
          rules:
            - name: typed_reference
              checkpoint: final_decision
              if: %s
              then: {decision: permit}
  targets:
    - namespace: mail
      action: submit
      schema: mail/submit/v1
      domain_plan: mail/default
      default_policy: mail/default
      no_match: deny
      timeouts: {evaluation: 2s, provider_default: 500ms}
      plans:
        final_decision: {policy_sets: [mail/default]}
`, namedConditions, ruleCondition)
}

// TestTypedConditionSetReferencesCompileOnlyForTheirFactKind proves a wrong-kind reference fails the load.
func TestTypedConditionSetReferencesCompileOnlyForTheirFactKind(t *testing.T) {
	tests := []struct {
		name      string
		condition string
		want      string
	}{
		{name: "integer set on integer fact", condition: `{attribute: input.asn, in: "@integer.residential_isps"}`},
		{name: "integer set under not_in", condition: `{attribute: input.asn, not_in: "@integer.residential_isps"}`},
		{name: "string set on string fact", condition: `{attribute: input.country, in: "@string.dach"}`},
		{
			name:      "integer set on string fact",
			condition: `{attribute: input.country, in: "@integer.residential_isps"}`,
			want:      "rule typed_reference fact input.country",
		},
		{
			name:      "string set on integer fact",
			condition: `{attribute: input.asn, in: "@string.dach"}`,
			want:      "rule typed_reference fact input.asn",
		},
		{
			name:      "missing integer set",
			condition: `{attribute: input.asn, in: "@integer.missing"}`,
			want:      "condition-set reference @integer.missing is unavailable",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requireCompileOutcome(t, compilePolicyFixture(t, typedConditionSetFixture(test.condition)), test.want)
		})
	}
}

// requireCompileOutcome asserts success for an empty want or an error containing want otherwise.
func requireCompileOutcome(t *testing.T, err error, want string) {
	t.Helper()

	if want == "" {
		if err != nil {
			t.Fatalf("Compile() error = %v", err)
		}

		return
	}

	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Compile() error = %v, want %q", err, want)
	}
}

// TestMembershipReferenceKindSharesOneTypedPrefixTable keeps the registry and config compiler aligned.
func TestMembershipReferenceKindSharesOneTypedPrefixTable(t *testing.T) {
	tests := []struct {
		reference string
		kind      decision.ValueKind
		found     bool
	}{
		{reference: "@string.dach", kind: decision.ValueKindString, found: true},
		{reference: "@integer.residential_isps", kind: decision.ValueKindInteger, found: true},
		{reference: "@network.trusted"},
		{reference: "plain"},
	}

	for _, test := range tests {
		kind, found := registry.MembershipReferenceKind(test.reference)
		if kind != test.kind || found != test.found {
			t.Fatalf("MembershipReferenceKind(%q) = %s/%t, want %s/%t", test.reference, kind, found, test.kind, test.found)
		}
	}
}

// TestRegistryRejectsMembershipReferenceOfAnotherKind protects non-config expression authors.
func TestRegistryRejectsMembershipReferenceOfAnotherKind(t *testing.T) {
	_, err := registry.NewPolicyExpression(registry.PolicyExpressionInput{
		Kind: registry.ExpressionKindAttribute, FactID: "input.country", FactKind: decision.ValueKindString,
		Operator: registry.ExpressionOperatorIn, Reference: "@integer.residential_isps",
	})
	if err == nil {
		t.Fatal("NewPolicyExpression() error = nil, want incompatible reference kind")
	}
}

// TestIntegerConditionSetRoundTripsUnsignedASN proves the 32-bit ASN range survives decode and compilation.
func TestIntegerConditionSetRoundTripsUnsignedASN(t *testing.T) {
	document, err := policyconfig.Decode("yaml", strings.NewReader(typedConditionSetFixture(`{always: true}`)))
	if err != nil {
		t.Fatalf("policyconfig.Decode() error = %v", err)
	}

	sets, _, err := PrepareConditionMaterial(document.Policy)
	if err != nil {
		t.Fatalf("PrepareConditionMaterial() error = %v", err)
	}

	values := sets[policyruntime.ConditionMaterialKey("mail", "@integer.residential_isps")]
	if len(values) != 2 {
		t.Fatalf("integer set = %#v, want two members", values)
	}

	for index, want := range []int64{3320, 4294967295} {
		got, ok := values[index].Integer()
		if !ok || got != want {
			t.Fatalf("integer set[%d] = %d/%t, want %d", index, got, ok, want)
		}
	}
}

// TestIntegerConditionSetRejectsEmptyAndDuplicateMembers keeps typed sets explicit.
func TestIntegerConditionSetRejectsEmptyAndDuplicateMembers(t *testing.T) {
	tests := map[string]map[string][]int64{
		"must not be empty":           {"residential_isps": {}},
		"duplicates an earlier value": {"residential_isps": {3320, 3320}},
	}

	for want, integers := range tests {
		t.Run(want, func(t *testing.T) {
			configured := policyconfig.PolicyConfig{Namespaces: map[string]policyconfig.NamespaceConfig{
				"mail": {ConditionSets: policyconfig.ConditionSetsConfig{Integers: integers}},
			}}

			_, _, err := PrepareConditionMaterial(configured)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("PrepareConditionMaterial() error = %v, want %q", err, want)
			}
		})
	}
}
