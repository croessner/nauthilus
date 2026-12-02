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

package service

import (
	"fmt"
	"testing"

	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
)

const namedConditionMailFixture = `policy:
  namespaces:
    mail:
      condition_sets:
        integers:
          residential_isps: [3320, 4294967295]
      conditions:
        residential: {attribute: plugin.geoip.asn, in: "@integer.residential_isps"}
        foreign: {attribute: plugin.geoip.asn, not_in: "@integer.residential_isps"}
        fresh:
          not: {attribute: plugin.geoip.data_stale, is: true}
        usable:
          all:
            - {attribute: plugin.geoip.data_stale, is: false}
            - {attribute: plugin.geoip.asn, in: "@integer.residential_isps"}
        either:
          any:
            - {attribute: plugin.geoip.data_stale, is: false}
            - {attribute: plugin.geoip.asn, in: "@integer.residential_isps"}
      schema_contributions:
        static:
          submit:
            versions:
              v1:
                facts:
                  - attribute: plugin.geoip.asn
                    category: environment
                    type: integer
                    allowed_sources: [plugin]
                  - attribute: plugin.geoip.data_stale
                    category: environment
                    type: boolean
                    allowed_sources: [plugin]
      domain_plans:
        default:
          checkpoints:
            final_decision: {providers: []}
      policy_sets:
        default:
          rules:
            - name: always
              checkpoint: final_decision
              if: {always: true}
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
`

// namedConditionAuthnFixture builds one authn generation with a single named condition under the given name.
func namedConditionAuthnFixture(name string) string {
	return fmt.Sprintf(`policy:
  namespaces:
    authn:
      condition_sets:
        strings:
          trusted_clients: [trusted-client]
      conditions:
        %s: {attribute: caller.client_id, in: "@string.trusted_clients"}
        untrusted:
          not: {attribute: caller.client_id, in: "@string.trusted_clients"}
  targets:
    - namespace: authn
      action: authenticate
      schema: authn/authenticate/v1
`, name)
}

// namedConditionFact builds one plugin-owned fact for named-condition evaluation.
func namedConditionFact(t *testing.T, id string, input decision.ValueInput) decision.Fact {
	t.Helper()

	value, err := decision.NewValue(input)
	if err != nil {
		t.Fatalf("NewValue() error = %v", err)
	}

	provenance, err := decision.NewProvenance(decision.FactSourcePlugin, "geoip", "environment")
	if err != nil {
		t.Fatalf("NewProvenance() error = %v", err)
	}

	fact, err := decision.NewFact(id, decision.FactCategoryEnvironment, value, provenance)
	if err != nil {
		t.Fatalf("NewFact() error = %v", err)
	}

	return fact
}

// namedConditionMailFacts builds the optional ASN and stale facts; nil leaves a fact missing.
func namedConditionMailFacts(t *testing.T, asn *int64, stale *bool) decision.FactSet {
	t.Helper()

	var facts []decision.Fact

	if asn != nil {
		facts = append(facts, namedConditionFact(t, "plugin.geoip.asn", decision.ValueInput{Integer: asn}))
	}

	if stale != nil {
		facts = append(facts, namedConditionFact(t, "plugin.geoip.data_stale", decision.ValueInput{Boolean: stale}))
	}

	result, err := decision.NewFactSet(facts)
	if err != nil {
		t.Fatalf("NewFactSet() error = %v", err)
	}

	return result
}

// TestNamedConditionUsesTriStateGuardEvaluation proves only a definite true matches, also through not/all/any.
func TestNamedConditionUsesTriStateGuardEvaluation(t *testing.T) {
	runtime, _ := compileAuthnHostSchedulerRuntime(t, namedConditionMailFixture)

	residential, foreign, largest := int64(3320), int64(64500), int64(4294967295)
	stale, fresh := true, false

	tests := []struct {
		asn       *int64
		stale     *bool
		name      string
		condition string
		want      bool
	}{
		{name: "integer set member", condition: "residential", asn: &residential, want: true},
		{name: "unsigned 32-bit ASN member", condition: "residential", asn: &largest, want: true},
		{name: "integer set non-member", condition: "residential", asn: &foreign},
		{name: "not_in non-member", condition: "foreign", asn: &foreign, want: true},
		{name: "not_in member", condition: "foreign", asn: &residential},
		{name: "missing fact under in", condition: "residential"},
		{name: "missing fact under not_in", condition: "foreign"},
		{name: "missing fact under not", condition: "fresh"},
		{name: "definite fact under not", condition: "fresh", stale: &fresh, want: true},
		{name: "stale fact under not", condition: "fresh", stale: &stale},
		{name: "all with one missing fact", condition: "usable", asn: &residential},
		{name: "all definite", condition: "usable", asn: &residential, stale: &fresh, want: true},
		{name: "any with one false and one missing fact", condition: "either", stale: &stale},
		{name: "any with one true and one missing fact", condition: "either", stale: &fresh, want: true},
		{name: "unknown name", condition: "missing", asn: &residential, stale: &fresh},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := namedConditionMailFacts(t, test.asn, test.stale)
			if got := runtime.matchNamedCondition("mail", test.condition, facts); got != test.want {
				t.Fatalf("matchNamedCondition(%s) = %t, want %t", test.condition, got, test.want)
			}
		})
	}
}

// TestAuthnConditionSessionMatchesCapturedGeneration proves the session evaluates the captured generation, so a
// renamed condition disappears after reload and unknown names never match.
func TestAuthnConditionSessionMatchesCapturedGeneration(t *testing.T) {
	previous, _ := compileAuthnHostSchedulerRuntime(t, namedConditionAuthnFixture("trusted"))
	renamed, _ := compileAuthnHostSchedulerRuntime(t, namedConditionAuthnFixture("trusted_renamed"))
	authenticator := &recordingCallerAuthenticator{caller: mustAuthorityCaller(t, true)}
	source := &replaceableGenerationSource{
		generation: mustRuntimeGeneration(t, 51, authenticator, &recordingAdmissionAuthority{}, previous),
	}
	service := mustDecisionService(t, source)

	requireAuthnConditionMatches(t, service, map[string]bool{
		"trusted": true, "trusted_renamed": false, "untrusted": false, "missing": false,
	})

	source.replace(mustRuntimeGeneration(t, 52, authenticator, &recordingAdmissionAuthority{}, renamed))

	requireAuthnConditionMatches(t, service, map[string]bool{
		"trusted": false, "trusted_renamed": true, "untrusted": false, "missing": false,
	})
}

// TestAuthnConditionSessionKeepsMissingFactsUnknown proves a missing fact under not never matches.
func TestAuthnConditionSessionKeepsMissingFactsUnknown(t *testing.T) {
	runtime, _ := compileAuthnHostSchedulerRuntime(t, namedConditionAuthnFixture("trusted"))

	runAuthnHostSessionTest(t, 53, runtime, func(t *testing.T, session DecisionSession) {
		t.Helper()

		conditions := mustAuthnConditionSession(t, session)
		empty := mustAuthorityEmptyFacts(t)

		for _, name := range []string{"trusted", "untrusted"} {
			matched, err := conditions.MatchAuthnCondition(name, empty)
			if err != nil || matched {
				t.Fatalf("MatchAuthnCondition(%s, empty) = %t/%v, want false", name, matched, err)
			}
		}

		matched, err := conditions.MatchAuthnCondition("untrusted", authnHostSchedulerFacts(t, false))
		if err != nil || !matched {
			t.Fatalf("MatchAuthnCondition(untrusted, definite) = %t/%v, want true", matched, err)
		}
	})
}

// requireAuthnConditionMatches opens one session and asserts each named condition against a trusted client.
func requireAuthnConditionMatches(t *testing.T, service *DecisionService, want map[string]bool) {
	t.Helper()

	err := service.WithSession(
		t.Context(),
		mustAuthorityTargetInvocation(t, policy.AuthnNamespace, string(policy.OperationAuthenticate)),
		func(session DecisionSession) error {
			conditions := mustAuthnConditionSession(t, session)
			facts := authnHostSchedulerFacts(t, true)

			for name, expected := range want {
				matched, err := conditions.MatchAuthnCondition(name, facts)
				if err != nil || matched != expected {
					t.Fatalf("MatchAuthnCondition(%s) = %t/%v, want %t", name, matched, err, expected)
				}
			}

			return nil
		},
	)
	if err != nil {
		t.Fatalf("DecisionService.WithSession() error = %v", err)
	}
}

// mustAuthnConditionSession exposes the named-condition capability of a production session.
func mustAuthnConditionSession(t *testing.T, session DecisionSession) AuthnConditionSession {
	t.Helper()

	conditions, ok := session.(AuthnConditionSession)
	if !ok {
		t.Fatalf("session %T does not implement AuthnConditionSession", session)
	}

	return conditions
}
