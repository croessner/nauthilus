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

package policyfx

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/croessner/nauthilus/v4/server/managedlist/managedlisttest"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

const (
	managedListReferenceList    = "allowed_countries"
	managedListReferenceDeny    = "deny_unlisted"
	managedListReferencePermit  = "permit_listed"
	managedListReferenceCountry = "mail.country"
)

// managedListReferenceFixture denies a country that the managed list does not hold and permits every other.
const managedListReferenceFixture = `policy:
  api:
    enabled: true
    http: {enabled: true}
    clients:
      - principal: policy-production-client
        authentication_kinds: [basic]
        authentication:
          basic:
            username: policy-user
            password: policy-password
        targets:
          - namespace: mail
            actions: [submit]
        allowed_schemas: [mail/submit/v1]
        allowed_environment_attributes: [mail.country]
  namespaces:
    mail:
      schema_contributions:
        static:
          submit:
            versions:
              v1:
                facts:
                  - attribute: environment.mail.country
                    category: environment
                    type: string
                    max_length: 8
                    required: true
                    allowed_sources: [caller]
      policy_sets:
        default:
          rules:
            - name: deny_unlisted
              checkpoint: final_decision
              if: {attribute: environment.mail.country, not_in: "@list.allowed_countries"}
              then: {decision: deny}
            - name: permit_listed
              checkpoint: final_decision
              if: {always: true}
              then: {decision: permit}
  targets:
    - namespace: mail
      action: submit
      schema: mail/submit/v1
      default_policy: mail/default
      no_match: deny
      timeouts: {evaluation: 2s, provider_default: 500ms}
      plans:
        final_decision: {policy_sets: [mail/default]}
`

// TestManagedListReferencesAreReadAtEvaluation proves that a rule reads its @list reference from the managed
// lists while a decision is evaluated: a missing list leaves the decision indeterminate instead of turning
// not_in true, a created list decides it, and a changed list changes the decision without a reload.
func TestManagedListReferencesAreReadAtEvaluation(t *testing.T) {
	configured := managedListReferenceConfig(t, true)
	lists, store := managedlisttest.Start(t, configured)
	policyStore := policyruntime.NewGenerationStore()

	coordinator := newProductionPolicyCoordinator(t, configured, policyStore, unusedTokenFactory, WithManagedLists(lists))
	if err := coordinator.Apply(t.Context(), configfx.Snapshot{File: configured, Version: 1}); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	service := productionDecisionService(t, policyStore)
	evaluate := func(country string) decision.DecisionResponse {
		t.Helper()

		response, evaluationErr := service.EvaluatePrepared(t.Context(), "http", func(config.File) (decision.Invocation, error) {
			return managedListReferenceInvocation(t, country), nil
		})
		if evaluationErr != nil {
			t.Fatalf("EvaluatePrepared(%s) error = %v", country, evaluationErr)
		}

		return response
	}

	if response := evaluate("FR"); response.Effect() != decision.EffectIndeterminate {
		t.Fatalf("decision without the list = %q/%q, want indeterminate", response.Effect(), response.Policy().Rule())
	}

	requireMissingManagedLists(t, ManagedListStatus(policyStore, lists), managedlist.MissingReference{
		Reference: managedListPolicyReference, List: managedListReferenceList,
	})

	managedlisttest.Create(t, lists, store, managedlist.Settings{
		Name: managedListReferenceList, Type: managedlist.TypeStrings, Elements: []string{"DE"},
	})
	requireMissingManagedLists(t, ManagedListStatus(policyStore, lists))
	requireManagedListDecision(t, evaluate("DE"), decision.EffectPermit, managedListReferencePermit)
	requireManagedListDecision(t, evaluate("FR"), decision.EffectDeny, managedListReferenceDeny)

	if _, err := lists.Replace(context.Background(), managedlisttest.Write(managedListReferenceList), managedlist.NewResource(managedlist.Settings{
		Name: managedListReferenceList, Elements: []string{"DE", "FR"},
	})); err != nil {
		t.Fatalf("replace the list: %v", err)
	}

	store.Await(t)
	requireManagedListDecision(t, evaluate("FR"), decision.EffectPermit, managedListReferencePermit)
}

// TestManagedListReferencesNeedManagedLists proves that a policy whose rules reference a managed list is refused
// while the configuration has managed lists off, instead of leaving every such decision indeterminate.
func TestManagedListReferencesNeedManagedLists(t *testing.T) {
	configured := managedListReferenceConfig(t, false)
	coordinator := newProductionPolicyCoordinator(t, configured, policyruntime.NewGenerationStore(), unusedTokenFactory)

	err := coordinator.Apply(t.Context(), configfx.Snapshot{File: configured, Version: 1})
	if !errors.Is(err, policyruntime.ErrInvalidGeneration) || !strings.Contains(err.Error(), "auth.controls.managed_lists is off") {
		t.Fatalf("Apply() error = %v, want a refusal for managed lists that are off", err)
	}
}

// managedListReferenceConfig returns the configuration of the fixture with managed lists on or off.
func managedListReferenceConfig(t *testing.T, listsOn bool) *config.FileSettings {
	t.Helper()

	document, err := policyconfig.Decode("yaml", strings.NewReader(managedListReferenceFixture))
	if err != nil {
		t.Fatalf("policyconfig.Decode() error = %v", err)
	}

	configured := &config.FileSettings{Policy: document.Policy}
	if listsOn {
		configured = managedlisttest.Config(0)
		configured.Policy = document.Policy
	}

	return configured
}

// requireMissingManagedLists fails the test unless the status names exactly the given missing references.
func requireMissingManagedLists(t *testing.T, source managedlist.StatusSource, want ...managedlist.MissingReference) {
	t.Helper()

	status, ok := source()
	if !ok || !slices.Equal(status.Missing, append([]managedlist.MissingReference{}, want...)) {
		t.Fatalf("status = %+v/%t, want missing %+v", status.Missing, ok, want)
	}
}

// requireManagedListDecision fails the test unless a response carries the effect of the named rule.
func requireManagedListDecision(t *testing.T, response decision.DecisionResponse, effect decision.Effect, rule string) {
	t.Helper()

	if response.Effect() != effect || response.Policy().Rule() != rule {
		t.Fatalf("decision = %q/%q, want %q/%q", response.Effect(), response.Policy().Rule(), effect, rule)
	}
}

// managedListReferenceInvocation builds a protected request whose environment names a country.
func managedListReferenceInvocation(t *testing.T, country string) decision.Invocation {
	t.Helper()

	invocation := productionNonAuthInvocation(t, "http")

	value, err := decision.NewValue(decision.ValueInput{String: &country})
	if err != nil {
		t.Fatalf("NewValue(%q) error = %v", country, err)
	}

	environment, err := decision.NewEnvironment(decision.EnvironmentInput{
		Service: "mail", Instance: "mx01.example.net", Protocol: "smtp",
		Attributes: map[string]decision.Value{managedListReferenceCountry: value},
	})
	if err != nil {
		t.Fatalf("NewEnvironment() error = %v", err)
	}

	invocation.Request.Environment = environment

	return invocation
}
