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
	"strings"
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/pluginloader"
	policy "github.com/croessner/nauthilus/v4/server/policy"
)

// affinityValidatorFixture places the brute-force check and GeoIP in pre_auth and the affinity gate before the backend
// in auth_decision, so the gate sees the GeoIP facts from an earlier checkpoint.
const affinityValidatorFixture = `policy:
  namespaces:
    authn:
      condition_sets:
        integers:
          residential_isps: [3320]
      conditions:
        residential:
          {attribute: plugin.geoip.asn, in: "@integer.residential_isps"}
      providers:
        environment:
          kind: native
          module: geoip
          targets:
            - action: authenticate
          produced_facts: [plugin.geoip.lookup_state, plugin.geoip.asn, plugin.geoip.is_eu]
          failure: indeterminate
          timeout: 500ms
      domain_plans:
        live:
          checkpoints:
            pre_auth:
              providers:
                - {name: brute_force, use: authn/builtin/brute_force}
                - {name: plugin_environment_geoip, use: authn/plugin.geoip.environment}
            auth_decision:
              providers:
                - {name: brute_force_affinity, use: authn/builtin/brute_force_affinity}
                - {name: ldap_backend, use: authn/builtin/ldap_backend}
  targets:
    - namespace: authn
      action: authenticate
      schema: authn/authenticate/v1
      domain_plan: authn/live
      default_policy: authn/standard_auth
`

const (
	affinityGateLine       = "                - {name: brute_force_affinity, use: authn/builtin/brute_force_affinity}\n"
	affinityBackendLine    = "                - {name: ldap_backend, use: authn/builtin/ldap_backend}\n"
	affinityGeoIPLine      = "                - {name: plugin_environment_geoip, use: authn/plugin.geoip.environment}\n"
	affinityBruteForceLine = "                - {name: brute_force, use: authn/builtin/brute_force}\n"
	affinityDecisionHeader = "            auth_decision:\n              providers:\n"
)

// affinityValidatorCase is one startup candidate; Apply must succeed when want is empty and otherwise fail with a
// message containing want.
type affinityValidatorCase struct {
	name    string
	fixture string
	facts   []config.BruteForceAffinityFact
	want    string
}

// TestBruteForceAffinityFactsAreValidatedAgainstThePolicy pins the load-time contract of the affinity facts: valid
// configurations activate, including plans without a gate, where the first backend decides, and every case that would
// decide a deferred ban without its facts or key it on a client-chosen value fails the load with a message that names
// the problem. Placement is judged by the scheduler's order, which runs independent instances in declaration order.
func TestBruteForceAffinityFactsAreValidatedAgainstThePolicy(t *testing.T) {
	asn := []config.BruteForceAffinityFact{{Fact: "plugin.geoip.asn", When: "residential"}}
	baseline, state := affinityValidatorCandidate(t, affinityValidatorFixture, asn)
	_ = newNativeAuthGenerationRuntime(t, baseline, state)

	for _, test := range affinityValidatorCases(asn) {
		t.Run(test.name, func(t *testing.T) {
			candidate, candidateState := affinityValidatorCandidate(t, test.fixture, test.facts)
			coordinator, _ := newNativeAuthCoordinator(t, candidate, candidateState)

			err := coordinator.Apply(t.Context(), configfx.Snapshot{File: candidate, Version: 1})
			if test.want == "" {
				if err != nil {
					t.Fatalf("Apply() error = %v, want success", err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Apply() error = %v, want one containing %q", err, test.want)
			}
		})
	}
}

// affinityValidatorCases lists the accepted and rejected candidates.
func affinityValidatorCases(asn []config.BruteForceAffinityFact) []affinityValidatorCase {
	backendCheckpoint := strings.Replace(affinityValidatorFixture, affinityDecisionHeader+affinityGateLine+affinityBackendLine,
		"            auth_backend:\n              providers:\n"+affinityBackendLine+"            auth_decision: {providers: []}\n", 1)
	gateDeclaredAfterBackend := affinityGateAfterBackendFixture()
	gateDeclaredBeforeBruteForce := strings.Replace(
		strings.Replace(affinityValidatorFixture, affinityGateLine, "", 1),
		affinityBruteForceLine, affinityGateLine+affinityBruteForceLine, 1,
	)
	lateGeoIP := strings.Replace(strings.Replace(affinityValidatorFixture, affinityGeoIPLine, "", 1),
		affinityBackendLine, affinityBackendLine+affinityGeoIPLine, 1)

	return []affinityValidatorCase{
		{name: "no gate, backend in auth_backend", fixture: backendCheckpoint, facts: asn},
		{name: "gate declared after the backend", fixture: gateDeclaredAfterBackend, facts: asn},
		{name: "gate declared before brute force", fixture: gateDeclaredBeforeBruteForce, facts: asn, want: "runs before"},
		{name: "fact produced in the decision checkpoint", fixture: lateGeoIP, facts: asn, want: "is not produced by a provider scheduled before"},
		{
			name: "undeclared fact", fixture: affinityValidatorFixture,
			facts: []config.BruteForceAffinityFact{{Fact: "plugin.geoip.missing"}}, want: "is not declared",
		},
		{
			name: "fact without server-observed provenance", fixture: affinityValidatorFixture,
			facts: []config.BruteForceAffinityFact{{Fact: "plugin.geoip.lookup_state"}}, want: "has provenance",
		},
		{
			name: "non-scalar fact", fixture: affinityValidatorFixture,
			facts: []config.BruteForceAffinityFact{{Fact: "plugin.geoip.is_eu"}}, want: "has kind boolean",
		},
		{
			name: "unknown condition", fixture: affinityValidatorFixture,
			facts: []config.BruteForceAffinityFact{{Fact: "plugin.geoip.asn", When: "missing"}}, want: `named condition "missing"`,
		},
	}
}

// affinityGateAfterBackendFixture declares the gate after the backend in auth_decision, so the backend decides a
// deferred ban hit before the gate runs.
func affinityGateAfterBackendFixture() string {
	return strings.Replace(affinityValidatorFixture, affinityGateLine+affinityBackendLine,
		affinityBackendLine+affinityGateLine, 1)
}

// affinityValidatorCandidate builds one candidate whose GeoIP plugin declares asn and is_eu server_observed and
// whose brute-force section enables the affinity with the given facts.
func affinityValidatorCandidate(
	t *testing.T,
	fixture string,
	facts []config.BruteForceAffinityFact,
) (*config.FileSettings, *pluginloader.State) {
	t.Helper()

	provider := &grpcPeerGeoIPProvider{
		inputFact: policy.AuthnFactRequestClientIP,
		extraOutputs: []pluginapi.DecisionFactOutputDescriptor{
			{
				Name: "asn", Category: pluginapi.DecisionFactCategoryEnvironment,
				Kind: pluginapi.DecisionValueKindInteger, Provenance: pluginapi.FactProvenanceServerObserved,
			},
			{
				Name: "is_eu", Category: pluginapi.DecisionFactCategoryEnvironment,
				Kind: pluginapi.DecisionValueKindBoolean, Provenance: pluginapi.FactProvenanceServerObserved,
			},
		},
	}

	configured, state := nativeGenerationCandidateFromFixture(t, fixture, "geoip", grpcPeerGeoIPOpener{provider: provider})
	configured.BruteForce = &config.BruteForceSection{
		Affinity: config.BruteForceAffinity{Enabled: true, Facts: facts},
	}

	return configured, state
}
