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
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/core"
)

// affinityOperatorPolicySet is an operator policy set whose only brute-force rule denies at pre_auth, like a
// deployment that copied the standard rules into its own set before the affinity existed.
const affinityOperatorPolicySet = `      policy_sets:
        configured:
          visibility: private
          rules:
            - name: operator_brute_force_deny
              checkpoint: pre_auth
              actions: [authenticate]
              require_providers: [brute_force]
              if: {attribute: nauthilus.auth.brute_force.triggered, is: true}
              then:
                decision: deny
                outcome_marker: auth.outcome.brute_force_reject
                fsm_event_marker: auth.fsm.event.pre_auth_deny
                response_marker: auth.response.fail
`

// affinityOperatorPlans selects the operator policy set at every checkpoint of the authenticate target.
const affinityOperatorPlans = `      default_policy: authn/standard_auth
      plans:
        pre_auth: {policy_sets: [authn/configured]}
        auth_backend: {policy_sets: [authn/configured]}
        auth_decision: {policy_sets: [authn/configured]}
`

// TestAffinityPipelineDeniesUndecidedBanUnderOperatorPlans proves that a ban hit the backend enforces because the
// login's fact value is unknown ends as a brute-force deny without a credential check, also when the operator's own
// policy sets carry no brute-force rule after pre_auth.
func TestAffinityPipelineDeniesUndecidedBanUnderOperatorPlans(t *testing.T) {
	core.InitPassDBResultPool()
	core.SetDefaultLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	fixture := strings.Replace(affinityValidatorFixture, affinityDecisionHeader+affinityGateLine+affinityBackendLine,
		"            auth_backend:\n              providers:\n"+affinityBackendLine+"            auth_decision: {providers: []}\n", 1)
	fixture = strings.Replace(fixture, "\n  targets:\n", "\n"+affinityOperatorPolicySet+"  targets:\n", 1)
	fixture = strings.Replace(fixture, "      default_policy: authn/standard_auth\n", affinityOperatorPlans, 1)

	world := newAffinityPipelineWorld(t, fixture)

	if decision := world.authenticate(t, 64512); decision != core.AuthDecisionFail || world.verifier.calls.Load() != 0 {
		t.Fatalf("foreign ASN: decision = %v, credential checks = %d; want a deny without a check",
			decision, world.verifier.calls.Load())
	}

	_ = world.authenticate(t, affinityPipelineHomeASN)

	if calls := world.verifier.calls.Load(); calls != 1 {
		t.Fatalf("home ASN: credential checks = %d, want 1", calls)
	}
}
