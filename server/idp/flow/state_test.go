// Copyright (C) 2025 Christian Rößner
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

package flow

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/sessionstate"
)

func TestStateValidate(t *testing.T) {
	for _, tc := range stateValidateCases() {
		t.Run(tc.name, func(t *testing.T) {
			assertStateValidateResult(t, tc)
		})
	}
}

type stateValidateCase struct {
	name    string
	state   *State
	errWant error
}

// stateValidateCases returns the validation coverage matrix for flow state.
func stateValidateCases() []stateValidateCase {
	return append(validStateValidateCases(), invalidStateValidateCases()...)
}

// validStateValidateCases returns successful state validation scenarios.
func validStateValidateCases() []stateValidateCase {
	return []stateValidateCase{
		{
			name: "valid",
			state: &State{
				FlowID:      "f-1",
				Type:        FlowTypeOIDCAuthorization,
				Protocol:    FlowProtocolOIDC,
				CurrentStep: FlowStepLogin,
				AuthOutcome: AuthOutcomeUnknown,
			},
			errWant: nil,
		},
	}
}

// invalidStateValidateCases returns failing state validation scenarios.
func invalidStateValidateCases() []stateValidateCase {
	return []stateValidateCase{
		{
			name: "empty flow id",
			state: &State{
				Type:        FlowTypeOIDCAuthorization,
				Protocol:    FlowProtocolOIDC,
				CurrentStep: FlowStepLogin,
			},
			errWant: ErrEmptyFlowID,
		},
		{
			name: "invalid flow type",
			state: &State{
				FlowID:      "f-1",
				Type:        FlowTypeUnknown,
				Protocol:    FlowProtocolOIDC,
				CurrentStep: FlowStepLogin,
			},
			errWant: ErrInvalidFlowType,
		},
		{
			name: "invalid protocol",
			state: &State{
				FlowID:      "f-1",
				Type:        FlowTypeOIDCAuthorization,
				Protocol:    FlowProtocolUnknown,
				CurrentStep: FlowStepLogin,
			},
			errWant: ErrInvalidProtocol,
		},
		{
			name: "invalid step",
			state: &State{
				FlowID:      "f-1",
				Type:        FlowTypeOIDCAuthorization,
				Protocol:    FlowProtocolOIDC,
				CurrentStep: Step("invalid"),
				AuthOutcome: AuthOutcomeUnknown,
			},
			errWant: ErrInvalidStep,
		},
		{
			name: "invalid auth outcome",
			state: &State{
				FlowID:      "f-1",
				Type:        FlowTypeOIDCAuthorization,
				Protocol:    FlowProtocolOIDC,
				CurrentStep: FlowStepLogin,
				AuthOutcome: AuthOutcome("bad"),
			},
			errWant: ErrInvalidAuthOutcome,
		},
	}
}

// assertStateValidateResult verifies one flow state validation case.
func assertStateValidateResult(t *testing.T, tc stateValidateCase) {
	t.Helper()

	err := tc.state.Validate()
	if tc.errWant == nil && err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if tc.errWant != nil && !errors.Is(err, tc.errWant) {
		t.Fatalf("expected %v, got %v", tc.errWant, err)
	}
}

func TestStateNormalize(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)

	state := &State{FlowID: "flow-123"}
	state.Normalize(now)

	if state.Metadata == nil {
		t.Fatal("expected metadata map to be initialized")
	}

	if state.CreatedAt != now {
		t.Fatalf("expected created_at=%s, got %s", now, state.CreatedAt)
	}

	if state.UpdatedAt != now {
		t.Fatalf("expected updated_at=%s, got %s", now, state.UpdatedAt)
	}

	if state.AuthOutcome != AuthOutcomeUnknown {
		t.Fatalf("expected auth_outcome=%s, got %s", AuthOutcomeUnknown, state.AuthOutcome)
	}
}

func TestStateJSONRoundTrip(t *testing.T) {
	now := time.Date(2026, time.February, 3, 10, 11, 12, 0, time.UTC)

	state := State{
		FlowID:       "flow-42",
		GrantType:    "authorization_code",
		CancelTarget: "/idp/cancel",
		ReturnTarget: "/idp/home",
		Metadata: map[string]string{
			"client_id": "nauthilus",
		},
		Type:        FlowTypeOIDCAuthorization,
		Protocol:    FlowProtocolOIDC,
		CurrentStep: FlowStepConsent,
		AuthOutcome: AuthOutcomeFailLatched,
		CreatedAt:   now,
		UpdatedAt:   now,
		PendingMFA:  true,
	}

	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	var decoded State
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}

	if decoded.FlowID != state.FlowID || decoded.Type != state.Type || decoded.CurrentStep != state.CurrentStep {
		t.Fatalf("decoded core values mismatch: got %+v want %+v", decoded, state)
	}

	if decoded.AuthOutcome != state.AuthOutcome {
		t.Fatalf("auth_outcome mismatch: got %s want %s", decoded.AuthOutcome, state.AuthOutcome)
	}

	if decoded.Metadata["client_id"] != "nauthilus" {
		t.Fatalf("metadata mismatch: %+v", decoded.Metadata)
	}
}

func TestStateUpdateAuthOutcome(t *testing.T) {
	state := &State{
		FlowID:      "f-1",
		Type:        FlowTypeOIDCAuthorization,
		Protocol:    FlowProtocolOIDC,
		CurrentStep: FlowStepLogin,
		AuthOutcome: AuthOutcomeUnknown,
	}

	if err := state.UpdateAuthOutcome(AuthOutcomeOK); err != nil {
		t.Fatalf("unexpected update error: %v", err)
	}

	if state.AuthOutcome != AuthOutcomeOK {
		t.Fatalf("expected auth_outcome=%s, got %s", AuthOutcomeOK, state.AuthOutcome)
	}

	if err := state.UpdateAuthOutcome(AuthOutcomeFailLatched); err != nil {
		t.Fatalf("unexpected update error: %v", err)
	}

	if state.AuthOutcome != AuthOutcomeFailLatched {
		t.Fatalf("expected auth_outcome=%s, got %s", AuthOutcomeFailLatched, state.AuthOutcome)
	}

	if err := state.UpdateAuthOutcome(AuthOutcomeOK); err != nil {
		t.Fatalf("unexpected update error from fail_latched: %v", err)
	}

	if state.AuthOutcome != AuthOutcomeFailLatched {
		t.Fatalf("expected fail_latched to remain sticky, got %s", state.AuthOutcome)
	}
}

// TestPendingIdentityAuthOutcomesMatchStepUpOutcomes pins that each pending-identity flow outcome shares its value with
// the step-up record outcome, so the parent flow and its step-up bind each other.
func TestPendingIdentityAuthOutcomesMatchStepUpOutcomes(t *testing.T) {
	for flow, stepUp := range map[AuthOutcome]string{
		AuthOutcomeFailLatched:    sessionstate.StepUpOutcomeFailLatched,
		AuthOutcomePasskeyPending: sessionstate.StepUpOutcomePasskeyPending,
	} {
		if string(flow) != stepUp || !sessionstate.StepUpOutcomeBindsPendingIdentity(string(flow)) || !flow.Valid() ||
			!flow.holdsAtLogin() {
			t.Fatalf("flow outcome %q does not bind the step-up pending identity", flow)
		}
	}
}

// TestPasskeyPendingAuthOutcomeIsNotTerminal pins that a cancelled passwordless login can return to the password path
// and that a successful one can publish its outcome.
func TestPasskeyPendingAuthOutcomeIsNotTerminal(t *testing.T) {
	for _, next := range []AuthOutcome{AuthOutcomeUnknown, AuthOutcomeOK} {
		state := &State{AuthOutcome: AuthOutcomePasskeyPending}
		if err := state.UpdateAuthOutcome(next); err != nil || state.AuthOutcome != next {
			t.Fatalf("passkey-pending outcome update to %q = %q, err = %v", next, state.AuthOutcome, err)
		}
	}
}
