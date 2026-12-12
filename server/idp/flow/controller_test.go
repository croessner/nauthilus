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
	"context"
	"errors"
	"testing"
	"time"
)

type memoryStore struct {
	state     *State
	saveCalls int
}

func (m *memoryStore) Load(_ context.Context, _ string) (*State, error) { return m.state, nil }
func (m *memoryStore) Save(_ context.Context, state *State) error {
	m.state = state
	m.saveCalls++

	return nil
}

func TestControllerStartAtStepPersistsFirstTransitionOnce(t *testing.T) {
	store := &memoryStore{}
	controller := NewController(store)
	state := &State{
		FlowID:       "require-mfa-flow:1",
		Type:         FlowTypeRequireMFA,
		Protocol:     FlowProtocolOIDC,
		CurrentStep:  FlowStepStart,
		ReturnTarget: "/mfa/totp/register",
		PendingMFA:   true,
	}

	decision, err := controller.StartAtStep(t.Context(), state, FlowStepRequireMFAChallenge, time.Now())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.RedirectURI != "/mfa/totp/register" {
		t.Fatalf("redirect = %q, want TOTP registration", decision.RedirectURI)
	}

	if store.saveCalls != 1 {
		t.Fatalf("save calls = %d, want 1", store.saveCalls)
	}

	if store.state == nil || store.state.CurrentStep != FlowStepRequireMFAChallenge {
		t.Fatalf("persisted state = %#v, want challenge step", store.state)
	}
}
func (m *memoryStore) Delete(_ context.Context, _ string) error {
	m.state = nil

	return nil
}
func (m *memoryStore) TouchTTL(context.Context, string, time.Duration) error { return nil }

func TestControllerPreviewStart(t *testing.T) {
	controller := NewController(nil)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	decision, err := controller.PreviewStart(&State{
		FlowID:       "f-1",
		Type:         FlowTypeOIDCAuthorization,
		Protocol:     FlowProtocolOIDC,
		CurrentStep:  FlowStepStart,
		ReturnTarget: "/login",
	}, now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if decision.Type != DecisionTypeRedirect || decision.RedirectURI != "/login" {
		t.Fatalf("unexpected decision: %+v", decision)
	}
}

func TestControllerStartRequiresStore(t *testing.T) {
	controller := NewController(nil)

	_, err := controller.Start(t.Context(), &State{
		FlowID:      "f-1",
		Type:        FlowTypeOIDCAuthorization,
		Protocol:    FlowProtocolOIDC,
		CurrentStep: FlowStepStart,
	}, time.Now())
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestControllerStartSavesState(t *testing.T) {
	store := &memoryStore{}
	controller := NewController(store)
	state := &State{
		FlowID:      "f-1",
		Type:        FlowTypeOIDCAuthorization,
		Protocol:    FlowProtocolOIDC,
		CurrentStep: FlowStepStart,
	}

	if _, err := controller.Start(t.Context(), state, time.Now()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if store.state == nil || store.state.FlowID != "f-1" {
		t.Fatal("state was not saved")
	}
}

func TestControllerAdvanceRejectsInvalidTransition(t *testing.T) {
	store := &memoryStore{state: &State{
		FlowID:      "f-1",
		Type:        FlowTypeOIDCAuthorization,
		Protocol:    FlowProtocolOIDC,
		CurrentStep: FlowStepLogin,
	}}
	controller := NewController(store)

	_, err := controller.Advance(t.Context(), "f-1", FlowStepDone, time.Now())
	if err == nil {
		t.Fatal("expected transition error")
	}

	if _, ok := errors.AsType[TransitionError](err); !ok {
		t.Fatalf("expected transition error, got: %v", err)
	}
}

func TestControllerRecoverInvalidTransitionAbortsFlow(t *testing.T) {
	store := &memoryStore{state: &State{
		FlowID:      "f-1",
		Type:        FlowTypeOIDCAuthorization,
		Protocol:    FlowProtocolOIDC,
		CurrentStep: FlowStepLogin,
	}}
	controller := NewController(store)

	recoveryDecision, err := controller.Recover(
		t.Context(),
		"f-1",
		TransitionError{Type: FlowTypeOIDCAuthorization, From: FlowStepLogin, To: FlowStepCallback, Action: FlowActionAdvance},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if recoveryDecision.Type != DecisionTypeRedirect || recoveryDecision.RedirectURI != defaultStartURI {
		t.Fatalf("unexpected recovery decision: %+v", recoveryDecision)
	}

	if recoveryDecision.Reason != reasonInvalidTransitionRecovered {
		t.Fatalf("unexpected recovery reason: %s", recoveryDecision.Reason)
	}

	if store.state != nil {
		t.Fatal("expected flow state to be deleted after invalid transition recovery")
	}
}

func TestControllerAdvanceStaleFlowID(t *testing.T) {
	controller := NewController(&memoryStore{})

	_, err := controller.Advance(t.Context(), "stale-flow", FlowStepLogin, time.Now())
	if !errors.Is(err, ErrFlowNotFound) {
		t.Fatalf("expected ErrFlowNotFound, got: %v", err)
	}
}

func TestControllerRecoverStaleFlowID(t *testing.T) {
	controller := NewController(&memoryStore{})

	recoveryDecision, err := controller.Recover(t.Context(), "stale-flow", ErrFlowNotFound)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if recoveryDecision.Type != DecisionTypeRedirect || recoveryDecision.RedirectURI != defaultStartURI {
		t.Fatalf("unexpected recovery decision: %+v", recoveryDecision)
	}

	if recoveryDecision.Reason != reasonStaleFlowRecovered {
		t.Fatalf("unexpected recovery reason: %s", recoveryDecision.Reason)
	}
}

func TestControllerSetAuthOutcomeIsSticky(t *testing.T) {
	store := &memoryStore{state: &State{
		FlowID:      "f-1",
		Type:        FlowTypeOIDCAuthorization,
		Protocol:    FlowProtocolOIDC,
		CurrentStep: FlowStepLogin,
	}}
	controller := NewController(store)

	if err := controller.SetAuthOutcome(t.Context(), "f-1", AuthOutcomeFailLatched, time.Now()); err != nil {
		t.Fatalf("unexpected error setting fail_latched: %v", err)
	}

	if store.state.AuthOutcome != AuthOutcomeFailLatched {
		t.Fatalf("expected auth_outcome=%s, got %s", AuthOutcomeFailLatched, store.state.AuthOutcome)
	}

	if err := controller.SetAuthOutcome(t.Context(), "f-1", AuthOutcomeOK, time.Now()); err != nil {
		t.Fatalf("unexpected error updating from fail_latched: %v", err)
	}

	if store.state.AuthOutcome != AuthOutcomeFailLatched {
		t.Fatalf("expected sticky auth_outcome=%s, got %s", AuthOutcomeFailLatched, store.state.AuthOutcome)
	}
}

func TestControllerResetAuthOutcomeForRetryClearsFailLatch(t *testing.T) {
	now := time.Date(2026, time.May, 6, 18, 15, 0, 0, time.UTC)
	store := &memoryStore{state: &State{
		FlowID:      "f-1",
		Type:        FlowTypeOIDCAuthorization,
		Protocol:    FlowProtocolOIDC,
		CurrentStep: FlowStepMFA,
		AuthOutcome: AuthOutcomeFailLatched,
	}}
	controller := NewController(store)

	if err := controller.ResetAuthOutcomeForRetry(t.Context(), "f-1", now); err != nil {
		t.Fatalf("unexpected error resetting auth outcome: %v", err)
	}

	if store.state.AuthOutcome != AuthOutcomeUnknown {
		t.Fatalf("expected auth_outcome=%s, got %s", AuthOutcomeUnknown, store.state.AuthOutcome)
	}

	if store.state.UpdatedAt != now {
		t.Fatalf("expected updated_at=%s, got %s", now, store.state.UpdatedAt)
	}
}

func TestControllerAdvanceRejectsSuccessPathWhenFailLatched(t *testing.T) {
	for _, outcome := range []AuthOutcome{AuthOutcomeFailLatched, AuthOutcomePasskeyPending} {
		store := &memoryStore{state: &State{
			FlowID:      "f-1",
			Type:        FlowTypeOIDCAuthorization,
			Protocol:    FlowProtocolOIDC,
			CurrentStep: FlowStepMFA,
			AuthOutcome: outcome,
		}}
		controller := NewController(store)

		_, err := controller.Advance(t.Context(), "f-1", FlowStepCallback, time.Now())
		if err == nil {
			t.Fatalf("%s: expected transition error", outcome)
		}

		if _, ok := errors.AsType[TransitionError](err); !ok {
			t.Fatalf("%s: expected transition error, got: %v", outcome, err)
		}
	}
}

// TestControllerCompleteRejectsFlowsHeldAtLogin pins that neither a latched failure nor a pending passwordless login
// completes a flow, even from the callback step.
func TestControllerCompleteRejectsFlowsHeldAtLogin(t *testing.T) {
	for _, outcome := range []AuthOutcome{AuthOutcomeFailLatched, AuthOutcomePasskeyPending} {
		store := &memoryStore{state: &State{
			FlowID: "f-1", Type: FlowTypeOIDCAuthorization, Protocol: FlowProtocolOIDC,
			CurrentStep: FlowStepCallback, AuthOutcome: outcome,
		}}

		if _, err := NewController(store).Complete(t.Context(), "f-1"); err == nil {
			t.Fatalf("%s: flow completed", outcome)
		}

		if store.state == nil {
			t.Fatalf("%s: rejected completion deleted the flow", outcome)
		}
	}
}
