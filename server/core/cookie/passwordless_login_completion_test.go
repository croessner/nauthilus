// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package cookie

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
)

const passwordlessFreshness = 5 * time.Minute

// TestPasswordlessLoginCompletionPublishesIdentityAndAssuranceTogether pins that a passkey-pending step-up completes
// the primary login in one rotation: the new session is authenticated, carries the passwordless assurance of the
// step-up policy and the remembered lifetime, and the consumed step-up is gone.
func TestPasswordlessLoginCompletionPublishesIdentityAndAssuranceTogether(t *testing.T) {
	t.Parallel()

	fixture := newLoginCompletionFixture(t)
	seedLoginCompletionProtocolFlows(t, fixture)
	stepUp := seedPasswordlessStepUp(t, fixture, func(*sessionstate.StepUpRecord) {})
	fixture.refreshSession(t)

	writer := httptest.NewRecorder()

	rotated, completion, err := fixture.session.CompletePasswordlessLogin(
		context.Background(), writer, stepUp, fixture.input(0), passwordlessFreshness,
	)
	if err != nil {
		t.Fatalf("complete passwordless login: %v", err)
	}

	identity, authenticated := rotated.Identity()
	if !authenticated || identity.Reference != "identity-42" || rotated.Handle != fixture.newHandle {
		t.Fatalf("passwordless identity = %#v authenticated=%t handle=%q", identity, authenticated, rotated.Handle)
	}

	assurance := rotated.Anchor.Value.Assurance
	if assurance.Method != definitions.MFAMethodPasswordless || assurance.Level != 4 ||
		assurance.Scope != "oidc:client-a" || completion.Flow != fixture.flowHandle {
		t.Fatalf("passwordless assurance = %#v completion = %#v", assurance, completion)
	}

	if len(rotated.Anchor.Value.StepUps) != 0 {
		t.Fatalf("consumed step-up migrated: %v", rotated.Anchor.Value.StepUps)
	}

	if cookies := writer.Result().Cookies(); len(cookies) != 1 || cookies[0].MaxAge != int(time.Hour.Seconds()) {
		t.Fatalf("remembered envelope cookie = %#v", cookies)
	}

	assertOldEnvelopeRejected(t, fixture)
}

// TestPasswordlessLoginCompletionRejectsUnboundStepUps pins the step-ups that never authenticate: decoys, other
// outcomes, other identities and a second completion of the same step-up.
func TestPasswordlessLoginCompletionRejectsUnboundStepUps(t *testing.T) {
	t.Parallel()

	cases := []struct {
		mutate func(*sessionstate.StepUpRecord)
		name   string
	}{
		{name: "decoy", mutate: func(record *sessionstate.StepUpRecord) { record.Decoy = true }},
		{name: "fail-latched outcome", mutate: func(record *sessionstate.StepUpRecord) {
			record.AuthOutcome = sessionstate.StepUpOutcomeFailLatched
		}},
		{name: "other identity", mutate: func(record *sessionstate.StepUpRecord) {
			record.PendingIdentityReference, record.PendingIdentity.Subject = "identity-7", "identity-7"
		}},
		{name: "other flow", mutate: func(record *sessionstate.StepUpRecord) {
			record.Flow = sessionstate.Handle(strings.Repeat("S", 43))
		}},
		{name: "passwordless not supported", mutate: func(record *sessionstate.StepUpRecord) {
			record.SupportedMethods = []string{definitions.MFAMethodWebAuthn}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newLoginCompletionFixture(t)
			seedLoginCompletionProtocolFlows(t, fixture)
			stepUp := seedPasswordlessStepUp(t, fixture, tc.mutate)
			fixture.refreshSession(t)

			_, _, err := fixture.session.CompletePasswordlessLogin(
				context.Background(), httptest.NewRecorder(), stepUp, fixture.input(0), passwordlessFreshness,
			)
			if !errors.Is(err, sessionstate.ErrBindingMismatch) {
				t.Fatalf("completion error = %v, want %v", err, sessionstate.ErrBindingMismatch)
			}

			assertOldEnvelopeLoads(t, fixture)
		})
	}
}

// TestPasswordlessLoginCompletionIsSingleUse pins that a replayed completion of a consumed step-up fails.
func TestPasswordlessLoginCompletionIsSingleUse(t *testing.T) {
	t.Parallel()

	fixture := newLoginCompletionFixture(t)
	seedLoginCompletionProtocolFlows(t, fixture)
	stepUp := seedPasswordlessStepUp(t, fixture, func(*sessionstate.StepUpRecord) {})
	fixture.refreshSession(t)

	stale := *fixture.session

	if _, _, err := fixture.session.CompletePasswordlessLogin(
		context.Background(), httptest.NewRecorder(), stepUp, fixture.input(0), passwordlessFreshness,
	); err != nil {
		t.Fatalf("first completion: %v", err)
	}

	if _, _, err := stale.CompletePasswordlessLogin(
		context.Background(), httptest.NewRecorder(), stepUp, fixture.input(0), passwordlessFreshness,
	); err == nil {
		t.Fatal("replayed passwordless completion succeeded")
	}
}

// TestPasswordlessStepUpFailuresAbandonAtTheLimit pins the per-step-up failure cap for real and decoy step-ups alike:
// failures below the limit keep the step-up, the failure that reaches it consumes the step-up without a login.
func TestPasswordlessStepUpFailuresAbandonAtTheLimit(t *testing.T) {
	t.Parallel()

	for _, decoy := range []bool{false, true} {
		t.Run(map[bool]string{false: "real", true: "decoy"}[decoy], func(t *testing.T) {
			t.Parallel()

			fixture := newLoginCompletionFixture(t)
			seedLoginCompletionProtocolFlows(t, fixture)
			stepUp := seedPasswordlessStepUp(t, fixture, func(record *sessionstate.StepUpRecord) { record.Decoy = decoy })
			fixture.refreshSession(t)

			for attempt := 1; attempt <= 3; attempt++ {
				exhausted, err := fixture.session.RecordPasswordlessFailure(context.Background(), stepUp, 3)
				if err != nil || exhausted != (attempt == 3) {
					t.Fatalf("attempt %d: exhausted = %t, err = %v", attempt, exhausted, err)
				}
			}

			if slices.Contains(fixture.session.Anchor.Value.StepUps, stepUp) {
				t.Fatal("exhausted step-up still indexed")
			}

			if _, err := fixture.session.RecordPasswordlessFailure(context.Background(), stepUp, 3); err == nil {
				t.Fatal("failure recorded on an abandoned step-up")
			}

			assertOldEnvelopeLoads(t, fixture)
		})
	}
}

// TestPasswordlessStepUpAbandonLeavesTheSessionAnonymous pins that a cancelled passwordless login consumes its
// step-up and keeps the anonymous session.
func TestPasswordlessStepUpAbandonLeavesTheSessionAnonymous(t *testing.T) {
	t.Parallel()

	fixture := newLoginCompletionFixture(t)
	seedLoginCompletionProtocolFlows(t, fixture)
	stepUp := seedPasswordlessStepUp(t, fixture, func(*sessionstate.StepUpRecord) {})
	fixture.refreshSession(t)

	completion, err := fixture.session.AbandonPasswordlessStepUp(context.Background(), stepUp)
	if err != nil || completion.Flow != fixture.flowHandle {
		t.Fatalf("abandon = %#v, err = %v", completion, err)
	}

	if _, authenticated := fixture.session.Identity(); authenticated ||
		slices.Contains(fixture.session.Anchor.Value.StepUps, stepUp) {
		t.Fatal("abandoned passwordless step-up authenticated or stayed indexed")
	}

	if _, err = fixture.session.AbandonPasswordlessStepUp(context.Background(), stepUp); err == nil {
		t.Fatal("abandoned step-up abandoned twice")
	}
}

// TestPasswordlessLoginCompletionFailureKeepsTheStepUp pins that a completion failing after the step-up was
// validated leaves the step-up and the anonymous session for another attempt.
func TestPasswordlessLoginCompletionFailureKeepsTheStepUp(t *testing.T) {
	t.Parallel()

	fixture := newLoginCompletionFixture(t)
	seedLoginCompletionProtocolFlows(t, fixture)
	stepUp := seedPasswordlessStepUp(t, fixture, func(*sessionstate.StepUpRecord) {})
	fixture.refreshSession(t)

	input := fixture.input(0)
	input.Protocol = "saml"

	if _, _, err := fixture.session.CompletePasswordlessLogin(
		context.Background(), httptest.NewRecorder(), stepUp, input, passwordlessFreshness,
	); err == nil {
		t.Fatal("completion bound to the wrong protocol succeeded")
	}

	if _, err := fixture.session.Stores.StepUp.Load(context.Background(), sessionstate.Reference{
		Session: fixture.oldHandle, Record: stepUp,
	}); err != nil {
		t.Fatalf("failed completion consumed the step-up: %v", err)
	}

	assertOldEnvelopeLoads(t, fixture)
}

// TestLoginCompletionDropsPendingIdentityStepUps pins that a rotation neither migrates nor indexes step-ups that verify
// a pending identity of the anonymous session, and that the old-session revocation deletes them.
func TestLoginCompletionDropsPendingIdentityStepUps(t *testing.T) {
	t.Parallel()

	fixture := newLoginCompletionFixture(t)
	seedLoginCompletionProtocolFlows(t, fixture)
	stepUp := seedPasswordlessStepUp(t, fixture, func(record *sessionstate.StepUpRecord) { record.Decoy = true })
	fixture.refreshSession(t)

	rotated, err := fixture.session.CompleteLogin(context.Background(), httptest.NewRecorder(), fixture.input(0))
	if err != nil {
		t.Fatalf("complete login: %v", err)
	}

	if slices.Contains(rotated.Anchor.Value.StepUps, stepUp) {
		t.Fatal("pending-identity step-up indexed on the authenticated session")
	}

	if _, err = rotated.Stores.StepUp.Load(context.Background(), sessionstate.Reference{
		Session: rotated.Handle, Record: stepUp,
	}); !errors.Is(err, sessionstate.ErrNotFound) {
		t.Fatalf("pending-identity step-up migrated: %v", err)
	}
}

// TestCompleteStepUpRejectsPendingIdentityStepUps pins that an authenticated session cannot publish assurance from a
// step-up that verifies a pending identity, real or decoy.
func TestCompleteStepUpRejectsPendingIdentityStepUps(t *testing.T) {
	t.Parallel()

	for _, decoy := range []bool{false, true} {
		fixture := newLoginCompletionFixture(t)
		seedLoginCompletionProtocolFlows(t, fixture)
		fixture.refreshSession(t)

		rotated, err := fixture.session.CompleteLogin(context.Background(), httptest.NewRecorder(), fixture.input(0))
		if err != nil {
			t.Fatalf("complete login: %v", err)
		}

		handle := sessionstate.Handle(strings.Repeat("P", 43))
		record := passwordlessStepUpRecord(rotated.Handle, fixture.flowHandle, handle)
		record.Decoy = decoy

		if _, err = rotated.Stores.CommitStepUp(context.Background(), sessionstate.CommitRequest[sessionstate.StepUpRecord]{
			Reference: sessionstate.Reference{Session: rotated.Handle, Record: handle}, Value: record, TTL: 5 * time.Minute,
		}); err != nil {
			t.Fatalf("seed step-up: %v", err)
		}

		if err = rotated.RefreshAnchor(context.Background()); err != nil {
			t.Fatalf("refresh anchor: %v", err)
		}

		if _, err = rotated.CompleteStepUp(
			context.Background(), handle, definitions.MFAMethodPasswordless, passwordlessFreshness,
		); !errors.Is(err, sessionstate.ErrBindingMismatch) {
			t.Fatalf("decoy=%t: CompleteStepUp() error = %v, want %v", decoy, err, sessionstate.ErrBindingMismatch)
		}
	}
}

// TestPasswordlessLoginCompletionNormalizesRememberTTL pins the remembered lifetime of the rotated session and that
// the passwordless assurance never outlives it.
func TestPasswordlessLoginCompletionNormalizesRememberTTL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		remember   time.Duration
		wantMaxAge int
	}{
		{name: "browser session", remember: 0, wantMaxAge: 0},
		{name: "negative", remember: -time.Hour, wantMaxAge: 0},
		{name: "above the cap", remember: 90 * 24 * time.Hour, wantMaxAge: int((30 * 24 * time.Hour).Seconds())},
		{name: "shorter than the freshness", remember: time.Minute, wantMaxAge: 60},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := newLoginCompletionFixture(t)
			seedLoginCompletionProtocolFlows(t, fixture)
			stepUp := seedPasswordlessStepUp(t, fixture, func(record *sessionstate.StepUpRecord) {
				record.RememberTTL = tc.remember
			})
			fixture.refreshSession(t)

			writer := httptest.NewRecorder()

			rotated, _, err := fixture.session.CompletePasswordlessLogin(
				context.Background(), writer, stepUp, fixture.input(0), passwordlessFreshness,
			)
			if err != nil {
				t.Fatalf("complete passwordless login: %v", err)
			}

			if cookies := writer.Result().Cookies(); len(cookies) != 1 || cookies[0].MaxAge != tc.wantMaxAge {
				t.Fatalf("envelope cookie = %#v, want max age %d", cookies, tc.wantMaxAge)
			}

			anchor := rotated.Anchor.Value
			if anchor.Assurance.ExpiresAt.After(anchor.AbsoluteExpiresAt) {
				t.Fatalf("assurance expires %s after the session %s", anchor.Assurance.ExpiresAt, anchor.AbsoluteExpiresAt)
			}
		})
	}
}

// TestAbandonPasswordlessStepUpsOfFlowKeepsOtherStepUps pins that releasing one flow abandons only its
// passkey-pending step-ups.
func TestAbandonPasswordlessStepUpsOfFlowKeepsOtherStepUps(t *testing.T) {
	t.Parallel()

	fixture := newLoginCompletionFixture(t)
	seedLoginCompletionProtocolFlows(t, fixture)
	stepUp := seedPasswordlessStepUp(t, fixture, func(*sessionstate.StepUpRecord) {})
	fixture.refreshSession(t)

	if err := fixture.session.AbandonPasswordlessStepUpsOfFlow(
		context.Background(), sessionstate.Handle(strings.Repeat("Q", 43)),
	); err != nil {
		t.Fatalf("abandon step-ups of another flow: %v", err)
	}

	if !slices.Contains(fixture.session.Anchor.Value.StepUps, stepUp) {
		t.Fatal("step-up of another flow was abandoned")
	}

	if err := fixture.session.AbandonPasswordlessStepUpsOfFlow(context.Background(), fixture.flowHandle); err != nil {
		t.Fatalf("abandon step-ups of the flow: %v", err)
	}

	if slices.Contains(fixture.session.Anchor.Value.StepUps, stepUp) {
		t.Fatal("step-up of the flow is still indexed")
	}

	assertOldEnvelopeLoads(t, fixture)
}

// seedPasswordlessStepUp stores a passkey-pending step-up for the fixture identity on the fixture OIDC flow.
func seedPasswordlessStepUp(
	t *testing.T,
	fixture *loginCompletionFixture,
	mutate func(*sessionstate.StepUpRecord),
) sessionstate.Handle {
	t.Helper()

	handle := sessionstate.Handle(strings.Repeat("P", 43))
	record := passwordlessStepUpRecord(fixture.oldHandle, fixture.flowHandle, handle)
	mutate(&record)

	if _, err := fixture.session.Stores.CommitStepUp(context.Background(), sessionstate.CommitRequest[sessionstate.StepUpRecord]{
		Reference: sessionstate.Reference{Session: fixture.oldHandle, Record: handle}, Value: record,
		TTL: 5 * time.Minute,
	}); err != nil {
		t.Fatalf("seed passwordless step-up: %v", err)
	}

	return handle
}

// passwordlessStepUpRecord returns a passkey-pending step-up for the fixture identity on flow.
func passwordlessStepUpRecord(
	session sessionstate.Handle,
	flow sessionstate.Handle,
	handle sessionstate.Handle,
) sessionstate.StepUpRecord {
	return sessionstate.StepUpRecord{
		Record: sessionstate.Record{Handle: handle}, Session: session, Flow: flow,
		AuthOutcome: sessionstate.StepUpOutcomePasskeyPending, PendingIdentityReference: "identity-42",
		PendingIdentity: sessionstate.IdentitySummary{
			Account: "alice", Subject: "identity-42", DisplayName: "Alice", Protocol: "oidc",
		},
		RequestedLevel: 4, Scope: "oidc:client-a", RememberTTL: time.Hour,
		SupportedMethods: []string{definitions.MFAMethodPasswordless},
		MethodLevels:     map[string]int{definitions.MFAMethodWebAuthn: 3, definitions.MFAMethodPasswordless: 4},
	}
}
