// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"errors"
	"testing"

	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
)

// TestCanonicalPendingIdentitySelectionBinding pins the binding rules between an unauthenticated session, a
// pending-identity step-up and its parent flow.
func TestCanonicalPendingIdentitySelectionBinding(t *testing.T) {
	cases := []struct {
		mutate        func(stepUp *sessionstate.StepUpRecord, parent *flowdomain.State, session *cookie.CanonicalSession)
		name          string
		authenticated bool
		wantErr       bool
	}{
		{name: "bound", mutate: func(*sessionstate.StepUpRecord, *flowdomain.State, *cookie.CanonicalSession) {}},
		{name: "authenticated session", authenticated: true, wantErr: true,
			mutate: func(*sessionstate.StepUpRecord, *flowdomain.State, *cookie.CanonicalSession) {}},
		{name: "parent outcome differs", wantErr: true,
			mutate: func(_ *sessionstate.StepUpRecord, parent *flowdomain.State, _ *cookie.CanonicalSession) {
				parent.AuthOutcome = flowdomain.AuthOutcomeUnknown
			}},
		{name: "padded step-up outcome", wantErr: true,
			mutate: func(stepUp *sessionstate.StepUpRecord, _ *flowdomain.State, _ *cookie.CanonicalSession) {
				stepUp.AuthOutcome = " " + sessionstate.StepUpOutcomeFailLatched
			}},
		{name: "session already has assurance", wantErr: true,
			mutate: func(_ *sessionstate.StepUpRecord, _ *flowdomain.State, session *cookie.CanonicalSession) {
				session.Anchor.Value.Assurance.Level = 1
			}},
		{name: "pending subject differs", wantErr: true,
			mutate: func(stepUp *sessionstate.StepUpRecord, _ *flowdomain.State, _ *cookie.CanonicalSession) {
				stepUp.PendingIdentity.Subject = "other"
			}},
		{name: "pending protocol differs", wantErr: true,
			mutate: func(stepUp *sessionstate.StepUpRecord, _ *flowdomain.State, _ *cookie.CanonicalSession) {
				stepUp.PendingIdentity.Protocol = string(flowdomain.FlowProtocolSAML)
			}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stepUp, parent, session := pendingIdentitySelectionFixture()

			tc.mutate(&stepUp, parent, session)

			selection, err := canonicalPendingIdentitySelection(
				session, sessionstate.Versioned[sessionstate.StepUpRecord]{Value: stepUp}, parent, tc.authenticated,
			)
			if tc.wantErr {
				if !errors.Is(err, sessionstate.ErrBindingMismatch) {
					t.Fatalf("error = %v, want binding mismatch", err)
				}

				return
			}

			if err != nil || !selection.failLatched || selection.passkeyPending || selection.identity.Account != "alice" ||
				selection.identity.Reference != "uid-1" {
				t.Fatalf("selection = %+v, error = %v, want bound fail-latched selection for alice", selection, err)
			}
		})
	}
}

// TestCanonicalPasskeyPendingSelectionRequiresUserVerifiedSecurityKey pins that a passwordless login binds its pending
// identity like a fail-latched step-up and offers only the security key with user verification.
func TestCanonicalPasskeyPendingSelectionRequiresUserVerifiedSecurityKey(t *testing.T) {
	stepUp, parent, session := pendingIdentitySelectionFixture()
	stepUp.AuthOutcome = sessionstate.StepUpOutcomePasskeyPending
	stepUp.SupportedMethods = []string{definitions.MFAMethodPasswordless}
	stepUp.RequestedLevel = 4
	parent.AuthOutcome = flowdomain.AuthOutcomePasskeyPending

	selection, err := canonicalPendingIdentitySelection(
		session, sessionstate.Versioned[sessionstate.StepUpRecord]{Value: stepUp}, parent, false,
	)
	if err != nil || !selection.passkeyPending || selection.failLatched {
		t.Fatalf("selection = %+v, error = %v, want passkey-pending selection", selection, err)
	}

	if availability := selection.availability; !availability.haveWebAuthn || !availability.webAuthnUserVerification ||
		availability.haveTOTP || availability.haveRecoveryCodes {
		t.Fatalf("passkey-pending availability = %#v, want the security key with user verification", availability)
	}

	parent.AuthOutcome = flowdomain.AuthOutcomeFailLatched
	if _, err = canonicalPendingIdentitySelection(
		session, sessionstate.Versioned[sessionstate.StepUpRecord]{Value: stepUp}, parent, false,
	); !errors.Is(err, sessionstate.ErrBindingMismatch) {
		t.Fatalf("passkey-pending step-up bound a fail-latched parent: %v", err)
	}
}

// pendingIdentitySelectionFixture returns a fail-latched step-up, its parent flow and an unauthenticated session
// that bind each other.
func pendingIdentitySelectionFixture() (sessionstate.StepUpRecord, *flowdomain.State, *cookie.CanonicalSession) {
	stepUp := sessionstate.StepUpRecord{
		AuthOutcome: sessionstate.StepUpOutcomeFailLatched, PendingIdentityReference: "uid-1",
		PendingIdentity: sessionstate.IdentitySummary{
			Account: "alice", Subject: "uid-1", Protocol: string(flowdomain.FlowProtocolOIDC),
		},
		SupportedMethods: []string{definitions.MFAMethodTOTP}, RequestedLevel: 1,
	}
	parent := &flowdomain.State{Protocol: flowdomain.FlowProtocolOIDC, AuthOutcome: flowdomain.AuthOutcomeFailLatched}

	return stepUp, parent, &cookie.CanonicalSession{}
}
