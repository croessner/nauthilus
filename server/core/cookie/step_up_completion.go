// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package cookie

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/sessionstate"
)

// StepUpCompletion identifies the parent protocol flow released by one committed proof.
type StepUpCompletion struct {
	Handle               sessionstate.Handle
	Flow                 sessionstate.Handle
	SelfServiceOperation string
	Method               string
	Scope                string
	Level                int
	ProvenAt             time.Time
	FreshUntil           time.Time
}

// ConsumeFailLatchedStepUp terminalizes one delayed-response proof without authenticating the browser session.
func (s *CanonicalSession) ConsumeFailLatchedStepUp(
	ctx context.Context,
	handle sessionstate.Handle,
	method string,
) (StepUpCompletion, error) {
	method = strings.TrimSpace(method)
	if method == "" {
		return StepUpCompletion{}, sessionstate.ErrBindingMismatch
	}

	consumed, err := s.consumePendingIdentityStepUp(
		ctx, handle, sessionstate.StepUpOutcomeFailLatched,
		func(stepUp sessionstate.StepUpRecord) error {
			if !slices.Contains(stepUp.SupportedMethods, method) {
				return sessionstate.ErrBindingMismatch
			}

			return nil
		},
	)
	if err != nil {
		return StepUpCompletion{}, err
	}

	return StepUpCompletion{
		Handle: consumed.Handle, Flow: consumed.Flow, Method: method,
		Scope: consumed.Scope, Level: consumed.RequestedLevel,
	}, nil
}

// consumePendingIdentityStepUp deletes one step-up of an anonymous session that binds a pending identity with the
// given outcome, after check accepted it. The anchor is reloaded, so later commits see the revision the delete left.
func (s *CanonicalSession) consumePendingIdentityStepUp(
	ctx context.Context,
	handle sessionstate.Handle,
	outcome string,
	check func(sessionstate.StepUpRecord) error,
) (sessionstate.StepUpRecord, error) {
	loaded, err := s.loadPendingIdentityStepUp(ctx, handle, outcome)
	if err != nil {
		return sessionstate.StepUpRecord{}, err
	}

	if check != nil {
		if err = check(loaded.Value); err != nil {
			return sessionstate.StepUpRecord{}, err
		}
	}

	consumed, err := s.Stores.ConsumeStepUp(ctx, sessionstate.DeleteRequest{
		Reference:        sessionstate.Reference{Session: s.Handle, Record: handle},
		ExpectedRevision: loaded.Revision,
	})
	if err != nil {
		return sessionstate.StepUpRecord{}, err
	}

	anchor, err := s.Stores.Session.Load(ctx, sessionstate.Reference{Session: s.Handle, Record: s.Handle})
	if err != nil {
		return sessionstate.StepUpRecord{}, err
	}

	s.Anchor = anchor

	return consumed.Value, nil
}

// loadPendingIdentityStepUp loads one open step-up of this anonymous session that binds a pending identity with the
// given outcome on a protocol flow.
//
//nolint:gocyclo // Pending-identity loads validate the full non-authenticating state in one place.
func (s *CanonicalSession) loadPendingIdentityStepUp(
	ctx context.Context,
	handle sessionstate.Handle,
	outcome string,
) (sessionstate.Versioned[sessionstate.StepUpRecord], error) {
	var none sessionstate.Versioned[sessionstate.StepUpRecord]

	if s == nil || s.Stores == nil || s.clock == nil || s.Handle == "" || handle == "" ||
		s.Anchor.Value.Authenticated || s.Anchor.Value.IdentityReference != "" || s.Anchor.Value.Assurance.Level != 0 ||
		!slices.Contains(s.Anchor.Value.StepUps, handle) {
		return none, sessionstate.ErrBindingMismatch
	}

	loaded, err := s.Stores.StepUp.Load(ctx, sessionstate.Reference{Session: s.Handle, Record: handle})
	if err != nil {
		return none, err
	}

	stepUp := loaded.Value
	if stepUp.Completed || stepUp.AuthOutcome != outcome || stepUp.Flow == "" ||
		strings.TrimSpace(stepUp.SelfServiceOperation) != "" || stepUp.PendingIdentityReference == "" ||
		stepUp.PendingIdentity.Subject != stepUp.PendingIdentityReference {
		return none, sessionstate.ErrBindingMismatch
	}

	return loaded, nil
}

// CompleteStepUp atomically marks one typed challenge complete and publishes its session assurance.
func (s *CanonicalSession) CompleteStepUp(
	ctx context.Context,
	handle sessionstate.Handle,
	method string,
	freshness time.Duration,
) (StepUpCompletion, error) {
	if err := validateAssuranceSession(s); err != nil {
		return StepUpCompletion{}, err
	}

	method = strings.TrimSpace(method)
	if handle == "" || method == "" || freshness <= 0 {
		return StepUpCompletion{}, sessionstate.ErrBindingMismatch
	}

	loaded, err := s.Stores.StepUp.Load(ctx, sessionstate.Reference{Session: s.Handle, Record: handle})
	if err != nil {
		return StepUpCompletion{}, err
	}

	// Step-ups that verify a pending identity complete only through their own outcome-specific paths.
	if loaded.Value.AuthOutcome != "" || loaded.Value.Decoy {
		return StepUpCompletion{}, sessionstate.ErrBindingMismatch
	}

	update, err := s.prepareStepUpCompletion(loaded.Value, method, freshness)
	if err != nil {
		return StepUpCompletion{}, err
	}

	receipt, err := s.Stores.Commit(ctx, sessionstate.TransactionRequest{
		Session: &sessionstate.CommitRequest[sessionstate.SessionAnchor]{
			Reference:        sessionstate.Reference{Session: s.Handle, Record: s.Handle},
			ExpectedRevision: s.Anchor.Revision, Value: update.anchor, TTL: update.anchorTTL,
		},
		StepUp: []sessionstate.CommitRequest[sessionstate.StepUpRecord]{
			{
				Reference:        sessionstate.Reference{Session: s.Handle, Record: handle},
				ExpectedRevision: loaded.Revision, Value: update.stepUp, TTL: update.stepUpTTL,
			},
		},
	})
	if err != nil {
		return StepUpCompletion{}, fmt.Errorf("canonical step-up completion: %w", err)
	}

	update.anchor.Revision = receipt.Revision
	s.Anchor = sessionstate.Versioned[sessionstate.SessionAnchor]{Value: update.anchor, Revision: receipt.Revision}

	return update.completion, nil
}

type stepUpCompletionUpdate struct {
	anchor     sessionstate.SessionAnchor
	stepUp     sessionstate.StepUpRecord
	completion StepUpCompletion
	anchorTTL  time.Duration
	stepUpTTL  time.Duration
}

func (s *CanonicalSession) prepareStepUpCompletion(
	stepUp sessionstate.StepUpRecord,
	method string,
	freshness time.Duration,
) (stepUpCompletionUpdate, error) {
	selfServiceOperation := strings.TrimSpace(stepUp.SelfServiceOperation)
	if stepUp.Completed || (stepUp.Flow == "") == (selfServiceOperation == "") ||
		stepUp.RequestedLevel <= 0 || strings.TrimSpace(stepUp.Scope) == "" ||
		len(stepUp.SupportedMethods) > 0 && !slices.Contains(stepUp.SupportedMethods, method) {
		return stepUpCompletionUpdate{}, sessionstate.ErrBindingMismatch
	}

	assuranceLevel := stepUp.RequestedLevel
	if len(stepUp.MethodLevels) > 0 {
		methodLevel, ok := stepUp.MethodLevels[method]
		if !ok || methodLevel < stepUp.RequestedLevel {
			return stepUpCompletionUpdate{}, sessionstate.ErrBindingMismatch
		}

		assuranceLevel = methodLevel
	}

	now := s.clock.Now().UTC()

	freshUntil := now.Add(freshness)
	if freshUntil.After(s.Anchor.Value.AbsoluteExpiresAt) {
		freshUntil = s.Anchor.Value.AbsoluteExpiresAt
	}

	anchorTTL := s.Anchor.Value.ExpiresAt.Sub(now)

	stepUpTTL := stepUp.ExpiresAt.Sub(now)
	if !freshUntil.After(now) || anchorTTL <= 0 || stepUpTTL <= 0 {
		return stepUpCompletionUpdate{}, sessionstate.ErrExpired
	}

	anchor := s.Anchor.Value
	anchor.Assurance = sessionstate.AssuranceSummary{
		Level: assuranceLevel, Method: method, Scope: stepUp.Scope,
		ProvenAt: now, ExpiresAt: freshUntil,
	}
	stepUp.ProofMethod = method
	stepUp.CompletedAt = now
	stepUp.FreshUntil = freshUntil
	stepUp.Completed = true

	return stepUpCompletionUpdate{
		anchor: anchor, stepUp: stepUp, anchorTTL: anchorTTL, stepUpTTL: stepUpTTL,
		completion: StepUpCompletion{
			Handle: stepUp.Handle, Flow: stepUp.Flow, SelfServiceOperation: selfServiceOperation,
			Method: method, Scope: stepUp.Scope, Level: assuranceLevel,
			ProvenAt: now, FreshUntil: freshUntil,
		},
	}, nil
}
