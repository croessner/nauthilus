// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package cookie

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
)

// passwordlessFailureRetries bounds the optimistic retries of one failure count against concurrent writers.
const passwordlessFailureRetries = 3

// CompletePasswordlessLogin completes the primary login with the verified security-key proof of one passkey-pending
// step-up. The rotation publishes the identity and the passwordless assurance in one commit, uses the remembered
// lifetime the step-up carries (input.RememberTTL is ignored) and leaves the step-up behind for the revocation of the
// old session, so a replay fails. Any failure keeps the step-up and the anonymous session. Decoys never complete.
func (s *CanonicalSession) CompletePasswordlessLogin(
	ctx context.Context,
	writer http.ResponseWriter,
	handle sessionstate.Handle,
	input LoginCompletionInput,
	freshness time.Duration,
) (*CanonicalSession, StepUpCompletion, error) {
	if writer == nil || freshness <= 0 {
		return nil, StepUpCompletion{}, sessionstate.ErrBindingMismatch
	}

	if err := s.RefreshAnchor(ctx); err != nil {
		return nil, StepUpCompletion{}, err
	}

	loaded, err := s.loadPendingIdentityStepUp(ctx, handle, sessionstate.StepUpOutcomePasskeyPending)
	if err != nil {
		return nil, StepUpCompletion{}, err
	}

	stepUp := loaded.Value
	if stepUp.Decoy || stepUp.Flow != input.Flow ||
		!slices.Contains(stepUp.SupportedMethods, definitions.MFAMethodPasswordless) ||
		stepUp.PendingIdentityReference != input.Identity.Reference ||
		stepUp.PendingIdentity.Account != input.Identity.Account {
		return nil, StepUpCompletion{}, sessionstate.ErrBindingMismatch
	}

	update, err := s.prepareStepUpCompletion(stepUp, definitions.MFAMethodPasswordless, freshness)
	if err != nil {
		return nil, StepUpCompletion{}, err
	}

	input.RememberTTL = stepUp.RememberTTL
	input.assurance = update.anchor.Assurance

	rotated, err := s.CompleteLogin(ctx, writer, input)
	if err != nil {
		return nil, StepUpCompletion{}, err
	}

	return rotated, update.completion, nil
}

// AbandonPasswordlessStepUp consumes one passkey-pending step-up, real or decoy, without authenticating: the user
// cancelled the passwordless login or ran out of attempts.
func (s *CanonicalSession) AbandonPasswordlessStepUp(
	ctx context.Context,
	handle sessionstate.Handle,
) (StepUpCompletion, error) {
	consumed, err := s.consumePendingIdentityStepUp(ctx, handle, sessionstate.StepUpOutcomePasskeyPending, nil)
	if err != nil {
		return StepUpCompletion{}, err
	}

	return StepUpCompletion{Handle: consumed.Handle, Flow: consumed.Flow, Scope: consumed.Scope}, nil
}

// AbandonPasswordlessStepUpsOfFlow abandons every passkey-pending step-up of flow, real or decoy, so the flow can
// return to the password form even when the browser lost the step-up ticket. Step-ups of other flows and outcomes stay.
func (s *CanonicalSession) AbandonPasswordlessStepUpsOfFlow(ctx context.Context, flow sessionstate.Handle) error {
	if flow == "" {
		return sessionstate.ErrBindingMismatch
	}

	if err := s.RefreshAnchor(ctx); err != nil {
		return err
	}

	for _, handle := range slices.Clone(s.Anchor.Value.StepUps) {
		loaded, err := s.loadPendingIdentityStepUp(ctx, handle, sessionstate.StepUpOutcomePasskeyPending)
		if err != nil || loaded.Value.Flow != flow {
			continue
		}

		if _, err = s.AbandonPasswordlessStepUp(ctx, handle); err != nil && !errors.Is(err, sessionstate.ErrNotFound) {
			return err
		}
	}

	return nil
}

// RecordPasswordlessFailure counts one rejected proof of a passkey-pending step-up, real or decoy alike. When the
// count reaches limit, the step-up is abandoned and exhausted is true. Concurrent writers are retried a bounded number
// of times so that parallel failures are all counted; the anchor is reloaded for later commits of the request.
func (s *CanonicalSession) RecordPasswordlessFailure(
	ctx context.Context,
	handle sessionstate.Handle,
	limit int,
) (exhausted bool, err error) {
	if limit <= 0 {
		return false, sessionstate.ErrBindingMismatch
	}

	for range passwordlessFailureRetries {
		exhausted, err = s.recordPasswordlessFailureOnce(ctx, handle, limit)
		if !errors.Is(err, sessionstate.ErrRevisionConflict) {
			return exhausted, err
		}

		if err = s.RefreshAnchor(ctx); err != nil {
			return false, err
		}
	}

	return false, sessionstate.ErrRevisionConflict
}

// recordPasswordlessFailureOnce applies one optimistic failure count against the loaded step-up revision.
func (s *CanonicalSession) recordPasswordlessFailureOnce(
	ctx context.Context,
	handle sessionstate.Handle,
	limit int,
) (bool, error) {
	loaded, err := s.loadPendingIdentityStepUp(ctx, handle, sessionstate.StepUpOutcomePasskeyPending)
	if err != nil {
		return false, err
	}

	stepUp := loaded.Value
	if stepUp.FailedAttempts+1 >= limit {
		_, err = s.AbandonPasswordlessStepUp(ctx, handle)

		return err == nil, err
	}

	ttl := stepUp.ExpiresAt.Sub(s.clock.Now().UTC())
	if ttl <= 0 {
		return false, sessionstate.ErrExpired
	}

	stepUp.FailedAttempts++

	if _, err = s.Stores.CommitStepUp(ctx, sessionstate.CommitRequest[sessionstate.StepUpRecord]{
		Reference:        sessionstate.Reference{Session: s.Handle, Record: handle},
		ExpectedRevision: loaded.Revision, Value: stepUp, TTL: ttl,
	}); err != nil {
		return false, err
	}

	return false, s.RefreshAnchor(ctx)
}
