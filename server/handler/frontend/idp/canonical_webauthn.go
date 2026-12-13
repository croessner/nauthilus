// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"errors"
	"net/http"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/frontend"
	"github.com/croessner/nauthilus/v4/server/idp"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/middleware/csrf"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/gin-gonic/gin"
)

const canonicalWebAuthnCeremonyParameter = "ceremony"

type canonicalWebAuthnBegin func(
	*gin.Context,
	canonicalMFASelectionState,
) (any, sessionstate.Handle, error)

type canonicalWebAuthnFinish func(
	*gin.Context,
	canonicalMFASelectionState,
	sessionstate.Handle,
) (*backend.User, error)

type canonicalWebAuthnBeginResponse struct {
	Options  any    `json:"options"`
	Ceremony string `json:"ceremony"`
}

// renderCanonicalWebAuthn renders one canonical, ticket-bound WebAuthn challenge.
func (h *FrontendHandler) renderCanonicalWebAuthn(ctx *gin.Context) {
	selection, err := h.canonicalWebAuthnSelection(ctx)
	if err != nil {
		ctx.AbortWithStatus(http.StatusConflict)

		return
	}

	data := h.basePageData(ctx)
	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "2FA Verification")
	data["WebAuthnVerifyMessage"] = frontend.GetLocalized(
		ctx,
		h.deps.Cfg,
		h.deps.Logger,
		"Please use your security key to login",
	)
	data["Submit"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Submit")
	data["Back"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Back")
	data["CSRFToken"] = csrf.Token(ctx)
	data["WebAuthnBeginEndpoint"] = currentFlowTicketURL(
		ctx,
		localizedPath(ctx, "/login/webauthn/begin"),
	)
	data["WebAuthnFinishEndpoint"] = currentFlowTicketURL(
		ctx,
		localizedPath(ctx, "/login/webauthn/finish"),
	)
	data["BackURL"] = canonicalTOTPBackURL(ctx, selection)
	data["JSInteractWithKey"] = frontend.GetLocalized(
		ctx,
		h.deps.Cfg,
		h.deps.Logger,
		"Please interact with your security key...",
	)
	data["JSCompletingLogin"] = frontend.GetLocalized(
		ctx,
		h.deps.Cfg,
		h.deps.Logger,
		"Completing login...",
	)
	data["JSUnknownError"] = frontend.GetLocalized(
		ctx,
		h.deps.Cfg,
		h.deps.Logger,
		"An unknown error occurred",
	)

	if selection.passkeyPending {
		h.applyPasswordlessVerifyData(ctx, data)
	}

	ctx.HTML(http.StatusOK, "idp_webauthn_verify.html", data)
}

// applyPasswordlessVerifyData words the security-key page of a passwordless login, real or decoy alike: the key and
// its PIN replace the password, and instead of the back link the page offers to sign in with the password, which
// abandons the passwordless login.
func (h *FrontendHandler) applyPasswordlessVerifyData(ctx *gin.Context, data gin.H) {
	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, passwordlessLoginLabel)
	data["WebAuthnVerifyMessage"] = frontend.GetLocalized(
		ctx, h.deps.Cfg, h.deps.Logger, "Confirm with your security key and its PIN",
	)
	data["PasswordlessCancelEndpoint"] = localizedPath(ctx, frontendPasswordlessCancelPath)
	data["PasswordlessCancelLabel"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Use password instead")
}

// LoginWebAuthnBegin creates one typed, parent-bound WebAuthn ceremony.
func (h *FrontendHandler) LoginWebAuthnBegin(ctx *gin.Context) {
	selection, err := h.canonicalWebAuthnSelection(ctx)
	if err != nil {
		ctx.AbortWithStatus(http.StatusConflict)

		return
	}

	// A passwordless ceremony needs no password, so each one spends the per-IP passwordless budget; decoys alike.
	if selection.passkeyPending && !h.allowPasswordlessCeremony(ctx) {
		ctx.AbortWithStatus(http.StatusTooManyRequests)

		return
	}

	begin := h.canonicalWebAuthnBegin
	if begin == nil {
		begin = h.beginCanonicalWebAuthn
	}

	options, ceremony, err := begin(ctx, selection)
	if err != nil {
		if h.deps != nil && h.deps.Logger != nil {
			level.Warn(h.deps.Logger).Log(
				definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
				definitions.LogKeyMsg, "WebAuthn login ceremony could not be started",
				definitions.LogKeyError, err,
			)
		}

		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return
	}

	ctx.JSON(http.StatusOK, canonicalWebAuthnBeginResponse{
		Options:  options,
		Ceremony: string(ceremony),
	})
}

// completeCanonicalWebAuthn verifies one typed ceremony and commits its step-up proof.
//
//nolint:gocyclo,funlen // WebAuthn completion keeps ceremony consume, step-up publication, and resume ordered.
func (h *FrontendHandler) completeCanonicalWebAuthn(ctx *gin.Context) {
	selection, err := h.canonicalWebAuthnSelection(ctx)
	if err != nil {
		ctx.AbortWithStatus(http.StatusConflict)

		return
	}

	ceremony, err := sessionstate.ParseHandle(ctx.Query(canonicalWebAuthnCeremonyParameter))
	if err != nil {
		ctx.AbortWithStatus(http.StatusBadRequest)

		return
	}

	if selection.passkeyPending {
		h.completeCanonicalPasswordlessLogin(ctx, selection, ceremony)

		return
	}

	// The proof method follows the bound availability: a ceremony that had to verify the user earns passwordless.
	method := selection.webAuthnMethod()

	if err = h.verifyCanonicalWebAuthn(ctx, selection, ceremony); err != nil {
		h.answerCanonicalWebAuthnFailure(ctx, err)

		return
	}

	if err = selection.session.RefreshAnchor(ctx.Request.Context()); err != nil {
		h.emitCanonicalMFAEvent(ctx, selection, method, mfaOutcomeStateError)
		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return
	}

	if h.completeCanonicalFailLatchedMFA(ctx, selection, method) {
		return
	}

	completion, completed := h.completeCanonicalStepUp(ctx, selection, method)
	if !completed {
		return
	}

	target, selfService, err := canonicalSelfServiceCompletionTarget(ctx, completion)
	if err != nil {
		h.answerCanonicalResumeConflict(ctx, selection, method)

		return
	}

	if !selfService {
		target, err = canonicalWebAuthnResumeTarget(ctx, selection)
		if err != nil {
			h.answerCanonicalResumeConflict(ctx, selection, method)

			return
		}
	}

	h.observeCanonicalWebAuthn(ctx, selection, true, nil)
	h.emitCanonicalMFAEvent(ctx, selection, method, mfaOutcomeVerified)
	stats.GetMetrics().GetIdpLoginsTotal().WithLabelValues("idp", "success").Inc()

	ctx.JSON(http.StatusOK, webAuthnFinishResponse{Redirect: target})
}

// verifyCanonicalWebAuthn verifies the assertion of one bound ceremony and reports a failure to metrics and events;
// the caller answers it. A decoy step-up fails even when its verification passed.
func (h *FrontendHandler) verifyCanonicalWebAuthn(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
	ceremony sessionstate.Handle,
) error {
	finish := h.canonicalWebAuthnFinish
	if finish == nil {
		finish = h.finishCanonicalWebAuthn
	}

	_, err := finish(ctx, selection, ceremony)
	if err == nil && selection.passkeyPending && selection.stepUp.Value.Decoy {
		err = core.ErrWebAuthnAssertionRejected
	}

	if err != nil {
		h.observeCanonicalWebAuthn(ctx, selection, false, err)
		h.emitCanonicalMFAEvent(ctx, selection, selection.webAuthnMethod(), canonicalWebAuthnFailureOutcome(err))
	}

	return err
}

// canonicalWebAuthnSelection requires WebAuthn on one incomplete typed step-up.
func (h *FrontendHandler) canonicalWebAuthnSelection(ctx *gin.Context) (canonicalMFASelectionState, error) {
	selection, err := h.canonicalMFASelection(ctx)
	if err != nil {
		return canonicalMFASelectionState{}, err
	}

	if !selection.availability.haveWebAuthn {
		return canonicalMFASelectionState{}, sessionstate.ErrBindingMismatch
	}

	return selection, nil
}

// answerCanonicalWebAuthnFailure answers a failed WebAuthn completion that has not answered yet: a rejected login
// assertion or registration response gets its generic message, every other failure a temporary error. Library and
// backend text never reach the browser.
func (h *FrontendHandler) answerCanonicalWebAuthnFailure(ctx *gin.Context, err error) {
	if ctx.Writer.Written() {
		return
	}

	switch {
	case errors.Is(err, core.ErrWebAuthnAssertionRejected):
		core.AnswerRejectedWebAuthnLogin(ctx, h.deps.Auth())
	case errors.Is(err, core.ErrWebAuthnRegistrationRejected):
		core.AnswerRejectedWebAuthnRegistration(ctx, h.deps.Auth())
	default:
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
	}
}

// beginCanonicalWebAuthn resolves the typed identity and stores one bound ceremony. A passwordless login pads the
// allow list with fillers, so real and decoy step-ups send lists of the same shape.
func (h *FrontendHandler) beginCanonicalWebAuthn(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
) (any, sessionstate.Handle, error) {
	user, err := h.canonicalWebAuthnCeremonyUser(ctx, selection)
	if err != nil {
		return nil, "", err
	}

	options, ceremony, err := core.BeginCanonicalWebAuthnLogin(
		ctx.Request.Context(),
		selection.session,
		canonicalMFABoundFlow(selection),
		selection.identity.Reference,
		canonicalMFAProtocol(selection),
		user,
		selection.availability.webAuthnUserVerification,
	)
	if err != nil || !selection.passkeyPending {
		return options, ceremony, err
	}

	options.Response.AllowedCredentials = h.canonicalPasskeyFillers(ctx, selection).pad(
		options.Response.AllowedCredentials,
	)

	return options, ceremony, nil
}

// canonicalWebAuthnCeremonyUser resolves the WebAuthn user of a login ceremony: the bound identity's backend user,
// or for a decoy step-up a user that holds only fillers. A decoy still runs the backend lookup of its account name,
// so its ceremony takes about as long as that of an existing account; the result is discarded, but a backend failure
// fails the decoy like it fails a real ceremony.
func (h *FrontendHandler) canonicalWebAuthnCeremonyUser(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
) (*backend.User, error) {
	if selection.passkeyPending && selection.stepUp.Value.Decoy {
		_, err := h.getUserBackendDataForIdentity(ctx, newBackendDataLookupRequest(
			selection.identity.Account, selection.backendRef, canonicalMFAProtocolContext(selection, "", false),
		))
		if err != nil && !errors.Is(err, idp.ErrMFAIdentityUnknown) {
			return nil, err
		}

		return h.canonicalPasskeyFillers(ctx, selection).decoyUser(selection.identity), nil
	}

	data, err := h.canonicalWebAuthnBackendData(ctx, selection)
	if err != nil {
		return nil, err
	}

	return data.WebAuthnUser, nil
}

// canonicalPasskeyFillers returns the fillers of the bound account on the relying party that serves ctx.
func (h *FrontendHandler) canonicalPasskeyFillers(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
) passkeyFillers {
	return newPasskeyFillers(selection.session, h.webAuthnRelyingParty(ctx), selection.identity.Account)
}

// finishCanonicalWebAuthn verifies one bound ceremony without legacy cookie state.
func (h *FrontendHandler) finishCanonicalWebAuthn(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
	ceremony sessionstate.Handle,
) (*backend.User, error) {
	if selection.passkeyPending && selection.stepUp.Value.Decoy {
		user, err := h.canonicalWebAuthnCeremonyUser(ctx, selection)
		if err != nil {
			return nil, err
		}

		return nil, core.CompleteCanonicalWebAuthnDecoyLogin(ctx, canonicalWebAuthnLoginBinding(selection, ceremony, user))
	}

	data, err := h.canonicalWebAuthnBackendData(ctx, selection)
	if err != nil {
		return nil, err
	}

	return core.CompleteCanonicalWebAuthnLogin(
		ctx, canonicalWebAuthnLoginBinding(selection, ceremony, data.WebAuthnUser), data.AuthState,
		selection.availability.webAuthnUserVerification,
	)
}

// canonicalWebAuthnLoginBinding binds a login ceremony to the flow, identity and protocol of selection.
func canonicalWebAuthnLoginBinding(
	selection canonicalMFASelectionState,
	ceremony sessionstate.Handle,
	user *backend.User,
) core.CanonicalWebAuthnLoginBinding {
	return core.CanonicalWebAuthnLoginBinding{
		Session: selection.session, User: user, Ceremony: ceremony, Flow: canonicalMFABoundFlow(selection),
		Identity: selection.identity.Reference, Protocol: canonicalMFAProtocol(selection),
	}
}

// canonicalWebAuthnBackendData resolves the exact typed identity and authority binding.
func (h *FrontendHandler) canonicalWebAuthnBackendData(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
) (*UserBackendData, error) {
	data, err := h.getUserBackendDataForIdentity(
		ctx,
		newBackendDataLookupRequest(
			selection.identity.Account,
			selection.backendRef,
			canonicalMFAProtocolContext(selection, "", false),
		),
	)
	if err != nil {
		return nil, err
	}

	if data == nil || data.AuthState == nil || data.WebAuthnUser == nil ||
		data.Username != selection.identity.Account || data.UniqueUserID != selection.identity.Reference {
		return nil, sessionstate.ErrBindingMismatch
	}

	return data, nil
}

// canonicalWebAuthnResumeTarget resolves one safe typed protocol continuation for JSON clients.
func canonicalWebAuthnResumeTarget(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
) (string, error) {
	decision, err := flowdomain.NewProtocolAggregate(
		selection.session.Stores,
		selection.session.Handle,
		0,
	).Resume(ctx.Request.Context(), selection.parent.FlowID)
	if err != nil {
		return "", err
	}

	if decision.RedirectURI == flowdomain.FlowMetadataResumeTargetDeviceCodeComplete {
		return "", sessionstate.ErrBindingMismatch
	}

	target := safeLocalIDPResumeTarget(decision.RedirectURI)
	if target == "" || isLoginSelfResume(ctx.Request.URL.Path, target) {
		return "", sessionstate.ErrBindingMismatch
	}

	return target, nil
}

// observeCanonicalWebAuthn records bounded success or failure telemetry.
func (h *FrontendHandler) observeCanonicalWebAuthn(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
	success bool,
	err error,
) {
	h.observeCanonicalMFA(
		ctx, selection, selection.webAuthnMethod(), "WebAuthn verification failed", success, err,
	)
}
