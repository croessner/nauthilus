// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"errors"
	"net/http"

	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/gin-gonic/gin"
)

// completeCanonicalPasswordlessLogin verifies the security key of a passkey-pending step-up and completes the primary
// login with it: identity and passwordless assurance land in one session rotation, and the browser returns to the
// login page of the flow, which resumes it like after a password login. Decoys and rejected keys fail alike.
func (h *FrontendHandler) completeCanonicalPasswordlessLogin(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
	ceremony sessionstate.Handle,
) {
	method := definitions.MFAMethodPasswordless

	if err := h.verifyCanonicalWebAuthn(ctx, selection, ceremony, method); err != nil {
		h.answerCanonicalPasswordlessFailure(ctx, selection, err)

		return
	}

	rotated, err := h.completeCanonicalPasswordlessSession(ctx, selection)
	if err != nil {
		h.emitCanonicalMFAEvent(ctx, selection, method, mfaOutcomeStateError)
		h.answerLoginCompletionFailure(ctx, err)

		return
	}

	cookie.SetCanonicalSession(ctx, rotated)
	h.observeCanonicalWebAuthn(ctx, selection, true, nil)
	h.emitCanonicalMFAEvent(ctx, selection, method, mfaOutcomeVerified)
	stats.GetMetrics().GetIdpLoginsTotal().WithLabelValues("idp", "success").Inc()

	ctx.JSON(http.StatusOK, webAuthnFinishResponse{Redirect: h.passwordlessLoginTarget(ctx, rotated, selection.parent)})
}

// passwordlessLoginTarget returns where the browser continues after a passwordless login: the login page of a
// protocol flow, which resumes it, or the self-service portal. The passwordless proof is the fresh portal
// confirmation, so the portal opens right away; the rotated session already carries it, so a failed consume of the
// one-shot flow only leaves that flow to expire and still sends the browser to the portal.
func (h *FrontendHandler) passwordlessLoginTarget(
	ctx *gin.Context,
	rotated *cookie.CanonicalSession,
	parent *flowdomain.State,
) string {
	if parent.Type != flowdomain.FlowTypeSelfServiceLogin {
		return canonicalLoginFlowURL(ctx, parent.FlowID)
	}

	if target, err := h.consumeCanonicalSelfServiceLogin(ctx, rotated, parent.FlowID); err == nil {
		return target
	}

	return localizedMFARootPath(ctx, definitions.MFARoot+"/register/home")
}

// completeCanonicalPasswordlessSession rotates the session to the verified pending identity with the passwordless
// proof of its step-up.
func (h *FrontendHandler) completeCanonicalPasswordlessSession(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
) (*cookie.CanonicalSession, error) {
	identity := selection.identity
	rotated, _, err := selection.session.CompletePasswordlessLogin(
		ctx.Request.Context(), ctx.Writer, selection.stepUp.Value.Handle,
		cookie.LoginCompletionInput{
			Identity: canonicalLoginIdentityUpdate(identity, identity, selection.backendRef, selection.backendRef),
			Flow:     sessionstate.Handle(selection.parent.FlowID), Protocol: string(selection.parent.Protocol),
			NextStep: string(canonicalLoginCompletionStep(selection.parent)),
		},
		mfaAssuranceFreshness,
	)

	return rotated, err
}

// answerCanonicalPasswordlessFailure counts a rejected security key against the passwordless login, real or decoy
// alike. The last tolerated rejection ends the attempt and sends the browser back to the password form. A rejection
// that cannot be counted, or a login that cannot be released, fails closed with the answer of a state failure; every
// other failure gets the answer of an ordinary WebAuthn failure.
func (h *FrontendHandler) answerCanonicalPasswordlessFailure(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
	err error,
) {
	if errors.Is(err, core.ErrWebAuthnAssertionRejected) && !ctx.Writer.Written() {
		exhausted, recordErr := selection.session.RecordPasswordlessFailure(
			ctx.Request.Context(), selection.stepUp.Value.Handle, passwordlessFailureLimit,
		)

		switch {
		case recordErr != nil:
			err = recordErr
		case exhausted:
			if err = h.releasePasskeyPendingFlow(ctx, selection.session, selection.parent); err == nil {
				ctx.AbortWithStatusJSON(http.StatusUnauthorized, webAuthnFinishResponse{
					Redirect: canonicalLoginFlowURL(ctx, selection.parent.FlowID),
				})

				return
			}
		}
	}

	h.answerCanonicalWebAuthnFailure(ctx, err)
}
