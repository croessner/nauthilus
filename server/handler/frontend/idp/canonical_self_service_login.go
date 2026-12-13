// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/croessner/nauthilus/v4/server/core/cookie"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
)

const canonicalSelfServiceLoginTTL = 10 * time.Minute

// errCanonicalSelfServiceLoginIncomplete reports a self-service login flow that cannot be consumed: missing, or not
// completed with its server-owned portal target.
var errCanonicalSelfServiceLoginIncomplete = errors.New("canonical self-service login: flow not completed")

// CanonicalSelfServiceLoginMiddleware starts a bounded primary login for anonymous MFA portal requests.
func (h *FrontendHandler) CanonicalSelfServiceLoginMiddleware() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		session := cookie.GetCanonicalSession(ctx)
		if session == nil {
			ctx.AbortWithStatus(http.StatusServiceUnavailable)

			return
		}

		if identity, authenticated := session.Identity(); authenticated {
			if h.requireCanonicalSelfServiceAssurance(ctx, session, identity) {
				return
			}

			ctx.Set(canonicalAuthenticatedViewContextKey, true)
			ctx.Next()

			return
		}

		target, err := h.startOrResumeCanonicalSelfServiceLogin(ctx, session)
		if err != nil {
			ctx.AbortWithStatus(http.StatusServiceUnavailable)

			return
		}

		ctx.Redirect(http.StatusFound, target)
		ctx.Abort()
	}
}

// requireCanonicalSelfServiceAssurance starts a portal-entry challenge when an enrolled factor exists.
func (h *FrontendHandler) requireCanonicalSelfServiceAssurance(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	identity cookie.SessionIdentity,
) bool {
	if canonicalSessionHasFreshSelfServiceAssurance(session) {
		return false
	}

	resolver := h.canonicalMFAAvailabilityResolver
	if resolver == nil {
		resolver = h.resolveCanonicalMFAAvailability
	}

	availability, err := resolver(ctx, session, identity, nil, nil)
	if err != nil {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return true
	}

	supportedMethods := canonicalAvailabilityMethods(availability)
	if len(supportedMethods) == 0 {
		return false
	}

	handle, err := beginCanonicalSelfServiceStepUp(
		ctx, session, mfaSelfServiceActionPortalEntry, supportedMethods,
		h.canonicalGlobalMFAMethodLevels(), "", "",
	)
	if err != nil {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return true
	}

	ctx.Redirect(http.StatusFound, flowdomain.AppendTicket(h.getMFASelectPath(ctx), string(handle)))
	ctx.Abort()

	return true
}

// startOrResumeCanonicalSelfServiceLogin reuses one matching live flow or creates a new isolated flow.
func (h *FrontendHandler) startOrResumeCanonicalSelfServiceLogin(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
) (string, error) {
	if h == nil || ctx == nil || session == nil || session.Stores == nil {
		return "", fmt.Errorf("canonical self-service login: unavailable")
	}

	loginTarget := localizedPath(ctx, frontendLoginPath)
	resumeTarget := localizedPath(ctx, frontendSelfServiceHomePath)
	store := flowdomain.NewTypedStore(
		session.Stores,
		session.Handle,
		flowdomain.FlowProtocolInternal,
		canonicalSelfServiceLoginTTL,
	)

	for _, handle := range session.Anchor.Value.SelfServiceFlows {
		state, err := store.Load(ctx.Request.Context(), string(handle))
		if err != nil {
			return "", fmt.Errorf("canonical self-service login: load pending flow: %w", err)
		}

		// A re-entered portal abandons a passwordless login the flow still waits for, so the flow serves again.
		if state.AuthOutcome == flowdomain.AuthOutcomePasskeyPending &&
			canonicalSelfServiceLoginAt(state, loginTarget, resumeTarget) {
			if err = h.releasePasskeyPendingFlow(ctx, session, state); err != nil {
				return "", fmt.Errorf("canonical self-service login: release passwordless login: %w", err)
			}
		}

		if reusableCanonicalSelfServiceLogin(state, loginTarget, resumeTarget) {
			return flowdomain.AppendTicket(loginTarget, state.FlowID), nil
		}

		if err = store.Delete(ctx.Request.Context(), state.FlowID); err != nil {
			return "", fmt.Errorf("canonical self-service login: retire pending flow: %w", err)
		}
	}

	return startCanonicalSelfServiceLogin(
		ctx.Request.Context(), session, store, loginTarget, resumeTarget,
	)
}

// reusableCanonicalSelfServiceLogin validates one pending flow against its server-derived route targets.
func reusableCanonicalSelfServiceLogin(state *flowdomain.State, loginTarget string, resumeTarget string) bool {
	return canonicalSelfServiceLoginAt(state, loginTarget, resumeTarget) &&
		state.AuthOutcome == flowdomain.AuthOutcomeUnknown
}

// canonicalSelfServiceLoginAt reports whether state is a self-service flow at its login step with the given
// server-derived route targets, whatever the login waits for.
func canonicalSelfServiceLoginAt(state *flowdomain.State, loginTarget string, resumeTarget string) bool {
	return state != nil && state.Type == flowdomain.FlowTypeSelfServiceLogin &&
		state.Protocol == flowdomain.FlowProtocolInternal && state.CurrentStep == flowdomain.FlowStepLogin &&
		state.ReturnTarget == loginTarget && state.Metadata[flowdomain.FlowMetadataResumeTarget] == resumeTarget
}

// startCanonicalSelfServiceLogin creates one typed internal flow bound to the current canonical session.
func startCanonicalSelfServiceLogin(
	ctx context.Context,
	session *cookie.CanonicalSession,
	store *flowdomain.TypedStore,
	loginTarget string,
	resumeTarget string,
) (string, error) {
	handle, err := sessionstate.NewRandomHandleGenerator(nil).NewHandle()
	if err != nil {
		return "", err
	}

	state := &flowdomain.State{
		FlowID: string(handle), Type: flowdomain.FlowTypeSelfServiceLogin,
		Protocol: flowdomain.FlowProtocolInternal, CurrentStep: flowdomain.FlowStepStart,
		AuthOutcome: flowdomain.AuthOutcomeUnknown, ReturnTarget: loginTarget,
		Metadata: map[string]string{flowdomain.FlowMetadataResumeTarget: resumeTarget},
	}

	decision, err := flowdomain.NewController(store).StartAtStep(
		ctx, state, flowdomain.FlowStepLogin, session.EvaluationTime(),
	)
	if err != nil {
		return "", err
	}

	return decision.RedirectURI, nil
}

// canonicalSelfServiceLoginFlow reports whether state is the primary-login flow of the MFA self-service portal, which
// completes into the portal instead of resuming a protocol peer.
func canonicalSelfServiceLoginFlow(state *flowdomain.State) bool {
	return state != nil && state.Type == flowdomain.FlowTypeSelfServiceLogin
}

// validCanonicalSelfServiceLoginFlow verifies the internal flow and both localized server-owned targets. A flow that
// waits for a passwordless login stays valid, so the security-key page and the password form can still use it.
func validCanonicalSelfServiceLoginFlow(ctx *gin.Context, state *flowdomain.State) bool {
	if ctx == nil || state == nil || state.Metadata == nil {
		return false
	}

	return canonicalSelfServiceLoginAt(
		state,
		localizedPath(ctx, frontendLoginPath),
		localizedPath(ctx, frontendSelfServiceHomePath),
	) && (state.AuthOutcome == flowdomain.AuthOutcomeUnknown || state.AuthOutcome == flowdomain.AuthOutcomePasskeyPending)
}

// resumeCanonicalSelfServiceLogin completes a pending internal flow for an already authenticated session.
func (h *FrontendHandler) resumeCanonicalSelfServiceLogin(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	state *flowdomain.State,
) bool {
	if !validCanonicalSelfServiceLoginFlow(ctx, state) || state.AuthOutcome != flowdomain.AuthOutcomeUnknown {
		ctx.AbortWithStatus(http.StatusConflict)

		return true
	}

	state.CurrentStep = flowdomain.FlowStepCallback
	if err := state.UpdateAuthOutcome(flowdomain.AuthOutcomeOK); err != nil {
		ctx.AbortWithStatus(http.StatusConflict)

		return true
	}

	store := flowdomain.NewTypedStore(
		session.Stores,
		session.Handle,
		flowdomain.FlowProtocolInternal,
		canonicalSelfServiceLoginTTL,
	)
	if err := store.Save(ctx.Request.Context(), state); err != nil {
		ctx.AbortWithStatus(http.StatusConflict)

		return true
	}

	return h.completeCanonicalSelfServiceLogin(ctx, session, state.FlowID)
}

// completeCanonicalSelfServiceLogin consumes one successful internal flow before redirecting to the portal.
func (h *FrontendHandler) completeCanonicalSelfServiceLogin(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	flowID string,
) bool {
	target, err := h.consumeCanonicalSelfServiceLogin(ctx, session, flowID)
	if err != nil {
		return handleCanonicalSelfServiceConsumeError(ctx, err)
	}

	ctx.Redirect(http.StatusSeeOther, target)

	return true
}

// consumeCanonicalSelfServiceLogin consumes one successful internal flow and returns its portal target. It writes no
// answer, so callers choose how a failure reaches the browser.
func (h *FrontendHandler) consumeCanonicalSelfServiceLogin(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	flowID string,
) (string, error) {
	if h == nil || ctx == nil || session == nil || session.Stores == nil {
		return "", errCanonicalSelfServiceLoginIncomplete
	}

	store := flowdomain.NewTypedStore(
		session.Stores,
		session.Handle,
		flowdomain.FlowProtocolInternal,
		canonicalSelfServiceLoginTTL,
	)

	state, err := store.Load(ctx.Request.Context(), flowID)
	if err != nil {
		return "", errCanonicalSelfServiceLoginIncomplete
	}

	target := state.Metadata[flowdomain.FlowMetadataResumeTarget]
	if !completedCanonicalSelfServiceLogin(ctx, state, target) {
		return "", errCanonicalSelfServiceLoginIncomplete
	}

	if _, err = store.ConsumeInternal(ctx.Request.Context(), flowID, state.Revision); err != nil {
		return "", err
	}

	return target, nil
}

// completedCanonicalSelfServiceLogin validates terminal state and its server-owned localized target.
func completedCanonicalSelfServiceLogin(ctx *gin.Context, state *flowdomain.State, target string) bool {
	return state != nil && state.Type == flowdomain.FlowTypeSelfServiceLogin &&
		state.Protocol == flowdomain.FlowProtocolInternal && state.CurrentStep == flowdomain.FlowStepCallback &&
		state.AuthOutcome == flowdomain.AuthOutcomeOK &&
		target == localizedPath(ctx, frontendSelfServiceHomePath)
}

// handleCanonicalSelfServiceConsumeError maps replay races to a handled conflict response.
func handleCanonicalSelfServiceConsumeError(ctx *gin.Context, err error) bool {
	if !errors.Is(err, sessionstate.ErrRevisionConflict) && !errors.Is(err, sessionstate.ErrNotFound) {
		return false
	}

	ctx.AbortWithStatus(http.StatusConflict)

	return true
}
