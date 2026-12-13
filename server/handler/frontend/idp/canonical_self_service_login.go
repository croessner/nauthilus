// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/core/cookie"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
	"golang.org/x/text/language"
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
			h.abortLoginUnavailable(ctx, errCanonicalSessionUnavailable)

			return
		}

		if identity, authenticated := session.Identity(); authenticated {
			// The session proved to persist, so a restart marker has done its job.
			if dropLostFlowRestart(ctx) {
				return
			}

			if h.refuseForeignFactorSelfService(ctx, session, identity) {
				return
			}

			if h.requireCanonicalSelfServiceAssurance(ctx, session, identity) {
				return
			}

			ctx.Set(canonicalAuthenticatedViewContextKey, true)
			ctx.Next()

			return
		}

		target, err := h.startOrResumeCanonicalSelfServiceLogin(ctx, session)
		if err != nil {
			h.abortLoginUnavailable(ctx, err)

			return
		}

		// A restart keeps its marker until the login page proves the new session cookie persists.
		if isLostFlowRestart(ctx.Request) {
			target = withLostFlowRestart(target)
		}

		ctx.Redirect(http.StatusFound, target)
		ctx.Abort()
	}
}

const (
	// selfServiceForeignAccountTitle and selfServiceForeignAccountMessage are the localized answer to a session whose
	// second factors belong to another account.
	selfServiceForeignAccountTitle   = "Self-Service Not Available"
	selfServiceForeignAccountMessage = "The 2FA self-service only manages the second factors of the account you signed in with yourself. Sign out and sign in with your own account to manage your second factors."
)

// refuseForeignFactorSelfService answers and aborts when the session's second factors were proven by another account.
// A master-user login binds the target as the session account and the master as its MFA identity; the portal manages
// the factors of one account, so such a session must neither see nor change the target's factors. It reports whether
// the request was answered.
func (h *FrontendHandler) refuseForeignFactorSelfService(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	identity cookie.SessionIdentity,
) bool {
	if canonicalSessionProvesOwnFactors(session, identity) {
		return false
	}

	h.renderForeignFactorSelfServiceError(ctx)
	ctx.Abort()

	return true
}

// canonicalSessionProvesOwnFactors reports whether the session's MFA identity is its account. A session without a
// bound MFA identity has proven no factor of another account.
func canonicalSessionProvesOwnFactors(session *cookie.CanonicalSession, identity cookie.SessionIdentity) bool {
	mfaIdentity, bound := session.MFAIdentity()
	if !bound {
		return true
	}

	return mfaIdentity.Reference == identity.Reference && mfaIdentity.Account == identity.Account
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
		if state.AuthOutcome == flowdomain.AuthOutcomePasskeyPending && canonicalSelfServiceLoginAt(state) {
			if err = h.releasePasskeyPendingFlow(ctx, session, state); err != nil {
				return "", fmt.Errorf("canonical self-service login: release passwordless login: %w", err)
			}
		}

		// A pending flow serves in every language; the ticket continues on the login page of the current one.
		if reusableCanonicalSelfServiceLogin(state) {
			return flowdomain.AppendTicket(loginTarget, state.FlowID), nil
		}

		if err = store.Delete(ctx.Request.Context(), state.FlowID); err != nil {
			return "", fmt.Errorf("canonical self-service login: retire pending flow: %w", err)
		}
	}

	return startCanonicalSelfServiceLogin(
		ctx.Request.Context(), session, store, loginTarget, localizedPath(ctx, frontendSelfServiceHomePath),
	)
}

// reusableCanonicalSelfServiceLogin reports whether one pending flow can serve the portal login again.
func reusableCanonicalSelfServiceLogin(state *flowdomain.State) bool {
	return canonicalSelfServiceLoginAt(state) && state.AuthOutcome == flowdomain.AuthOutcomeUnknown
}

// canonicalSelfServiceLoginAt reports whether state is a self-service flow at its login step with the server-owned
// portal targets, whatever the login waits for.
func canonicalSelfServiceLoginAt(state *flowdomain.State) bool {
	return canonicalSelfServiceFlowAt(state, flowdomain.FlowStepLogin)
}

// canonicalSelfServiceLoginFlow reports whether state is the primary-login flow of the MFA self-service portal, which
// completes into the portal instead of resuming a protocol peer.
func canonicalSelfServiceLoginFlow(state *flowdomain.State) bool {
	return state != nil && state.Type == flowdomain.FlowTypeSelfServiceLogin
}

// canonicalSelfServiceFlowAt reports whether state is an internal self-service flow at step with the server-owned
// portal targets; see canonicalSelfServiceTargets.
func canonicalSelfServiceFlowAt(state *flowdomain.State, step flowdomain.Step) bool {
	return canonicalSelfServiceLoginFlow(state) &&
		canonicalInternalFlow(state) && state.CurrentStep == step &&
		canonicalSelfServiceTargets(state.ReturnTarget, state.Metadata[flowdomain.FlowMetadataResumeTarget])
}

// canonicalSelfServiceTargets reports whether loginTarget and resumeTarget are the portal login and home routes the
// flow start wrote: both unlocalized, or both with the same language segment. The segment must be a canonical ISO 639
// base subtag, the only form the i18n middleware lets reach the flow start. Any such language is accepted, so a
// language switch on the login or security-key page keeps the flow usable; the portal then opens in the language of
// the request that completes the login.
//
// The stored targets keep the language of the flow start. Redirects after the start must therefore be built from the
// current request (see consumeCanonicalSelfServiceLogin), not from a flow decision on the stored targets, or the
// browser would return to the start language.
func canonicalSelfServiceTargets(loginTarget string, resumeTarget string) bool {
	languageSuffix, ok := strings.CutPrefix(loginTarget, frontendLoginPath)
	if !ok || resumeTarget != frontendSelfServiceHomePath+languageSuffix {
		return false
	}

	tag, localized := strings.CutPrefix(languageSuffix, "/")

	return languageSuffix == "" || (localized && canonicalLanguageBase(tag))
}

// languageSpecialBases are the ISO 639 codes for multiple, uncoded and non-linguistic content. They survive
// canonicalization unchanged but never name a user interface language.
var languageSpecialBases = map[string]struct{}{"mis": {}, "mul": {}, "zxx": {}}

// canonicalLanguageBase reports whether tag is a registered ISO 639 base language in its canonical form, such as "de":
// not a three-letter alias ("eng", "ger"), a deprecated code ("iw"), "und" or a special code.
func canonicalLanguageBase(tag string) bool {
	base, err := language.ParseBase(tag)
	if err != nil || base.String() != tag {
		return false
	}

	if _, special := languageSpecialBases[tag]; special {
		return false
	}

	canonical, err := language.All.Parse(tag)
	canonicalBase, _ := canonical.Base()

	return err == nil && canonicalBase.String() == tag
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

// validCanonicalSelfServiceLoginFlow verifies the internal flow and its server-owned targets in any language. A flow
// that waits for a passwordless login stays valid, so the security-key page and the password form can still use it.
func validCanonicalSelfServiceLoginFlow(state *flowdomain.State) bool {
	return canonicalSelfServiceLoginAt(state) &&
		(state.AuthOutcome == flowdomain.AuthOutcomeUnknown || state.AuthOutcome == flowdomain.AuthOutcomePasskeyPending)
}

// resumeCanonicalSelfServiceLogin completes a pending internal flow for an already authenticated session.
func (h *FrontendHandler) resumeCanonicalSelfServiceLogin(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	state *flowdomain.State,
) bool {
	if !validCanonicalSelfServiceLoginFlow(state) || state.AuthOutcome != flowdomain.AuthOutcomeUnknown {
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

	if !completedCanonicalSelfServiceLogin(state) {
		return "", errCanonicalSelfServiceLoginIncomplete
	}

	if _, err = store.ConsumeInternal(ctx.Request.Context(), flowID, state.Revision); err != nil {
		return "", err
	}

	// The portal opens in the language of the request that completed the login.
	return localizedPath(ctx, frontendSelfServiceHomePath), nil
}

// completedCanonicalSelfServiceLogin validates the terminal state of a successful self-service flow.
func completedCanonicalSelfServiceLogin(state *flowdomain.State) bool {
	return canonicalSelfServiceFlowAt(state, flowdomain.FlowStepCallback) && state.AuthOutcome == flowdomain.AuthOutcomeOK
}

// handleCanonicalSelfServiceConsumeError maps replay races to a handled conflict response.
func handleCanonicalSelfServiceConsumeError(ctx *gin.Context, err error) bool {
	if !errors.Is(err, sessionstate.ErrRevisionConflict) && !errors.Is(err, sessionstate.ErrNotFound) {
		return false
	}

	ctx.AbortWithStatus(http.StatusConflict)

	return true
}
