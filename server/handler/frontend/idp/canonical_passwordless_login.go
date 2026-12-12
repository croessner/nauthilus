// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
)

const (
	frontendPasswordlessLoginPath  = "/login/passwordless"
	frontendPasswordlessCancelPath = "/login/passwordless/cancel"
	frontendWebAuthnLoginPath      = "/login/webauthn"

	// passwordlessLoginLabel names the passwordless login on the login form and the security-key page.
	passwordlessLoginLabel = "Sign in with a security key"

	// passwordlessThrottledMessage answers a passwordless login start beyond the per-IP budget.
	passwordlessThrottledMessage = "Too many attempts. Please try again later."

	// passwordlessStartRatePerSecond and passwordlessStartBurst bound passwordless login starts per client IP: each
	// start runs an identity lookup without proving anything.
	passwordlessStartRatePerSecond = 0.2
	passwordlessStartBurst         = 5

	// passwordlessFailureLimit is the number of rejected security keys one passwordless login tolerates.
	passwordlessFailureLimit = 5

	// passkeyDecoyPurpose keys the stable pseudonymous subject of decoy passwordless logins.
	passkeyDecoyPurpose = "passkey-decoy-subject"
)

// canonicalPasskeyIdentityLookup resolves the account behind a passwordless login and the factors it can complete;
// tests replace the identity provider lookup with it.
type canonicalPasskeyIdentityLookup func(
	*gin.Context,
	postLoginFlowContext,
	string,
) (canonicalPasswordAuthentication, error)

// PostLoginPasswordless starts a passwordless login: instead of checking a password it binds the submitted username to
// a passkey-pending step-up and sends the browser to the security-key page. Accounts that cannot sign in this way get
// a decoy step-up that behaves the same and never completes, so the answer does not reveal which accounts hold a
// passkey. Like the password login, the answer time still tells existing from unknown accounts: only existing ones
// run the second lookup of their factors.
func (h *FrontendHandler) PostLoginPasswordless(ctx *gin.Context) {
	spanCtx, sp := h.tracer.Start(ctx.Request.Context(), "frontend.post_login_passwordless")
	requestScope := util.NewHTTPRequestContextScope(spanCtx, &ctx.Request)

	defer requestScope.Restore()
	defer sp.End()

	flowContext, ok := h.canonicalPrimaryLoginFlowContext(ctx)
	if !ok {
		return
	}

	policy, allowed := h.passwordlessLoginPolicy(ctx, flowContext)
	if !allowed {
		h.renderLoginPageWithError(ctx, flowContext, http.StatusForbidden, "Authentication method unavailable")

		return
	}

	credentials := h.readPostLoginCredentials(ctx, flowContext)

	username := strings.TrimSpace(credentials.username)
	if username == "" {
		h.renderLoginPageWithError(
			ctx, flowContext, http.StatusBadRequest, "Please enter your username or email address",
		)

		return
	}

	h.logPostLoginAttempt(ctx, flowContext, credentials)

	// The limit guards the identity lookups below; refused and malformed starts do not spend it.
	if !allowIPRequest(h.passwordlessStartLimiter, h.requestClientIP(ctx)) {
		h.renderLoginPageWithError(ctx, flowContext, http.StatusTooManyRequests, passwordlessThrottledMessage)

		return
	}

	record := h.passkeyPendingStepUp(ctx, flowContext, policy, username)
	record.RememberTTL = time.Duration(credentials.rememberMeTTL) * time.Second

	h.beginCanonicalPendingIdentityStepUp(ctx, flowContext, record, localizedLoginPath(ctx, frontendWebAuthnLoginPath))
}

// passwordlessLoginPolicy returns the MFA policy of a flow that allows a passwordless login: the OIDC client or SAML
// service provider enables it, or for the self-service portal the identity default does, the flow is no device
// verification, the tenant has a WebAuthn relying party and the policy accepts the passwordless method at its required
// level.
func (h *FrontendHandler) passwordlessLoginPolicy(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
) (canonicalMFAPolicy, bool) {
	// Device verification continues through its own completion path, which passwordless login does not cover.
	if flowContext.state == nil || flowContext.isDeviceCodeLoginFlow() {
		return canonicalMFAPolicy{}, false
	}

	if relyingParty := h.webAuthnRelyingParty(ctx); relyingParty == "" || relyingParty == mfa.NoRelyingParty {
		return canonicalMFAPolicy{}, false
	}

	policy, ok := h.passwordlessFlowPolicy(ctx, flowContext)
	if !ok || policy.scope == "" || !canonicalMFAMethodQualifies(
		definitions.MFAMethodPasswordless, policy.supported, max(policy.requiredLevel, 1), policy.levels,
	) {
		return canonicalMFAPolicy{}, false
	}

	return policy, true
}

// passwordlessFlowPolicy returns the MFA policy of a flow whose peer enables passwordless login. The self-service
// portal has no peer: it follows the identity default, and its policy is the one of the portal-entry confirmation, so
// a passwordless portal login is that confirmation and needs no second prompt.
func (h *FrontendHandler) passwordlessFlowPolicy(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
) (canonicalMFAPolicy, bool) {
	idpInstance := idp.NewNauthilusIDP(h.deps)

	if flowContext.state.Type == flowdomain.FlowTypeSelfServiceLogin {
		if !idpInstance.IsSelfServicePasswordlessLoginEnabled() {
			return canonicalMFAPolicy{}, false
		}

		return canonicalMFAPolicy{
			supported: []string{definitions.MFAMethodPasswordless}, levels: h.canonicalGlobalMFAMethodLevels(),
			scope: canonicalSelfServiceAssuranceScope, requiredLevel: 1,
		}, true
	}

	if flowContext.oidcCID == "" && flowContext.samlEntityID == "" ||
		!idpInstance.IsPasswordlessLoginEnabled(ctx.Request.Context(), flowContext.oidcCID, flowContext.samlEntityID) {
		return canonicalMFAPolicy{}, false
	}

	return h.canonicalFlowMFAPolicy(ctx.Request.Context(), flowContext.state)
}

// passkeyPendingStepUp builds the passkey-pending step-up for username: a real one when the account can sign in with
// a security key of this relying party, otherwise a decoy under a stable pseudonymous subject.
func (h *FrontendHandler) passkeyPendingStepUp(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
	policy canonicalMFAPolicy,
	username string,
) *sessionstate.StepUpRecord {
	methods := []string{definitions.MFAMethodPasswordless}

	authentication, err := h.lookupCanonicalPasskeyIdentity(ctx, flowContext, username)
	if err == nil && authentication.mfaUser != nil &&
		slices.Contains(authentication.availableMethods, definitions.MFAMethodWebAuthn) {
		user := authentication.mfaUser

		return pendingIdentityStepUp(
			flowContext, sessionstate.StepUpOutcomePasskeyPending,
			sessionstate.IdentitySummary{Account: user.Name, Subject: user.ID, DisplayName: user.DisplayName},
			authentication.mfaBackendRef, policy, methods,
		)
	}

	if err != nil && !errors.Is(err, idp.ErrPasskeyIdentityUnavailable) {
		util.DebugModuleWithCfg(
			ctx.Request.Context(), h.deps.Cfg, h.deps.Logger, definitions.DbgIdp,
			definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
			definitions.LogKeyMsg, "Passwordless login continues with a decoy after the identity lookup failed",
			definitions.LogKeyError, err,
		)
	}

	subject := flowContext.session.Pseudonym(passkeyDecoyPurpose, username)
	record := pendingIdentityStepUp(
		flowContext, sessionstate.StepUpOutcomePasskeyPending,
		sessionstate.IdentitySummary{Account: username, Subject: subject, DisplayName: username},
		core.RemoteBackendRef{}, policy, methods,
	)
	record.Decoy = true

	return record
}

// lookupCanonicalPasskeyIdentity resolves the account behind username without a password and lists the factors it
// can complete on the relying party that serves ctx.
func (h *FrontendHandler) lookupCanonicalPasskeyIdentity(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
	username string,
) (canonicalPasswordAuthentication, error) {
	if h.canonicalPasskeyIdentityLookup != nil {
		result, err := h.canonicalPasskeyIdentityLookup(ctx, flowContext, username)

		return result.withDefaultMFAIdentity(), err
	}

	result, err := h.lookupPasskeyIdentityOfFlow(ctx, flowContext, username)
	if err != nil {
		return canonicalPasswordAuthentication{}, err
	}

	authentication := canonicalPasswordAuthentication{
		user: result.User, mfaUser: result.MFAUser, backendRef: result.BackendRef, mfaBackendRef: result.MFABackendRef,
	}.withDefaultMFAIdentity()
	if authentication.mfaUser == nil {
		return canonicalPasswordAuthentication{}, idp.ErrPasskeyIdentityUnavailable
	}

	authentication.availableMethods, err = h.canonicalPasswordMFAMethodsForBackend(
		ctx, flowContext, authentication.mfaUser, authentication.mfaBackendRef,
	)

	return authentication, err
}

// lookupPasskeyIdentityOfFlow runs the identity provider lookup that matches the flow: bound to its OIDC client or
// SAML service provider, or internal for the self-service portal.
func (h *FrontendHandler) lookupPasskeyIdentityOfFlow(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
	username string,
) (idp.PasswordAuthentication, error) {
	idpInstance := idp.NewNauthilusIDP(h.deps)

	if flowContext.state.Type == flowdomain.FlowTypeSelfServiceLogin {
		return idpInstance.LookupSelfServicePasskeyIdentity(ctx, username, flowContext.idpRequestContext())
	}

	return idpInstance.LookupPasskeyIdentity(
		ctx, username, flowContext.oidcCID, flowContext.samlEntityID, flowContext.idpRequestContext(),
	)
}

// PostLoginPasswordlessCancel abandons a passkey-pending step-up, real or decoy, and returns its flow to the login
// form, so the user can sign in with the password instead.
func (h *FrontendHandler) PostLoginPasswordlessCancel(ctx *gin.Context) {
	spanCtx, sp := h.tracer.Start(ctx.Request.Context(), "frontend.post_login_passwordless_cancel")
	requestScope := util.NewHTTPRequestContextScope(spanCtx, &ctx.Request)

	defer requestScope.Restore()
	defer sp.End()

	session := cookie.GetCanonicalSession(ctx)

	handle, err := flowdomain.TicketFromRequest(ctx.Request)
	if session == nil || err != nil {
		ctx.AbortWithStatus(http.StatusConflict)

		return
	}

	completion, err := session.AbandonPasswordlessStepUp(ctx.Request.Context(), handle)
	if err != nil {
		ctx.AbortWithStatus(canonicalStateWriteStatus(err))

		return
	}

	state, err := flowdomain.NewLoginAggregate(session.Stores, session.Handle, 0).
		Load(ctx.Request.Context(), string(completion.Flow))
	if err == nil {
		err = h.releasePasskeyPendingFlow(ctx, session, state)
	}

	if err != nil {
		ctx.AbortWithStatus(canonicalStateWriteStatus(err))

		return
	}

	ctx.Redirect(http.StatusFound, canonicalLoginFlowURL(ctx, state.FlowID))
}

// releasePasskeyPendingFlow returns a flow that waits for a passwordless login to the password form: it abandons the
// flow's passkey-pending step-ups and resets its outcome within the flow's own lifetime. It is idempotent, so a
// release that failed halfway completes on the next submission.
func (h *FrontendHandler) releasePasskeyPendingFlow(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	state *flowdomain.State,
) error {
	if session == nil || state == nil || state.AuthOutcome != flowdomain.AuthOutcomePasskeyPending {
		return sessionstate.ErrBindingMismatch
	}

	if err := session.AbandonPasswordlessStepUpsOfFlow(
		ctx.Request.Context(), sessionstate.Handle(state.FlowID),
	); err != nil {
		return err
	}

	if err := state.UpdateAuthOutcome(flowdomain.AuthOutcomeUnknown); err != nil {
		return err
	}

	if err := flowdomain.NewTypedStore(session.Stores, session.Handle, state.Protocol, canonicalStepUpTTL).
		SaveWithinLifetime(ctx.Request.Context(), state); err != nil {
		return err
	}

	// The flow commit moved the anchor revision; later commits of the request need the current one.
	return session.RefreshAnchor(ctx.Request.Context())
}

// allowPasswordlessCeremony spends one passwordless security-key ceremony of the client IP. Ceremonies have a budget
// of their own, so the retries of one login do not lock its client out of starting the next one.
func (h *FrontendHandler) allowPasswordlessCeremony(ctx *gin.Context) bool {
	return allowIPRequest(h.passwordlessCeremonyLimiter, h.requestClientIP(ctx))
}

// requestClientIP returns the client IP of ctx as the configured proxy policy resolves it.
func (h *FrontendHandler) requestClientIP(ctx *gin.Context) string {
	return util.RequestClientIPWithConfig(ctx, h.deps.Cfg, h.deps.Logger)
}
