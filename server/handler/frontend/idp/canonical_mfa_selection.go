// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"fmt"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/idp/mfastate"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/gin-gonic/gin"
)

type canonicalMFAAvailabilityResolver func(
	*gin.Context,
	*cookie.CanonicalSession,
	cookie.SessionIdentity,
	*flowdomain.State,
	[]string,
) (mfaAvailability, error)

const (
	canonicalMFAStatusFail    = "fail"
	canonicalMFAStatusSuccess = "success"
)

type canonicalMFASelectionState struct {
	session      *cookie.CanonicalSession
	identity     cookie.SessionIdentity
	backendRef   core.RemoteBackendRef
	parent       *flowdomain.State
	stepUp       sessionstate.Versioned[sessionstate.StepUpRecord]
	availability mfaAvailability
	failLatched  bool
	// passkeyPending marks a passwordless login whose verified security key completes the primary login.
	passkeyPending bool
}

// webAuthnMethod returns the assurance method a security-key ceremony of this selection proves: passwordless for the
// passwordless login, otherwise what the bound availability allows. Metrics, logs and MFA events all take it from here.
func (selection canonicalMFASelectionState) webAuthnMethod() string {
	if selection.passkeyPending {
		return definitions.MFAMethodPasswordless
	}

	return selection.availability.webAuthnProofMethod()
}

// canonicalGlobalMFAMethodLevels returns the effective global policy or the built-in compatibility baseline.
func (h *FrontendHandler) canonicalGlobalMFAMethodLevels() map[string]int {
	if h == nil || h.deps == nil || h.deps.Cfg == nil || h.deps.Cfg.GetIDP() == nil {
		return config.DefaultMFAPolicyLevels()
	}

	return h.deps.Cfg.GetIDP().GetMFAPolicyLevels()
}

func canonicalMFABoundFlow(selection canonicalMFASelectionState) sessionstate.Handle {
	if selection.stepUp.Value.Flow != "" {
		return selection.stepUp.Value.Flow
	}

	return selection.stepUp.Value.Handle
}

// canonicalMFAProtocol returns the identity protocol of selection: the one of its parent flow, where the internal
// self-service flow stands for the identity provider itself, or else the one of the session identity.
func canonicalMFAProtocol(selection canonicalMFASelectionState) string {
	return backendDataProtocolContext(selection.parent, selection.identity.Protocol).Protocol
}

func (h *FrontendHandler) observeCanonicalMFA(
	ctx *gin.Context,
	selection canonicalMFASelectionState,
	method string,
	failureMessage string,
	success bool,
	err error,
) {
	status := canonicalMFAStatusFail
	message := failureMessage

	if success {
		status = canonicalMFAStatusSuccess
		message = ""
	} else if err != nil {
		message = err.Error()
	}

	stats.GetMetrics().GetIdpMfaOperationsTotal().WithLabelValues("login", method, status).Inc()

	if h == nil || h.deps == nil {
		return
	}

	core.LogIDPMFAuthResult(
		ctx,
		h.deps.Auth(),
		canonicalMFAProtocolContext(selection, method, success),
		selection.identity.Account,
		method,
		message,
		success,
	)
}

// canonicalMFAProtocolContext returns the protocol facts of selection's parent flow with the MFA method and outcome.
func canonicalMFAProtocolContext(
	selection canonicalMFASelectionState,
	method string,
	completed bool,
) core.IDPMFAProtocolContext {
	protocolContext := backendDataProtocolContext(selection.parent, selection.identity.Protocol)
	protocolContext.Request.MFACompleted = completed
	protocolContext.Request.MFAMethod = method

	return protocolContext
}

// canonicalMFASelection composes one incomplete typed step-up with its canonical identity and parent flow.
//
//nolint:gocyclo,funlen // Selection validates the complete ticket, parent, identity, affinity, and factor binding.
func (h *FrontendHandler) canonicalMFASelection(ctx *gin.Context) (canonicalMFASelectionState, error) {
	if h == nil || ctx == nil || ctx.Request == nil {
		return canonicalMFASelectionState{}, fmt.Errorf("canonical MFA selection: unavailable request")
	}

	session := cookie.GetCanonicalSession(ctx)
	if session == nil {
		return canonicalMFASelectionState{}, sessionstate.ErrBindingMismatch
	}

	ticket, err := flowdomain.TicketFromRequest(ctx.Request)
	if err != nil {
		return canonicalMFASelectionState{}, fmt.Errorf("canonical MFA selection: ticket: %w", err)
	}

	stepUp, err := mfastate.NewAggregate(session.Stores, session.Handle, 0).
		LoadStepUp(ctx.Request.Context(), ticket)
	if err != nil {
		return canonicalMFASelectionState{}, fmt.Errorf("canonical MFA selection: step-up: %w", err)
	}

	selfServiceOperation := strings.TrimSpace(stepUp.Value.SelfServiceOperation)
	hasParentFlow := stepUp.Value.Flow != ""

	hasSelfServiceOperation := selfServiceOperation != ""
	if stepUp.Value.Completed || hasParentFlow == hasSelfServiceOperation || stepUp.Value.RequestedLevel <= 0 ||
		strings.TrimSpace(stepUp.Value.Scope) == "" {
		return canonicalMFASelectionState{}, sessionstate.ErrBindingMismatch
	}

	var parent *flowdomain.State
	if hasParentFlow {
		parent, err = flowdomain.NewLoginAggregate(session.Stores, session.Handle, 0).
			Load(ctx.Request.Context(), string(stepUp.Value.Flow))
		if err != nil {
			return canonicalMFASelectionState{}, fmt.Errorf("canonical MFA selection: parent: %w", err)
		}

		if !validCanonicalStepUpParent(parent, stepUp.Value) {
			return canonicalMFASelectionState{}, sessionstate.ErrBindingMismatch
		}
	} else if stepUp.Value.Scope != canonicalSelfServiceAssuranceScope {
		return canonicalMFASelectionState{}, sessionstate.ErrBindingMismatch
	}

	_, authenticated := session.Identity()

	if sessionstate.StepUpOutcomeBindsPendingIdentity(stepUp.Value.AuthOutcome) {
		return canonicalPendingIdentitySelection(session, stepUp, parent, authenticated)
	}

	identity, mfaIdentityBound := session.MFAIdentity()
	if !mfaIdentityBound {
		return canonicalMFASelectionState{}, sessionstate.ErrBindingMismatch
	}

	backendRef := canonicalRemoteMFABackendRef(session)

	if stepUp.Value.AuthOutcome != "" || !authenticated ||
		parent != nil && parent.AuthOutcome != flowdomain.AuthOutcomeOK {
		return canonicalMFASelectionState{}, sessionstate.ErrBindingMismatch
	}

	resolver := h.canonicalMFAAvailabilityResolver
	if resolver == nil {
		resolver = h.resolveCanonicalMFAAvailability
	}

	availability, err := resolver(ctx, session, identity, parent, stepUp.Value.SupportedMethods)
	if err != nil {
		return canonicalMFASelectionState{}, fmt.Errorf("canonical MFA selection: availability: %w", err)
	}

	availability = filterCanonicalMFAAvailability(
		availability, stepUp.Value.SupportedMethods, stepUp.Value.RequestedLevel, stepUp.Value.MethodLevels,
	)

	return canonicalMFASelectionState{
		session: session, identity: identity, backendRef: backendRef, parent: parent,
		stepUp: stepUp, availability: availability,
	}, nil
}

// canonicalPendingIdentitySelection binds a step-up that verifies a pending identity before login completes.
// The session must still be unauthenticated and the parent flow must carry the step-up's auth outcome.
func canonicalPendingIdentitySelection(
	session *cookie.CanonicalSession,
	stepUp sessionstate.Versioned[sessionstate.StepUpRecord],
	parent *flowdomain.State,
	authenticated bool,
) (canonicalMFASelectionState, error) {
	pending := stepUp.Value.PendingIdentity
	if authenticated || parent == nil || parent.AuthOutcome != flowdomain.AuthOutcome(stepUp.Value.AuthOutcome) ||
		session.Anchor.Value.Assurance.Level != 0 || stepUp.Value.PendingIdentityReference == "" ||
		pending.Subject != stepUp.Value.PendingIdentityReference || pending.Account == "" ||
		pending.Protocol != flowIdentityProtocol(parent) {
		return canonicalMFASelectionState{}, sessionstate.ErrBindingMismatch
	}

	identity := cookie.SessionIdentity{
		Reference: stepUp.Value.PendingIdentityReference, Account: pending.Account,
		Subject: pending.Subject, DisplayName: pending.DisplayName, Protocol: pending.Protocol,
	}
	affinity := stepUp.Value.PendingBackendAffinity
	backendRef := core.RemoteBackendRef{
		Type: affinity.Type, Name: affinity.Name, Protocol: affinity.Protocol,
		Authority: affinity.Authority, OpaqueToken: affinity.OpaqueToken,
	}
	availability := filterCanonicalMFAAvailability(
		canonicalPendingAvailability(stepUp.Value.SupportedMethods),
		stepUp.Value.SupportedMethods, stepUp.Value.RequestedLevel, stepUp.Value.MethodLevels,
	)

	return canonicalMFASelectionState{
		session: session, identity: identity, backendRef: backendRef, parent: parent,
		stepUp: stepUp, availability: availability,
		failLatched:    stepUp.Value.AuthOutcome == sessionstate.StepUpOutcomeFailLatched,
		passkeyPending: stepUp.Value.AuthOutcome == sessionstate.StepUpOutcomePasskeyPending,
	}, nil
}

// validCanonicalStepUpParent reports whether parent may carry stepUp: a protocol login flow, or the self-service
// login flow when the step-up is the passwordless login of the portal.
func validCanonicalStepUpParent(parent *flowdomain.State, stepUp sessionstate.StepUpRecord) bool {
	if canonicalInternalFlow(parent) {
		return stepUp.AuthOutcome == sessionstate.StepUpOutcomePasskeyPending &&
			stepUp.Scope == canonicalSelfServiceAssuranceScope && validCanonicalSelfServiceLoginFlow(parent)
	}

	return validCanonicalLoginFlow(parent)
}

func validCanonicalLoginFlow(state *flowdomain.State) bool {
	switch state.Protocol {
	case flowdomain.FlowProtocolOIDC:
		return validCanonicalOIDCLoginFlow(state)
	case flowdomain.FlowProtocolSAML:
		return validCanonicalSAMLLoginFlow(state)
	default:
		return false
	}
}

// resolveCanonicalMFAAvailability reads factor presence through the canonical identity and backend capability only.
//
//nolint:gocyclo // Availability is fail-closed across session, parent protocol, backend, and identity checks.
func (h *FrontendHandler) resolveCanonicalMFAAvailability(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	identity cookie.SessionIdentity,
	parent *flowdomain.State,
	_ []string,
) (mfaAvailability, error) {
	if h == nil || h.deps == nil || ctx == nil || session == nil {
		return mfaAvailability{}, fmt.Errorf("canonical MFA availability: unavailable")
	}

	boundIdentity, authenticated := session.MFAIdentity()
	if !authenticated || boundIdentity != identity {
		return mfaAvailability{}, sessionstate.ErrBindingMismatch
	}

	protocol := identity.Protocol
	if parent != nil {
		protocol = string(parent.Protocol)
	}

	if strings.TrimSpace(protocol) == "" {
		return mfaAvailability{}, sessionstate.ErrBindingMismatch
	}

	data, err := h.getUserBackendDataForIdentity(
		ctx,
		newBackendDataLookupRequest(
			identity.Account,
			canonicalRemoteMFABackendRef(session),
			canonicalMFAProtocolContext(canonicalMFASelectionState{
				identity: identity,
				parent:   parent,
			}, "", false),
		),
	)
	if err != nil {
		return mfaAvailability{}, err
	}

	if data == nil || data.Username != identity.Account || data.UniqueUserID != identity.Reference {
		return mfaAvailability{}, sessionstate.ErrBindingMismatch
	}

	return mfaAvailability{
		haveTOTP: data.HaveTOTP, haveWebAuthn: data.HaveWebAuthn, haveRecoveryCodes: data.NumRecoveryCodes > 0,
	}, nil
}

func canonicalRemoteBackendRef(session *cookie.CanonicalSession) core.RemoteBackendRef {
	affinity, ok := session.BackendAffinity()
	if !ok {
		return core.RemoteBackendRef{}
	}

	return core.RemoteBackendRef{
		Type: affinity.Type, Name: affinity.Name, Protocol: affinity.Protocol,
		Authority: affinity.Authority, OpaqueToken: affinity.OpaqueToken,
	}
}

func canonicalRemoteMFABackendRef(session *cookie.CanonicalSession) core.RemoteBackendRef {
	affinity, ok := session.MFABackendAffinity()
	if !ok {
		return core.RemoteBackendRef{}
	}

	return core.RemoteBackendRef{
		Type: affinity.Type, Name: affinity.Name, Protocol: affinity.Protocol,
		Authority: affinity.Authority, OpaqueToken: affinity.OpaqueToken,
	}
}

// canonicalMFAMethodQualifies reports whether method is supported and strong enough for requestedLevel. An empty
// supported list allows every method; missing levels fall back to the default policy levels.
func canonicalMFAMethodQualifies(method string, supported []string, requestedLevel int, methodLevels map[string]int) bool {
	if len(methodLevels) == 0 {
		methodLevels = config.DefaultMFAPolicyLevels()
	}

	return (len(supported) == 0 || slices.Contains(supported, method)) && methodLevels[method] >= requestedLevel
}

// filterCanonicalMFAAvailability keeps only enrolled methods allowed to satisfy the bound step-up policy. A
// registered security key is offered when webauthn or passwordless qualifies; when only passwordless does, the option
// requires user verification.
func filterCanonicalMFAAvailability(
	availability mfaAvailability,
	supported []string,
	requestedLevel int,
	methodLevels map[string]int,
) mfaAvailability {
	qualifies := func(enrolled bool, method string) bool {
		return enrolled && canonicalMFAMethodQualifies(method, supported, requestedLevel, methodLevels)
	}

	webAuthn := qualifies(availability.haveWebAuthn, definitions.MFAMethodWebAuthn)
	passwordless := qualifies(availability.haveWebAuthn, definitions.MFAMethodPasswordless)

	availability.haveTOTP = qualifies(availability.haveTOTP, definitions.MFAMethodTOTP)
	availability.haveWebAuthn = webAuthn || passwordless
	availability.webAuthnUserVerification = !webAuthn && passwordless
	availability.haveRecoveryCodes = qualifies(availability.haveRecoveryCodes, definitions.MFAMethodRecoveryCodes)
	availability.count = countMFAAvailability(availability)

	return availability
}
