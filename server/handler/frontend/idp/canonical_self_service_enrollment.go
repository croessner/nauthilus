// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/idp/mfastate"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
)

// selfServiceEnrollmentReturns maps each factor the portal enrolls on its own to the portal page its enrollment
// returns to.
var selfServiceEnrollmentReturns = map[string]string{
	definitions.MFAMethodTOTP:     frontendSelfServiceHomePath,
	definitions.MFAMethodWebAuthn: frontendWebAuthnDevicesPath,
}

// openEnrollmentPage serves the registration page of method. A request without a ticket comes from the portal and
// starts a self-service enrollment; one with a ticket continues the enrollment it names through render.
func (h *FrontendHandler) openEnrollmentPage(ctx *gin.Context, method string, render gin.HandlerFunc) {
	if !ctx.Request.URL.Query().Has(flowdomain.FlowTicketParameter) {
		h.startSelfServiceEnrollment(ctx, method)

		return
	}

	render(ctx)
}

// startSelfServiceEnrollment creates a session-owned registration of one portal factor and redirects to its page.
func (h *FrontendHandler) startSelfServiceEnrollment(ctx *gin.Context, method string) {
	session := cookie.GetCanonicalSession(ctx)

	identity, authenticated := session.Identity()
	if !authenticated {
		ctx.AbortWithStatus(http.StatusConflict)

		return
	}

	if h.requireCanonicalSelfServiceAssurance(ctx, session, identity) {
		return
	}

	handle, err := sessionstate.NewRandomHandleGenerator(nil).NewHandle()
	if err != nil {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return
	}

	record := &sessionstate.EnrollmentRecord{
		Record: sessionstate.Record{Handle: handle}, Session: session.Handle, SelfService: true,
		AccountReference: identity.Account, IdentityReference: identity.Reference,
		RequiredMethods: []string{method}, CurrentStep: method,
		Continuation: localizedPath(ctx, selfServiceEnrollmentReturns[method]),
	}
	aggregate := mfastate.NewAggregate(session.Stores, session.Handle, canonicalEnrollmentTTL)

	err = releaseSelfServiceEnrollments(ctx.Request.Context(), aggregate, session.Anchor.Value, method)
	if err == nil {
		err = aggregate.BeginEnrollment(ctx.Request.Context(), record)
	}

	if err != nil {
		ctx.AbortWithStatus(canonicalStateWriteStatus(err))

		return
	}

	redirectCanonicalBrowserMutation(ctx, flowdomain.AppendTicket(
		localizedPath(ctx, canonicalRequiredMFARegistrationTarget(method)), string(handle),
	))
}

// releaseSelfServiceEnrollments deletes the portal enrollments of method that the session still holds, with their
// pending TOTP setups, before it starts another one. An enrollment the user left thus neither fills the session's
// bounded indexes nor outlives the next start; a portal enrollment of another method, which another tab may hold,
// stays.
func releaseSelfServiceEnrollments(
	ctx context.Context,
	aggregate *mfastate.Aggregate,
	anchor sessionstate.SessionAnchor,
	method string,
) error {
	return releaseMatchingRecords(ctx, anchor.Enrollments, aggregate.LoadEnrollment,
		func(record sessionstate.EnrollmentRecord) bool {
			return record.SelfService && slices.Contains(record.RequiredMethods, method)
		},
		func(ctx context.Context, handle sessionstate.Handle) error {
			if err := releasePendingTOTPSetups(ctx, aggregate, anchor.TOTPRecovery, handle); err != nil {
				return err
			}

			return aggregate.DeleteEnrollment(ctx, handle)
		},
	)
}

// releasePendingTOTPSetups deletes the pending TOTP setups of enrollment, so a page that renders a new setup or an
// enrollment that is given up leaves none behind in the session's bounded index.
func releasePendingTOTPSetups(
	ctx context.Context,
	aggregate *mfastate.Aggregate,
	handles []sessionstate.Handle,
	enrollment sessionstate.Handle,
) error {
	return releaseMatchingRecords(ctx, handles, aggregate.LoadTOTPRecovery,
		func(record sessionstate.TOTPRecoveryRecord) bool {
			return record.Kind == canonicalTOTPEnrollmentKind && record.Flow == enrollment
		},
		aggregate.DeleteTOTPRecovery,
	)
}

// releaseMatchingRecords deletes the records among handles that match. A record that is already gone is skipped, so a
// stale index snapshot is harmless.
func releaseMatchingRecords[T any](
	ctx context.Context,
	handles []sessionstate.Handle,
	load func(context.Context, sessionstate.Handle) (sessionstate.Versioned[T], error),
	matches func(T) bool,
	remove func(context.Context, sessionstate.Handle) error,
) error {
	for _, handle := range handles {
		loaded, err := load(ctx, handle)
		if errors.Is(err, sessionstate.ErrNotFound) || errors.Is(err, sessionstate.ErrExpired) {
			continue
		}

		if err != nil {
			return err
		}

		if !matches(loaded.Value) {
			continue
		}

		if err = remove(ctx, handle); err != nil && !errors.Is(err, sessionstate.ErrNotFound) {
			return err
		}
	}

	return nil
}

// validSelfServiceEnrollment restricts optional enrollment to one portal factor and the portal page it returns to.
func validSelfServiceEnrollment(record sessionstate.EnrollmentRecord) bool {
	if !record.SelfService || record.Flow != "" || len(record.RequiredMethods) != 1 {
		return false
	}

	root, portalFactor := selfServiceEnrollmentReturns[record.RequiredMethods[0]]
	if !portalFactor {
		return false
	}

	target := safeLocalIDPResumeTarget(record.Continuation)

	return target == root || strings.HasPrefix(target, root+"/") && !strings.ContainsAny(strings.TrimPrefix(target, root+"/"), "/?#")
}

// canonicalWebAuthnEnrollmentProtocol preserves protocol binding for both enrollment owners.
func canonicalWebAuthnEnrollmentProtocol(selection canonicalEnrollmentSelectionState) string {
	if selection.parent != nil {
		return string(selection.parent.Protocol)
	}

	return selection.identity.Protocol
}
