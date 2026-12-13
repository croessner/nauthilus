// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package cookie

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

const canonicalSessionContextKey = "canonical_browser_session"

// CanonicalMode defines whether a route validates a fresh protocol request or continues bound state.
type CanonicalMode uint8

const (
	// CanonicalProtocolEntry may create a fresh anchor after purging a rejected or absent representation.
	CanonicalProtocolEntry CanonicalMode = iota + 1
	// CanonicalSelfServiceEntry may create a fresh anonymous anchor for the bounded MFA portal entry.
	CanonicalSelfServiceEntry
	// CanonicalLogoutEntry accepts an absent or rejected envelope so logout remains idempotent.
	CanonicalLogoutEntry
	// CanonicalContinuation requires an already valid canonical anchor and never reconstructs state.
	CanonicalContinuation
)

// CanonicalMiddleware composes the sole envelope runtime with an explicit route checkpoint.
func CanonicalMiddleware(runtime *CanonicalRuntime, mode CanonicalMode) gin.HandlerFunc {
	return CanonicalMiddlewareWithRejection(runtime, mode, nil)
}

// CanonicalRejection answers a request that cannot get a canonical session: its envelope could not be opened and its
// mode may not create a fresh anchor, or creating one failed. err is that failure. A lost browser session is already
// purged (see IsLostBrowserSession); a store failure is not. It must abort the request.
type CanonicalRejection func(ctx *gin.Context, err error)

// CanonicalMiddlewareWithRejection is CanonicalMiddleware with a route-owned rejection response. A nil rejection
// keeps the bare default statuses.
func CanonicalMiddlewareWithRejection(
	runtime *CanonicalRuntime,
	mode CanonicalMode,
	rejected CanonicalRejection,
) gin.HandlerFunc {
	if rejected == nil {
		rejected = abortCanonicalConflict
	}

	return func(ctx *gin.Context) {
		if runtime == nil {
			ctx.AbortWithStatus(http.StatusServiceUnavailable)

			return
		}

		session, err := runtime.Open(ctx.Request.Context(), ctx.Request)
		if err == nil {
			ctx.Set(canonicalSessionContextKey, session)
			ctx.Next()

			return
		}

		// A store failure leaves the cookie in place, so a retry can still resume the session.
		if IsLostBrowserSession(err) {
			runtime.PurgeBrowser(ctx.Writer)
		}

		if mayContinueWithoutCanonicalSession(mode, err) {
			ctx.Next()

			return
		}

		if !mayCreateCanonicalSession(mode, err) {
			rejected(ctx, err)

			return
		}

		session, err = runtime.Create(ctx.Request.Context(), ctx.Writer, false)
		if err != nil {
			rejected(ctx, err)

			return
		}

		ctx.Set(canonicalSessionContextKey, session)
		ctx.Next()
	}
}

// abortCanonicalConflict is the default rejection: a lost session is a conflict, because the route cannot continue
// without its bound state; a store failure is a temporary unavailability. The answer is a bare status: the IDP routes
// render a page in its place for a browser navigation, which would otherwise save an empty answer as a download.
func abortCanonicalConflict(ctx *gin.Context, err error) {
	status := http.StatusServiceUnavailable
	if IsLostBrowserSession(err) {
		status = http.StatusConflict
	}

	ctx.AbortWithStatus(status)
}

// IsLostBrowserSession reports whether an open failure means the browser holds no usable session (absent, expired,
// revoked or tampered envelope), as opposed to a store failure that a retry may resolve.
func IsLostBrowserSession(err error) bool {
	return errors.Is(err, ErrEnvelopeRejected) || errors.Is(err, ErrInvalidCookie) || errors.Is(err, ErrExpiredCookie)
}

// mayContinueWithoutCanonicalSession restricts sessionless handling to logout requests whose session is lost. A store
// failure fails the logout instead: continuing would report a logout that revoked nothing.
func mayContinueWithoutCanonicalSession(mode CanonicalMode, err error) bool {
	return mode == CanonicalLogoutEntry && errors.Is(err, ErrEnvelopeRejected)
}

// mayCreateCanonicalSession restricts fresh anchors to explicit entry modes and rejected envelopes.
func mayCreateCanonicalSession(mode CanonicalMode, err error) bool {
	if !errors.Is(err, ErrEnvelopeRejected) {
		return false
	}

	return mode == CanonicalProtocolEntry || mode == CanonicalSelfServiceEntry
}

// GetCanonicalSession returns the request-scoped typed browser session.
func GetCanonicalSession(ctx *gin.Context) *CanonicalSession {
	if ctx == nil {
		return nil
	}

	value, exists := ctx.Get(canonicalSessionContextKey)
	if !exists {
		return nil
	}

	session, _ := value.(*CanonicalSession)

	return session
}

// SetCanonicalSession replaces the request-scoped session after a durable handle rotation.
func SetCanonicalSession(ctx *gin.Context, session *CanonicalSession) {
	if ctx == nil || session == nil {
		return
	}

	ctx.Set(canonicalSessionContextKey, session)
}
