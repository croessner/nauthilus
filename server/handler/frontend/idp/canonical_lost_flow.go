// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/middleware/i18n"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
)

const (
	// secFetchModeHeader is the Fetch Metadata header that tells a page navigation from a script request.
	secFetchModeHeader = "Sec-Fetch-Mode"
	// secFetchModeNavigate marks a top-level or frame navigation.
	secFetchModeNavigate = "navigate"
	// htmlMediaType identifies a request that accepts a rendered page.
	htmlMediaType = "text/html"
	// lostFlowRestartParameter marks the portal entry and its login page as reached by a lost-step restart, so a
	// browser that keeps no session cookie gets an explanation instead of another restart.
	lostFlowRestartParameter = "restart"
	// languageTagParam is the route parameter of the URL language segment.
	languageTagParam = "languageTag"
	// lostFlowRestartValue is the only accepted value of lostFlowRestartParameter.
	lostFlowRestartValue = "1"
	// sessionExpiredTitle titles the pages that explain a browser session the server no longer holds.
	sessionExpiredTitle = "Session Expired"
	// sessionNotKeptMessage explains a restart that came back without the session cookie it set.
	sessionNotKeptMessage = "Your browser did not keep the login session. Please allow cookies for this site and try again."
	// loginInterruptedMessage explains a login step that a store or backend failure interrupted.
	loginInterruptedMessage = "The login could not be continued. Please try again in a moment."
)

// errCanonicalSessionUnavailable reports a route that reached its handler without the canonical session its
// middleware should have attached.
var errCanonicalSessionUnavailable = errors.New("canonical browser session unavailable")

// abortLostLoginStep answers a login step that cannot continue; err says why its session, ticket or bound state
// could not be resolved. A store or backend failure is answered as temporarily unavailable and never discards the
// step. Otherwise script requests keep the conflict status their callers handle, and a page navigation starts over at
// the self-service portal, unless it already is such a restart: then the browser did not keep the new session, and it
// gets an explanation instead of another round.
func (h *FrontendHandler) abortLostLoginStep(ctx *gin.Context, err error) {
	switch {
	case ctx.Writer.Written():
		ctx.Abort()
	case !isLostLoginStep(err):
		h.abortLoginUnavailable(ctx, err)
	case !isPageNavigation(ctx.Request):
		ctx.AbortWithStatus(http.StatusConflict)
	case isLostFlowRestart(ctx.Request):
		h.renderLostStepPage(ctx, frontendErrorPage{
			code: "session_not_kept", title: sessionExpiredTitle, message: sessionNotKeptMessage,
			actionURL: h.selfServiceStartPath(ctx), actionLabel: "Login", status: http.StatusBadRequest,
		})
	default:
		redirectNoStore(ctx, restartStatus(ctx.Request), withLostFlowRestart(h.selfServiceStartPath(ctx)))
	}
}

// abortLoginUnavailable answers a store or backend failure behind a login page: it is logged, a page navigation gets
// a retry page and any other request a bare temporary-unavailability status.
func (h *FrontendHandler) abortLoginUnavailable(ctx *gin.Context, err error) {
	if ctx.Writer.Written() {
		ctx.Abort()

		return
	}

	h.logInterruptedLoginStep(ctx, err)

	if !isPageNavigation(ctx.Request) {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return
	}

	h.renderLostStepPage(ctx, frontendErrorPage{
		code: "login_interrupted", title: "Error", message: loginInterruptedMessage,
		status: http.StatusServiceUnavailable,
	})
}

// restartStatus redirects a form post with 303, so the browser loads the portal entry with GET.
func restartStatus(request *http.Request) int {
	if request.Method != http.MethodGet {
		return http.StatusSeeOther
	}

	return http.StatusFound
}

// redirectNoStore answers with a redirect that no cache may keep, because it depends on the browser's session.
func redirectNoStore(ctx *gin.Context, status int, target string) {
	ctx.Header("Cache-Control", "no-store")
	ctx.Redirect(status, target)
	ctx.Abort()
}

// redirectToSelfServiceStart sends a visitor of the site root to the self-service portal entry.
func (h *FrontendHandler) redirectToSelfServiceStart(ctx *gin.Context) {
	redirectNoStore(ctx, http.StatusFound, h.selfServiceStartPath(ctx))
}

// renderLostStepPage renders one frontend error page and ends the request. A rejection by the session middleware
// runs before the language middleware, so the page resolves its own localizer then and never echoes an unchecked
// language segment.
func (h *FrontendHandler) renderLostStepPage(ctx *gin.Context, page frontendErrorPage) {
	if _, localized := ctx.Get(definitions.CtxLocalizedKey); !localized && h.deps != nil {
		h.canonicalizeLanguageParam(ctx)
		i18n.Localize(ctx, h.deps.Cfg, h.deps.LangManager)
	}

	h.renderFrontendError(ctx, page)
	ctx.Abort()
}

// canonicalizeLanguageParam replaces the URL language segment with the base name the language middleware accepts, or
// clears it when it names no configured language.
func (h *FrontendHandler) canonicalizeLanguageParam(ctx *gin.Context) {
	for index := range ctx.Params {
		if ctx.Params[index].Key == languageTagParam {
			lang, ok := i18n.URLLanguage(h.deps.LangManager, ctx.Params[index].Value)
			if !ok {
				lang = ""
			}

			ctx.Params[index].Value = lang
		}
	}
}

// logInterruptedLoginStep records the store or backend failure behind a retry page. A lost step is routine, and a
// client that went away is no failure of the server, so neither is logged.
func (h *FrontendHandler) logInterruptedLoginStep(ctx *gin.Context, err error) {
	if h.deps == nil || h.deps.Logger == nil || errors.Is(err, context.Canceled) || ctx.Request.Context().Err() != nil {
		return
	}

	level.Warn(h.deps.Logger).Log(
		definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
		definitions.LogKeyMsg, "Login step could not be resolved",
		definitions.LogKeyError, err,
	)
}

// selfServiceStartPath returns the portal entry in the request's language when the URL names a configured one. The
// segment is the canonical base name the language middleware accepts, never the request's own spelling.
func (h *FrontendHandler) selfServiceStartPath(ctx *gin.Context) string {
	if h != nil && h.deps != nil {
		if lang, ok := i18n.URLLanguage(h.deps.LangManager, ctx.Param(languageTagParam)); ok {
			return frontendSelfServiceHomePath + "/" + lang
		}
	}

	return frontendSelfServiceHomePath
}

// isLostLoginStep reports whether err means the step's browser session, ticket or bound record is gone or does not
// match, as opposed to a store or backend failure that a retry may resolve.
func isLostLoginStep(err error) bool {
	return cookie.IsLostBrowserSession(err) || sessionstate.IsUnusable(err) ||
		errors.Is(err, sessionstate.ErrInvalidHandle) || errors.Is(err, flowdomain.ErrEmptyFlowID) ||
		errors.Is(err, flowdomain.ErrFlowNotFound)
}

// isPageNavigation reports whether a request loads a document. For GET, Fetch Metadata decides when the browser
// sends it, otherwise an Accept header that asks for HTML. A form post counts only with Fetch Metadata, so script
// posts of browsers without it keep their status.
func isPageNavigation(request *http.Request) bool {
	if request == nil {
		return false
	}

	mode := request.Header.Get(secFetchModeHeader)

	switch request.Method {
	case http.MethodGet:
		if mode != "" {
			return mode == secFetchModeNavigate
		}

		return strings.Contains(request.Header.Get("Accept"), htmlMediaType)
	case http.MethodPost:
		return mode == secFetchModeNavigate
	default:
		return false
	}
}

// isLostFlowRestart reports whether a request carries the restart marker of a lost-step redirect.
func isLostFlowRestart(request *http.Request) bool {
	return request != nil && request.URL.Query().Get(lostFlowRestartParameter) == lostFlowRestartValue
}

// withLostFlowRestart adds the restart marker to one local target URL; a target that does not parse is returned as
// it is.
func withLostFlowRestart(target string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return target
	}

	query := parsed.Query()
	query.Set(lostFlowRestartParameter, lostFlowRestartValue)
	parsed.RawQuery = query.Encode()

	return parsed.String()
}

// dropLostFlowRestart redirects a page that a restart reached with a session that proved to persist to its URL without
// the restart marker, so a bookmark of the page never carries it. It reports whether it answered.
func dropLostFlowRestart(ctx *gin.Context) bool {
	if ctx.Request.Method != http.MethodGet || !isLostFlowRestart(ctx.Request) {
		return false
	}

	target := *ctx.Request.URL
	query := target.Query()
	query.Del(lostFlowRestartParameter)
	target.RawQuery = query.Encode()
	target.Scheme, target.Host, target.User = "", "", nil

	redirectNoStore(ctx, http.StatusFound, target.RequestURI())

	return true
}
