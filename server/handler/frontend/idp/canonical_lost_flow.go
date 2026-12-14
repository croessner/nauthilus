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
	// lostFlowRestartParameter marks the portal entry and its login page as reached by a lost-entry restart or for a
	// session the entry just created, so a browser that keeps no session cookie gets an explanation instead of
	// another restart or the expiry page.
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
	// loginRestartFailedMessage explains a restart whose own login step was lost although its session persisted.
	loginRestartFailedMessage = "The login could not be continued. Please start again."
	// loginActionLabel labels the link that starts a fresh login at the self-service portal.
	loginActionLabel = "Login"
	// loginExpiredTitle titles the page of a login step whose login is gone.
	loginExpiredTitle = "Login Expired"
	// loginExpiredMessage explains a login step whose login is gone: only who started it can start it again.
	loginExpiredMessage = "This login is no longer valid. If you started it from an application, please start the login there again."
	// loginCanceledTitle titles the page of a login the user canceled when its client could not be told.
	loginCanceledTitle = "Login Canceled"
	// loginCanceledMessage explains a canceled login: the other sign-ins of the browser stay valid.
	loginCanceledMessage = "The login was canceled. You can close this window; other applications you are signed in to are not affected."
	// portalLoginActionLabel labels the link from an expired login step to the self-service portal login.
	portalLoginActionLabel = "Sign in to the portal"
)

var (
	// errCanonicalSessionUnavailable reports a route that reached its handler without the canonical session its
	// middleware should have attached.
	errCanonicalSessionUnavailable = errors.New("canonical browser session unavailable")
	// errCanonicalSessionSignedOut reports a protected route reached by a browser session without a signed-in identity.
	errCanonicalSessionSignedOut = errors.New("canonical browser session not signed in")
)

// abortLostEntry answers an entry whose session or flow cannot be resolved: the site root, the login page, the portal
// and its protected pages. err says why. A page navigation that names no flow starts over at the self-service portal
// in one hop, unless it already is such a restart: then it gets an explanation instead of another round. A navigation
// that names a flow continues one login and is answered like a lost login step.
func (h *FrontendHandler) abortLostEntry(ctx *gin.Context, err error) {
	if h.answerUnresolvedRequest(ctx, err) {
		return
	}

	switch {
	case isLostFlowRestart(ctx):
		h.explainLostRestart(ctx)
	case namesFlow(ctx.Request):
		h.explainExpiredLogin(ctx)
	default:
		h.restartAtSelfService(ctx)
	}
}

// abortLostLoginStep answers a login step that cannot continue; err says why its session, ticket or bound state could
// not be resolved. A page navigation gets the expiry page and never a new login: the step may belong to a login that
// an application started, and only that application can start it again.
func (h *FrontendHandler) abortLostLoginStep(ctx *gin.Context, err error) {
	if h.answerUnresolvedRequest(ctx, err) {
		return
	}

	h.explainExpiredLogin(ctx)
}

// answerUnresolvedRequest answers what entries and login steps answer alike and reports whether it did: a response
// that is already written, a store or backend failure, which never discards the login, and a script request, which
// keeps the conflict status its caller handles. A page navigation whose login is gone is left to the caller.
func (h *FrontendHandler) answerUnresolvedRequest(ctx *gin.Context, err error) bool {
	switch {
	case ctx.Writer.Written():
		ctx.Abort()
	case !isLostLoginStep(err):
		h.abortLoginUnavailable(ctx, err)
	case !isPageNavigation(ctx.Request):
		ctx.AbortWithStatus(http.StatusConflict)
	default:
		return false
	}

	return true
}

// explainExpiredLogin answers a page navigation whose login is gone with a page that says so and links to the portal
// login. It keeps the conflict status a script gets and opens no session.
func (h *FrontendHandler) explainExpiredLogin(ctx *gin.Context) {
	h.localizeLostStep(ctx)
	h.renderLostStepPage(ctx, frontendErrorPage{
		code: "login_expired", title: loginExpiredTitle, message: loginExpiredMessage,
		actionURL: h.selfServiceStartPath(ctx), actionLabel: portalLoginActionLabel, status: http.StatusConflict,
	})
}

// restartAtSelfService redirects a lost entry straight to where the portal entry would lead its browser: the portal of
// a signed-in session, otherwise the portal login page with a pending or new flow. A browser without a usable session
// gets a new one here. The target carries the restart marker, which the portal passes on to the login page it opens,
// so a restart whose login is lost again, because the browser dropped the new cookie or for any other reason, ends on
// an explanation instead of another round.
func (h *FrontendHandler) restartAtSelfService(ctx *gin.Context) {
	h.localizeLostStep(ctx)

	session := cookie.GetCanonicalSession(ctx)
	if session == nil {
		var err error

		if session, err = h.createCanonicalSession(ctx); err != nil {
			h.abortLoginUnavailable(ctx, err)

			return
		}
	}

	target, err := h.selfServiceStartTarget(ctx, session)
	if err != nil {
		h.abortLoginUnavailable(ctx, err)

		return
	}

	redirectNoStore(ctx, restartStatus(ctx.Request), withLostFlowRestart(target))
}

// createCanonicalSession opens a fresh anonymous browser session and sets its cookie on the response.
func (h *FrontendHandler) createCanonicalSession(ctx *gin.Context) (*cookie.CanonicalSession, error) {
	if h.canonicalRuntime == nil {
		return nil, errCanonicalSessionUnavailable
	}

	return h.canonicalRuntime.Create(ctx.Request.Context(), ctx.Writer, false)
}

// selfServiceStartTarget returns where the portal entry leads a browser session: the portal itself when the session
// is signed in, otherwise the portal login page with the session's pending or a new login flow.
func (h *FrontendHandler) selfServiceStartTarget(ctx *gin.Context, session *cookie.CanonicalSession) (string, error) {
	if _, authenticated := session.Identity(); authenticated {
		return h.selfServiceStartPath(ctx), nil
	}

	return h.startOrResumeCanonicalSelfServiceLogin(ctx, session)
}

// explainLostRestart answers a restart whose login was lost again with a page and a link to a fresh login. Without a
// session the browser did not keep the cookie the restart set; with one, the restart itself could not continue.
func (h *FrontendHandler) explainLostRestart(ctx *gin.Context) {
	h.localizeLostStep(ctx)

	page := frontendErrorPage{
		code: "session_not_kept", title: sessionExpiredTitle, message: sessionNotKeptMessage,
		actionURL: h.selfServiceStartPath(ctx), actionLabel: loginActionLabel, status: http.StatusBadRequest,
	}

	if cookie.GetCanonicalSession(ctx) != nil {
		page.code, page.message = "login_restart_failed", loginRestartFailedMessage
	}

	h.renderLostStepPage(ctx, page)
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
		code: "login_interrupted", title: errorPageTitle, message: loginInterruptedMessage,
		status: http.StatusServiceUnavailable,
	})
}

// restartStatus redirects a form post of a protected portal page with 303, so the browser loads the portal entry with
// GET.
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

// redirectSiteRootProbe answers a site-root request that is no page navigation, such as a probe or a scanner, with a
// plain redirect to the portal entry, so only a browser that opens the site gets a session and a login flow.
func (h *FrontendHandler) redirectSiteRootProbe(ctx *gin.Context) {
	if isPageNavigation(ctx.Request) {
		ctx.Next()

		return
	}

	redirectNoStore(ctx, http.StatusFound, h.selfServiceStartPath(ctx))
}

// openSelfService sends a visitor of the site root where the portal entry would: to the portal when signed in,
// otherwise straight to the portal login page.
func (h *FrontendHandler) openSelfService(ctx *gin.Context) {
	h.localizeLostStep(ctx)

	session := cookie.GetCanonicalSession(ctx)
	if session == nil {
		h.abortLoginUnavailable(ctx, errCanonicalSessionUnavailable)

		return
	}

	target, err := h.selfServiceStartTarget(ctx, session)
	if err != nil {
		h.abortLoginUnavailable(ctx, err)

		return
	}

	redirectNoStore(ctx, http.StatusFound, markUnkeptSession(ctx, session, target))
}

// renderLostStepPage renders one frontend error page and ends the request. A rejection by the session middleware
// runs before the language middleware, so the page resolves its own localizer then and never echoes an unchecked
// language segment.
func (h *FrontendHandler) renderLostStepPage(ctx *gin.Context, page frontendErrorPage) {
	if _, localized := ctx.Get(definitions.CtxLocalizedKey); !localized && h.deps != nil {
		h.localizeLostStep(ctx)
		i18n.Localize(ctx, h.deps.Cfg, h.deps.LangManager)
	}

	h.renderFrontendError(ctx, page)
	ctx.Abort()
}

// localizeLostStep prepares the language of an answer that may be built before the language middleware runs: it
// canonicalizes the URL language segment and fills a missing or unsupported one from the language cookie, the browser
// or the configured default. Pages and redirects built from it then carry the language the middleware would redirect
// to anyway, which spares the browser that extra hop.
func (h *FrontendHandler) localizeLostStep(ctx *gin.Context) {
	if h == nil || h.deps == nil {
		return
	}

	h.canonicalizeLanguageParam(ctx)

	if ctx.Param(languageTagParam) != "" {
		return
	}

	if lang := i18n.RequestLanguage(ctx, h.deps.Cfg, h.deps.LangManager); lang != "" {
		setLanguageParam(ctx, lang)
	}
}

// setLanguageParam sets the URL language segment of a request, also on a route that has none.
func setLanguageParam(ctx *gin.Context, lang string) {
	for index := range ctx.Params {
		if ctx.Params[index].Key == languageTagParam {
			ctx.Params[index].Value = lang

			return
		}
	}

	ctx.Params = append(ctx.Params, gin.Param{Key: languageTagParam, Value: lang})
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

// isLostLoginStep reports whether err means the step's browser session, its sign-in, ticket or bound record is gone or
// does not match, as opposed to a store or backend failure that a retry may resolve. A revision conflict counts as
// lost: another request of the same browser already moved the step on.
func isLostLoginStep(err error) bool {
	return cookie.IsLostBrowserSession(err) || sessionstate.IsUnusable(err) ||
		errors.Is(err, sessionstate.ErrRevisionConflict) || errors.Is(err, errCanonicalSessionSignedOut) ||
		errors.Is(err, flowdomain.ErrEmptyFlowID) || errors.Is(err, flowdomain.ErrFlowNotFound)
}

// namesFlow reports whether the URL of a request names the login flow it continues, even with a malformed ticket. It
// reads the URL only: a rejected request never has its body parsed.
func namesFlow(request *http.Request) bool {
	return request != nil && strings.TrimSpace(request.URL.Query().Get(flowdomain.FlowTicketParameter)) != ""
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

// isLostFlowRestart reports whether a page navigation carried the restart marker of a lost-entry redirect, which
// NavigationMiddleware takes off its URL.
func isLostFlowRestart(ctx *gin.Context) bool {
	return ctx.GetBool(lostFlowRestartContextKey)
}

// markUnkeptSession adds the restart marker to the login page an entry redirects to when the browser has not shown yet
// that it keeps the session cookie: the entry created the session, or the request already was a restart. A browser
// that drops the cookie then gets an explanation on its next hop instead of the expiry page.
func markUnkeptSession(ctx *gin.Context, session *cookie.CanonicalSession, target string) string {
	if !isLostFlowRestart(ctx) && !session.Created() {
		return target
	}

	return withLostFlowRestart(target)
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
