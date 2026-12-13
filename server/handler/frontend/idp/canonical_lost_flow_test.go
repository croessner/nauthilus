// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
)

const (
	// testRestartQuery is the query a lost-step restart appends.
	testRestartQuery = "?" + lostFlowRestartParameter + "=" + lostFlowRestartValue
	// testLostFlowTicket is the flow ticket of canonicalDecisionOIDCState.
	testLostFlowTicket = "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"
	// testStaleFlowTicket is a well-formed flow ticket that no session holds.
	testStaleFlowTicket = "RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRQ"
)

// lostFlowCookie selects the session cookie a lost-flow request carries.
type lostFlowCookie int

const (
	lostFlowNoCookie lostFlowCookie = iota
	lostFlowLiveCookie
	lostFlowTamperedCookie
	lostFlowAuthenticatedCookie
)

// lostFlowRequest describes one browser request that reaches a login step without a usable flow.
type lostFlowRequest struct {
	headers      map[string]string
	name         string
	method       string
	target       string
	wantLocation string
	// wantLoginAt is the login page a restart opens with a fresh flow ticket; the ticket is random, so the location is
	// checked by path, ticket and restart marker instead of wantLocation.
	wantLoginAt string
	wantBody    string
	wantStatus  int
	cookie      lostFlowCookie
	// wantMarker expects the restart marker on wantLoginAt: a lost-entry restart sets it, and so does an entry that
	// opens a login for a session it just created, because the browser has not shown yet that it keeps the cookie.
	wantMarker bool
	// wantNoSession forbids a new session cookie: only a restart opens a session.
	wantNoSession bool
}

// expiredLogin describes the answer to a page navigation whose login step is gone: the expiry page with a link to the
// portal login in the given language, without a new session or login flow.
func expiredLogin(request lostFlowRequest, lang string) lostFlowRequest {
	request.wantStatus = http.StatusConflict
	request.wantBody = loginExpiredMessage + `|<a href="` + frontendSelfServiceHomePath + "/" + lang + `">`
	request.wantNoSession = true

	return request
}

// TestCanonicalLostFlowNavigation pins what a browser gets when the session or flow behind a frontend page is gone.
// An entry, such as the login page or a portal page, that names no flow starts over at the portal login in one hop. A
// login step, or any page that names a flow, belongs to one login, possibly started by an application that alone can
// start it again: a navigation gets the expiry page with a link to the portal login instead of an empty 409, which
// browsers offer as a file download, and never a new login. Script requests keep the 409 their callers rely on, and a
// browser that keeps no cookie gets an explanation instead of a redirect loop.
func TestCanonicalLostFlowNavigation(t *testing.T) {
	for _, tc := range slices.Concat(
		lostEntryCases(), lostStepCases(), lostMFAStepCases(), lostScriptCases(), lostFlowRestartCases(),
	) {
		t.Run(tc.name, func(t *testing.T) {
			assertLostFlowResponse(t, tc, serveLostFlowRequest(t, tc))
		})
	}
}

// lostEntryCases lists navigations to entries that name no flow: they reach the portal login page, or the portal of a
// signed-in browser, in one hop.
func lostEntryCases() []lostFlowRequest {
	navigate := lostFlowNavigation
	home := frontendSelfServiceHomePath

	return []lostFlowRequest{
		{name: "expired session on localized login page", method: http.MethodGet, target: "/login/de",
			headers: navigate, wantStatus: http.StatusFound, wantLoginAt: "/login/de", wantMarker: true},
		{name: "language cookie fills a missing segment", method: http.MethodGet, target: "/login",
			headers:    map[string]string{secFetchModeHeader: secFetchModeNavigate, "Cookie": definitions.LanguageCookieName + "=de"},
			wantStatus: http.StatusFound, wantLoginAt: "/login/de", wantMarker: true},
		{name: "browser language fills a missing segment", method: http.MethodGet, target: "/login",
			headers:    map[string]string{secFetchModeHeader: secFetchModeNavigate, "Accept-Language": "de-DE,de;q=0.9"},
			wantStatus: http.StatusFound, wantLoginAt: "/login/de", wantMarker: true},
		{name: "language tag is canonicalized", method: http.MethodGet, target: "/login/DE",
			headers: navigate, wantStatus: http.StatusFound, wantLoginAt: "/login/de", wantMarker: true},
		{name: "tampered cookie on login page", method: http.MethodGet, target: "/login/en",
			headers: navigate, cookie: lostFlowTamperedCookie,
			wantStatus: http.StatusFound, wantLoginAt: "/login/en", wantMarker: true},
		{name: "expired session on portal enrollment", method: http.MethodGet, target: "/mfa/totp/register/de",
			headers: navigate, wantStatus: http.StatusFound, wantLoginAt: "/login/de", wantMarker: true},
		{name: "live session without a login flow", method: http.MethodGet, target: "/login/de",
			headers: navigate, cookie: lostFlowLiveCookie, wantStatus: http.StatusFound, wantLoginAt: "/login/de",
			wantMarker: true},
		{name: "signed-out session on a portal page", method: http.MethodGet, target: "/mfa/webauthn/devices/de",
			headers: navigate, cookie: lostFlowLiveCookie, wantStatus: http.StatusFound, wantLoginAt: "/login/de",
			wantMarker: true},
		{name: "site root opens the portal login", method: http.MethodGet, target: "/",
			headers: navigate, wantStatus: http.StatusFound, wantLoginAt: "/login/en", wantMarker: true},
		{name: "portal home without a cookie marks its login page", method: http.MethodGet,
			target: frontendSelfServiceHomePath + "/de", headers: navigate,
			wantStatus: http.StatusFound, wantLoginAt: "/login/de", wantMarker: true},
		{name: "portal home of a live session opens its login page", method: http.MethodGet,
			target: frontendSelfServiceHomePath + "/de", headers: navigate, cookie: lostFlowLiveCookie,
			wantStatus: http.StatusFound, wantLoginAt: "/login/de"},
		{name: "site root of a signed-in browser opens the portal", method: http.MethodGet, target: "/",
			headers: navigate, cookie: lostFlowAuthenticatedCookie, wantStatus: http.StatusFound, wantLocation: home + "/en"},
	}
}

// lostFlowNavigation and lostFlowScript are the request headers of a page navigation and of a script request.
var (
	lostFlowNavigation = map[string]string{secFetchModeHeader: secFetchModeNavigate, "Accept": htmlMediaType}
	lostFlowScript     = map[string]string{secFetchModeHeader: "cors", "Accept": "application/json"}
)

// lostFlowStaleQuery names a login flow that no session holds.
const lostFlowStaleQuery = "?flow=" + testStaleFlowTicket

// lostStepCases lists navigations against login steps and pages that name a flow.
func lostStepCases() []lostFlowRequest {
	navigate := lostFlowNavigation
	stale := lostFlowStaleQuery

	return []lostFlowRequest{
		expiredLogin(lostFlowRequest{name: "expired session on localized TOTP step", method: http.MethodGet,
			target: "/login/totp/de", headers: navigate}, "de"),
		expiredLogin(lostFlowRequest{name: "tampered cookie on TOTP step", method: http.MethodGet,
			target: "/login/totp/en", headers: navigate, cookie: lostFlowTamperedCookie}, "en"),
		expiredLogin(lostFlowRequest{name: "step language tag is canonicalized", method: http.MethodGet,
			target: "/login/totp/DE", headers: navigate}, "de"),
		expiredLogin(lostFlowRequest{name: "expired session on step without language", method: http.MethodGet,
			target: "/login/recovery", headers: map[string]string{"Accept": "text/html,application/xhtml+xml"}}, "en"),
		expiredLogin(lostFlowRequest{name: "browser language fills a missing step segment", method: http.MethodGet,
			target: "/login/recovery", headers: map[string]string{
				secFetchModeHeader: secFetchModeNavigate, "Accept-Language": "de-DE,de;q=0.9"}}, "de"),
		expiredLogin(lostFlowRequest{name: "unsupported language tag is replaced", method: http.MethodGet,
			target: "/login/mfa/xx", headers: navigate}, "en"),
		expiredLogin(lostFlowRequest{name: "live session without a TOTP step", method: http.MethodGet,
			target: "/login/totp/de", headers: navigate, cookie: lostFlowLiveCookie}, "de"),
		expiredLogin(lostFlowRequest{name: "live session without an MFA selection", method: http.MethodGet,
			target: "/login/mfa/en", headers: navigate, cookie: lostFlowLiveCookie}, "en"),
		expiredLogin(lostFlowRequest{name: "authenticated session without a TOTP step", method: http.MethodGet,
			target: "/login/totp/de", headers: navigate, cookie: lostFlowAuthenticatedCookie}, "de"),
		expiredLogin(lostFlowRequest{name: "form post with expired session", method: http.MethodPost,
			target: "/login/totp/de", headers: navigate}, "de"),
		expiredLogin(lostFlowRequest{name: "expired session on recovery post", method: http.MethodPost,
			target: "/login/recovery/de", headers: navigate}, "de"),
		expiredLogin(lostFlowRequest{name: "stale ticket on the login page", method: http.MethodGet,
			target: "/login/de" + stale, headers: navigate}, "de"),
		expiredLogin(lostFlowRequest{name: "stale ticket on the login page of a live session", method: http.MethodGet,
			target: "/login/de" + stale, headers: navigate, cookie: lostFlowLiveCookie}, "de"),
		expiredLogin(lostFlowRequest{name: "password post of an expired login page", method: http.MethodPost,
			target: "/login/de?flow=" + testLostFlowTicket, headers: navigate}, "de"),
		expiredLogin(lostFlowRequest{name: "restart marker on a step starts nothing", method: http.MethodGet,
			target: "/login/totp/de" + testRestartQuery, headers: navigate}, "de"),
	}
}

// lostMFAStepCases lists navigations and script requests against the enrollment and continuation steps under /mfa.
func lostMFAStepCases() []lostFlowRequest {
	navigate := lostFlowNavigation
	stale := lostFlowStaleQuery

	return []lostFlowRequest{
		expiredLogin(lostFlowRequest{name: "expired session on required enrollment", method: http.MethodGet,
			target: "/mfa/totp/register/de" + stale, headers: navigate}, "de"),
		expiredLogin(lostFlowRequest{name: "expired session on a continuation step", method: http.MethodGet,
			target: "/mfa/register/continue/de", headers: navigate}, "de"),
		expiredLogin(lostFlowRequest{name: "signed-out session on a continuation step", method: http.MethodGet,
			target: "/mfa/register/continue/de", headers: navigate, cookie: lostFlowLiveCookie}, "de"),
		expiredLogin(lostFlowRequest{name: "signed-out session on required enrollment", method: http.MethodGet,
			target: "/mfa/totp/register/de" + stale, headers: navigate, cookie: lostFlowLiveCookie}, "de"),
		expiredLogin(lostFlowRequest{name: "stale ticket on the required-registration continuation", method: http.MethodGet,
			target: "/mfa/register/continue/de" + stale, headers: navigate, cookie: lostFlowAuthenticatedCookie}, "de"),
		expiredLogin(lostFlowRequest{name: "stale ticket on the required-registration cancel", method: http.MethodGet,
			target: "/mfa/register/cancel/de" + stale, headers: navigate, cookie: lostFlowAuthenticatedCookie}, "de"),
		expiredLogin(lostFlowRequest{name: "stale ticket on the self-service continuation", method: http.MethodGet,
			target: "/mfa/self-service/continue/de" + stale, headers: navigate, cookie: lostFlowAuthenticatedCookie}, "de"),
	}
}

// lostScriptCases lists script requests, which keep a bare status instead of a page.
func lostScriptCases() []lostFlowRequest {
	script := lostFlowScript

	return []lostFlowRequest{
		{name: "script request of a signed-out session", method: http.MethodGet, target: "/mfa/webauthn/devices/de",
			headers: script, cookie: lostFlowLiveCookie, wantStatus: http.StatusUnauthorized},
		{name: "script request keeps conflict", method: http.MethodGet, target: "/login/webauthn/begin/de",
			headers: script, wantStatus: http.StatusConflict},
		{name: "script request accepting HTML keeps conflict", method: http.MethodGet, target: "/login/totp/de",
			headers:    map[string]string{secFetchModeHeader: "cors", "Accept": htmlMediaType},
			wantStatus: http.StatusConflict},
		{name: "script request on live session keeps conflict", method: http.MethodGet, target: "/login/webauthn/begin/de",
			headers: script, cookie: lostFlowLiveCookie, wantStatus: http.StatusConflict},
		{name: "script post keeps conflict", method: http.MethodPost, target: "/login/totp/de",
			headers: map[string]string{"Accept": htmlMediaType}, wantStatus: http.StatusConflict},
		{name: "script request on an entry keeps conflict", method: http.MethodGet, target: "/login/de",
			headers: script, wantStatus: http.StatusConflict},
	}
}

// TestCanonicalLostFlowRestartKeepsMarkerThroughPortalEntry pins that the portal entry passes the restart marker on to
// the login page it opens, so a browser that drops the new cookie is recognized on the next hop.
func TestCanonicalLostFlowRestartKeepsMarkerThroughPortalEntry(t *testing.T) {
	response := serveLostFlowRequest(t, lostFlowRequest{
		method: http.MethodGet, target: frontendSelfServiceHomePath + "/de" + testRestartQuery,
		headers: map[string]string{secFetchModeHeader: secFetchModeNavigate, "Accept": htmlMediaType},
	})

	location, err := url.Parse(response.Header().Get("Location"))
	if response.Code != http.StatusFound || err != nil {
		t.Fatalf("portal entry: status=%d location=%q err=%v", response.Code, response.Header().Get("Location"), err)
	}

	query := location.Query()
	if location.Path != "/login/de" || query.Get(flowdomain.FlowTicketParameter) == "" ||
		query.Get(lostFlowRestartParameter) != lostFlowRestartValue {
		t.Fatalf("portal entry location = %q, want the login page with ticket and restart marker", location)
	}
}

// TestCanonicalLostStepStoreFailureRendersRetryPage pins that a store or backend failure never discards the step: a
// page navigation gets a retry page and a script request a temporary-unavailability status.
func TestCanonicalLostStepStoreFailureRendersRetryPage(t *testing.T) {
	gin.SetMode(gin.TestMode)

	handler := &FrontendHandler{deps: &deps.Deps{
		Cfg: &mockFrontendCfg{}, Env: config.NewTestEnvironmentConfig(),
		LangManager: &mockMultiLangManager{}, Logger: slog.Default(),
	}}
	storeFailure := fmt.Errorf("canonical MFA selection: availability: %w", errors.New("ldap: connection reset"))

	for _, tc := range []struct {
		headers    map[string]string
		name       string
		wantBody   string
		wantStatus int
	}{
		{name: "navigation", headers: map[string]string{secFetchModeHeader: secFetchModeNavigate},
			wantStatus: http.StatusServiceUnavailable, wantBody: loginInterruptedMessage},
		{name: "script", headers: map[string]string{secFetchModeHeader: "cors"},
			wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			router.SetHTMLTemplate(lostFlowErrorTemplate())
			router.GET("/login/mfa/:languageTag", func(ctx *gin.Context) { handler.abortLostLoginStep(ctx, storeFailure) })

			request := httptest.NewRequest(http.MethodGet, "/login/mfa/de", nil)
			for name, value := range tc.headers {
				request.Header.Set(name, value)
			}

			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)

			assertLostFlowResponse(t, lostFlowRequest{wantStatus: tc.wantStatus, wantBody: tc.wantBody}, response)
		})
	}
}

// TestIsLostLoginStepClassifiesSelectionErrors keeps lost state apart from failures a retry may resolve.
func TestIsLostLoginStepClassifiesSelectionErrors(t *testing.T) {
	_, handleErr := sessionstate.ParseHandle("truncated")

	for _, lost := range []error{
		cookie.ErrEnvelopeRejected, sessionstate.ErrBindingMismatch, flowdomain.ErrEmptyFlowID, handleErr,
		fmt.Errorf("canonical MFA selection: step-up: %w", sessionstate.ErrNotFound),
		// A concurrent request of the same browser already moved the step on, as a double submit does.
		sessionstate.ErrRevisionConflict,
	} {
		if !isLostLoginStep(lost) {
			t.Errorf("isLostLoginStep(%v) = false, want true", lost)
		}
	}

	for _, transient := range []error{errors.New("redis: i/o timeout"), flowdomain.ErrAmbiguousLoginFlow} {
		if isLostLoginStep(transient) {
			t.Errorf("isLostLoginStep(%v) = true, want false", transient)
		}

		if status := canonicalStateWriteStatus(transient); status != http.StatusServiceUnavailable {
			t.Errorf("canonicalStateWriteStatus(%v) = %d, want %d", transient, status, http.StatusServiceUnavailable)
		}
	}
}

// assertLostFlowResponse checks status, redirect target, page text and, on redirects, cache suppression.
func assertLostFlowResponse(t *testing.T, tc lostFlowRequest, response *httptest.ResponseRecorder) {
	t.Helper()

	if response.Code != tc.wantStatus {
		t.Fatalf("status = %d, want %d (body %q)", response.Code, tc.wantStatus, response.Body.String())
	}

	if tc.wantLoginAt != "" {
		assertLostFlowLoginRestart(t, tc, response)
	} else if location := response.Header().Get("Location"); location != tc.wantLocation {
		t.Fatalf("location = %q, want %q", location, tc.wantLocation)
	}

	if (tc.wantLocation != "" || tc.wantLoginAt != "") && response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("redirect Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
	}

	if !strings.Contains(response.Body.String(), tc.wantBody) {
		t.Fatalf("body = %q, want it to contain %q", response.Body.String(), tc.wantBody)
	}

	if tc.wantNoSession && setsSessionCookie(response) {
		t.Fatal("expiry page opened a new session; only a restart may")
	}
}

// assertLostFlowLoginRestart checks that a redirect leads to the portal login page with a fresh flow ticket and the
// expected restart marker, and sets a new session cookie exactly when the browser held no usable session.
func assertLostFlowLoginRestart(t *testing.T, tc lostFlowRequest, response *httptest.ResponseRecorder) {
	t.Helper()

	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatalf("location %q: %v", response.Header().Get("Location"), err)
	}

	query := location.Query()
	ticket := query.Get(flowdomain.FlowTicketParameter)

	if location.Path != tc.wantLoginAt || ticket == "" || ticket == testLostFlowTicket {
		t.Fatalf("location = %q, want %s with a fresh flow ticket", location, tc.wantLoginAt)
	}

	if marked := query.Get(lostFlowRestartParameter) == lostFlowRestartValue; marked != tc.wantMarker {
		t.Fatalf("location = %q, restart marker = %v, want %v", location, marked, tc.wantMarker)
	}

	browserHeldSession := tc.cookie == lostFlowLiveCookie || tc.cookie == lostFlowAuthenticatedCookie
	if created := setsSessionCookie(response); created == browserHeldSession {
		t.Fatalf("new session cookie = %v, want it exactly when the browser held no usable session", created)
	}
}

// setsSessionCookie reports whether a response sets a non-empty canonical session cookie.
func setsSessionCookie(response *httptest.ResponseRecorder) bool {
	for _, set := range response.Result().Cookies() {
		if set.Name == definitions.SecureDataCookieName && set.Value != "" {
			return true
		}
	}

	return false
}

// testLoginPageBody is what the login page stand-in renders.
const testLoginPageBody = "login page"

// lostFlowErrorTemplate stands in for idp_error.html with the fields a lost-step page fills, and for the login page.
func lostFlowErrorTemplate() *template.Template {
	pages := template.Must(template.New("idp_error.html").Parse(
		`{{ .ErrorTitle }}|{{ .ErrorMessage }}|<a href="{{ .ErrorActionURL }}">{{ .ErrorActionLabel }}</a>`))

	return template.Must(pages.New("idp_login.html").Parse(testLoginPageBody))
}

// lostFlowRestartCases lists requests that carry the restart marker of an entry restart: a page the restart reached
// renders at once, and a restart that loses its login again ends on an explanation instead of looping.
func lostFlowRestartCases() []lostFlowRequest {
	navigate := lostFlowNavigation
	home := frontendSelfServiceHomePath
	restarted := "?flow=" + testLostFlowTicket + "&" + testRestartQuery[1:]
	staleRestart := "?flow=" + testStaleFlowTicket + "&" + testRestartQuery[1:]

	return []lostFlowRequest{
		{name: "restart without the new cookie explains instead of looping", method: http.MethodGet,
			target: "/login/de" + restarted, headers: navigate,
			wantStatus: http.StatusBadRequest, wantBody: sessionNotKeptMessage},
		{name: "restart rejected again with a cookie explains instead of looping", method: http.MethodGet,
			target: "/login/DE" + restarted, headers: navigate, cookie: lostFlowTamperedCookie,
			wantStatus: http.StatusBadRequest, wantBody: `href="` + home + `/de"`},
		{name: "restart whose login is lost in a live session explains", method: http.MethodGet,
			target: "/login/de" + staleRestart, headers: navigate, cookie: lostFlowLiveCookie,
			wantStatus: http.StatusBadRequest, wantBody: loginRestartFailedMessage},
		{name: "restart reaching its login page renders it", method: http.MethodGet,
			target: "/login/de" + restarted, headers: navigate, cookie: lostFlowLiveCookie,
			wantStatus: http.StatusOK, wantBody: testLoginPageBody},
	}
}

// serveLostFlowRequest sends one request through the registered canonical frontend routes, with a live session that
// holds one OIDC login flow.
func serveLostFlowRequest(t *testing.T, tc lostFlowRequest) *httptest.ResponseRecorder {
	t.Helper()

	router, _, runtime, sessionCookie := newLostFlowRouter(t)

	request := httptest.NewRequest(tc.method, tc.target, nil)
	for name, value := range tc.headers {
		request.Header.Set(name, value)
	}

	switch tc.cookie {
	case lostFlowLiveCookie:
		request.AddCookie(sessionCookie)
	case lostFlowAuthenticatedCookie:
		authenticateCanonicalFixture(t, runtime, sessionCookie)
		request.AddCookie(sessionCookie)
	case lostFlowTamperedCookie:
		request.AddCookie(&http.Cookie{Name: definitions.SecureDataCookieName, Value: "tampered"})
	case lostFlowNoCookie:
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	return response
}

// newLostFlowRouter registers the canonical frontend routes, behind the navigation middleware and an outer panic
// recovery as in the server, over a live session that holds one OIDC login flow. It also returns the route group, so
// tests can add probe routes behind the same middleware.
func newLostFlowRouter(t *testing.T) (*gin.Engine, *gin.RouterGroup, *cookie.CanonicalRuntime, *http.Cookie) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	runtime, sessionCookie, _ := seedCanonicalIDPFlow(t, canonicalDecisionOIDCState(""))

	handler, err := NewCanonicalFrontendHandler(&deps.Deps{
		Cfg: &mockFrontendCfg{}, Env: config.NewTestEnvironmentConfig(),
		LangManager: &mockMultiLangManager{}, Logger: slog.Default(),
	}, runtime)
	if err != nil {
		t.Fatalf("compose canonical frontend registrar: %v", err)
	}

	router := gin.New()
	router.SetHTMLTemplate(lostFlowErrorTemplate())
	router.Use(gin.RecoveryWithWriter(io.Discard), bufferingTestWriterMiddleware())

	routes := router.Group("", handler.NavigationMiddleware())
	handler.Register(routes)

	return router, routes, runtime, sessionCookie
}

// bufferingTestHeader makes bufferingTestWriterMiddleware buffer the body of a request.
const bufferingTestHeader = "X-Test-Buffer-Body"

// bufferingTestWriterMiddleware stands in for a compressing writer: on request it keeps the body until the handlers
// returned, so the writer it wraps reports no size while they run.
func bufferingTestWriterMiddleware() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		if ctx.GetHeader(bufferingTestHeader) == "" {
			ctx.Next()

			return
		}

		writer := &bufferingTestWriter{ResponseWriter: ctx.Writer}
		ctx.Writer = writer

		ctx.Next()

		ctx.Writer = writer.ResponseWriter
		_, _ = writer.ResponseWriter.Write(writer.body.Bytes())
	}
}

// bufferingTestWriter buffers every body write until its middleware flushes it.
type bufferingTestWriter struct {
	gin.ResponseWriter
	body bytes.Buffer
}

// Write buffers the body.
func (w *bufferingTestWriter) Write(data []byte) (int, error) {
	return w.body.Write(data)
}

// WriteString buffers the body.
func (w *bufferingTestWriter) WriteString(data string) (int, error) {
	return w.body.WriteString(data)
}

// navigationProbe is one request against the probe routes of TestNavigationNeverGetsAnEmptyErrorAnswer.
type navigationProbe struct {
	headers    map[string]string
	method     string
	target     string
	wantBody   string
	wantType   string
	wantStatus int
}

// TestNavigationNeverGetsAnEmptyErrorAnswer pins that a page navigation which a handler answers with a bare error
// status, or which panics, gets a rendered error page: browsers offer an empty answer without a content type as a file
// download. Script requests and answers that bring their own body keep them, also behind a writer that buffers the
// body, such as a compressing one.
func TestNavigationNeverGetsAnEmptyErrorAnswer(t *testing.T) {
	router, routes, _, _ := newLostFlowRouter(t)
	routes.GET("/probe/conflict/:languageTag", func(ctx *gin.Context) { ctx.AbortWithStatus(http.StatusConflict) })
	routes.POST("/probe/unavailable", func(ctx *gin.Context) { ctx.AbortWithStatus(http.StatusServiceUnavailable) })
	routes.GET("/probe/status", func(ctx *gin.Context) { ctx.Status(http.StatusNotFound) })
	routes.GET("/probe/json", func(ctx *gin.Context) { ctx.JSON(http.StatusConflict, gin.H{"error": "conflict"}) })
	routes.GET("/probe/panic", func(*gin.Context) { panic("probe") })
	routes.GET("/probe/flush", func(ctx *gin.Context) {
		ctx.Status(http.StatusConflict)
		ctx.Writer.Flush()
	})

	for _, tc := range navigationProbes() {
		t.Run(tc.method+" "+tc.target+" "+tc.headers[secFetchModeHeader]+tc.headers[bufferingTestHeader], func(t *testing.T) {
			response := serveNavigationProbe(router, tc)

			contentType := response.Header().Get("Content-Type")
			if response.Code != tc.wantStatus || !strings.HasPrefix(contentType, tc.wantType) ||
				!strings.Contains(response.Body.String(), tc.wantBody) || (tc.wantType == "") != (response.Body.Len() == 0) {
				t.Fatalf("status=%d type=%q body=%q, want %d %q containing %q",
					response.Code, contentType, response.Body.String(), tc.wantStatus, tc.wantType, tc.wantBody)
			}

			if strings.Count(response.Body.String(), "|") > 2 {
				t.Fatalf("body %q holds more than one page", response.Body.String())
			}
		})
	}
}

// navigationProbes lists the probe requests and the answers they must get.
func navigationProbes() []navigationProbe {
	navigate := lostFlowNavigation
	buffered := map[string]string{secFetchModeHeader: secFetchModeNavigate, bufferingTestHeader: "1"}

	return []navigationProbe{
		{method: http.MethodGet, target: "/probe/conflict/de", headers: navigate, wantStatus: http.StatusConflict,
			wantType: htmlMediaType, wantBody: `href="` + frontendSelfServiceHomePath + `/de"`},
		{method: http.MethodPost, target: "/probe/unavailable", headers: navigate,
			wantStatus: http.StatusServiceUnavailable, wantType: htmlMediaType, wantBody: requestUnavailableMessage},
		{method: http.MethodGet, target: "/probe/status", headers: map[string]string{"Accept": htmlMediaType},
			wantStatus: http.StatusNotFound, wantType: htmlMediaType, wantBody: requestFailedMessage},
		{method: http.MethodGet, target: "/probe/panic", headers: navigate,
			wantStatus: http.StatusInternalServerError, wantType: htmlMediaType, wantBody: requestUnavailableMessage},
		{method: http.MethodGet, target: "/probe/json", headers: navigate, wantStatus: http.StatusConflict,
			wantType: "application/json", wantBody: `"conflict"`},
		{method: http.MethodGet, target: "/probe/json", headers: buffered, wantStatus: http.StatusConflict,
			wantType: "application/json", wantBody: `"conflict"`},
		{method: http.MethodGet, target: "/login/de" + testRestartQuery, headers: buffered,
			wantStatus: http.StatusBadRequest, wantType: htmlMediaType, wantBody: sessionNotKeptMessage},
		{method: http.MethodGet, target: "/probe/flush", headers: navigate, wantStatus: http.StatusConflict},
		{method: http.MethodGet, target: "/probe/conflict/de", wantStatus: http.StatusConflict,
			headers: map[string]string{secFetchModeHeader: "cors", "Accept": htmlMediaType}},
	}
}

// serveNavigationProbe sends one probe request.
func serveNavigationProbe(router *gin.Engine, tc navigationProbe) *httptest.ResponseRecorder {
	request := httptest.NewRequest(tc.method, tc.target, nil)
	for name, value := range tc.headers {
		request.Header.Set(name, value)
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	return response
}

// TestSiteRootProbeCreatesNoSession pins that a site-root request that is no page navigation, such as a health probe
// or a scanner, gets a plain redirect to the portal entry without a session or login flow.
func TestSiteRootProbeCreatesNoSession(t *testing.T) {
	router, _, _, _ := newLostFlowRouter(t)
	response := httptest.NewRecorder()

	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))

	if response.Code != http.StatusFound || response.Header().Get("Location") != frontendSelfServiceHomePath ||
		len(response.Result().Cookies()) != 0 {
		t.Fatalf("site root probe: status=%d location=%q cookies=%v",
			response.Code, response.Header().Get("Location"), response.Result().Cookies())
	}
}

// TestNavigationTakesRestartMarkerOffTheURL pins that a page reached by a restart never builds links, such as the
// language switch, that carry the restart marker, while a later lost step in the same request still sees it. The
// other query pairs keep their order and encoding. A GET without a language segment keeps the marker in its URL for
// the language redirect that follows.
func TestNavigationTakesRestartMarkerOffTheURL(t *testing.T) {
	router, routes, _, _ := newLostFlowRouter(t)

	var (
		query  string
		marked bool
	)

	probe := func(ctx *gin.Context) {
		query, marked = ctx.Request.URL.RawQuery, isLostFlowRestart(ctx)

		ctx.Status(http.StatusNoContent)
	}

	routes.GET("/probe/links/:languageTag", probe)
	routes.GET("/probe/links", probe)

	for target, want := range map[string]string{
		"/probe/links/de?z=1&flow=a%2Fb&restart=1&a=2": "z=1&flow=a%2Fb&a=2",
		"/probe/links?flow=abc&restart=1":              "flow=abc&restart=1",
	} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		request.Header.Set(secFetchModeHeader, secFetchModeNavigate)
		router.ServeHTTP(httptest.NewRecorder(), request)

		if query != want || !marked {
			t.Errorf("%s: query = %q, marked = %v; want %q and the marker in the request context", target, query, marked, want)
		}
	}
}

// TestCanonicalizeLanguageParamClearsUnsupportedSegments pins that a page rendered before the language middleware
// uses the canonical spelling of a configured language and falls back to the other sources for any other segment.
func TestCanonicalizeLanguageParamClearsUnsupportedSegments(t *testing.T) {
	handler := &FrontendHandler{deps: &deps.Deps{LangManager: &mockMultiLangManager{}}}

	for input, want := range map[string]string{"DE": "de", "xx": "", "de-CH": ""} {
		ctx := &gin.Context{Params: gin.Params{{Key: languageTagParam, Value: input}}}
		handler.canonicalizeLanguageParam(ctx)

		if got := ctx.Param(languageTagParam); got != want {
			t.Errorf("canonicalizeLanguageParam(%q) = %q, want %q", input, got, want)
		}
	}
}

// TestLogInterruptedLoginStepIgnoresClientCancel keeps requests the client abandoned out of the failure log.
func TestLogInterruptedLoginStepIgnoresClientCancel(t *testing.T) {
	var logs strings.Builder

	handler := &FrontendHandler{deps: &deps.Deps{Logger: slog.New(slog.NewTextHandler(&logs, nil))}}
	requestContext, cancel := context.WithCancel(context.Background())
	cancel()

	ctx := &gin.Context{Request: httptest.NewRequest(http.MethodGet, "/login/de", nil).WithContext(requestContext)}
	handler.logInterruptedLoginStep(ctx, fmt.Errorf("session redis load: %w", context.Canceled))

	if logs.Len() != 0 {
		t.Fatalf("client cancel was logged: %q", logs.String())
	}

	ctx.Request = httptest.NewRequest(http.MethodGet, "/login/de", nil)
	handler.logInterruptedLoginStep(ctx, errors.New("redis: i/o timeout"))

	if !strings.Contains(logs.String(), "Login step could not be resolved") {
		t.Fatalf("store failure was not logged: %q", logs.String())
	}
}

// TestLostLoginFormPostsGetTheExpiryPage pins that a login form posted after its flow expired, while the browser
// session lives on, gets the expiry page like any lost step: the password form and the passwordless cancel are plain
// form posts of the login page. The router leaves out the CSRF check, which these posts pass in the browser.
func TestLostLoginFormPostsGetTheExpiryPage(t *testing.T) {
	gin.SetMode(gin.TestMode)

	runtime, sessionCookie, _ := seedCanonicalIDPFlow(t, canonicalDecisionOIDCState(""))

	handler, err := NewCanonicalFrontendHandler(&deps.Deps{
		Cfg: &mockFrontendCfg{}, Env: config.NewTestEnvironmentConfig(),
		LangManager: &mockMultiLangManager{}, Logger: slog.Default(),
	}, runtime)
	if err != nil {
		t.Fatalf("compose canonical frontend registrar: %v", err)
	}

	router := gin.New()
	router.SetHTMLTemplate(lostFlowErrorTemplate())

	session := cookie.CanonicalMiddlewareWithRejection(runtime, cookie.CanonicalContinuation, handler.abortLostLoginStep)
	router.POST("/login/:languageTag", session, handler.PostLogin)
	router.POST(frontendPasswordlessCancelPath+"/:languageTag", session, handler.PostLoginPasswordlessCancel)

	for _, target := range []string{"/login/de", frontendPasswordlessCancelPath + "/de"} {
		request := httptest.NewRequest(http.MethodPost, target+"?flow="+testStaleFlowTicket, strings.NewReader("username=u"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set(secFetchModeHeader, secFetchModeNavigate)
		request.AddCookie(sessionCookie)

		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)

		t.Run(target, func(t *testing.T) {
			assertLostFlowResponse(t, expiredLogin(lostFlowRequest{}, "de"), response)
		})
	}
}
