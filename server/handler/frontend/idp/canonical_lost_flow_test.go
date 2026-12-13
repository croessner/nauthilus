// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	wantBody     string
	wantStatus   int
	cookie       lostFlowCookie
}

// TestCanonicalLostFlowNavigationStartsSelfService pins that a browser navigating to a login step whose session or
// flow is gone lands on the self-service start instead of an empty 409, which browsers offer as a file download.
// Script requests keep the 409 their callers rely on, and a browser that keeps no cookie gets an explanation instead
// of a redirect loop.
func TestCanonicalLostFlowNavigationStartsSelfService(t *testing.T) {
	for _, tc := range append(lostFlowNavigationCases(), lostFlowRestartCases()...) {
		t.Run(tc.name, func(t *testing.T) {
			assertLostFlowResponse(t, tc, serveLostFlowRequest(t, tc))
		})
	}
}

// lostFlowNavigationCases lists navigations and script requests against lost login steps.
func lostFlowNavigationCases() []lostFlowRequest {
	navigate := map[string]string{secFetchModeHeader: secFetchModeNavigate, "Accept": htmlMediaType}
	script := map[string]string{secFetchModeHeader: "cors", "Accept": "application/json"}
	home := frontendSelfServiceHomePath

	return []lostFlowRequest{
		{name: "expired session on localized TOTP step", method: http.MethodGet, target: "/login/totp/de",
			headers: navigate, wantStatus: http.StatusFound, wantLocation: home + "/de" + testRestartQuery},
		{name: "expired session on localized login page", method: http.MethodGet, target: "/login/de",
			headers: navigate, wantStatus: http.StatusFound, wantLocation: home + "/de" + testRestartQuery},
		{name: "tampered cookie on TOTP step", method: http.MethodGet, target: "/login/totp/en",
			headers: navigate, cookie: lostFlowTamperedCookie,
			wantStatus: http.StatusFound, wantLocation: home + "/en" + testRestartQuery},
		{name: "language tag is canonicalized", method: http.MethodGet, target: "/login/totp/DE",
			headers: navigate, wantStatus: http.StatusFound, wantLocation: home + "/de" + testRestartQuery},
		{name: "expired session without language", method: http.MethodGet, target: "/login/recovery",
			headers:    map[string]string{"Accept": "text/html,application/xhtml+xml"},
			wantStatus: http.StatusFound, wantLocation: home + testRestartQuery},
		{name: "unsupported language tag is dropped", method: http.MethodGet, target: "/login/mfa/xx",
			headers: navigate, wantStatus: http.StatusFound, wantLocation: home + testRestartQuery},
		{name: "expired session on portal enrollment", method: http.MethodGet, target: "/mfa/totp/register/de",
			headers: navigate, wantStatus: http.StatusFound, wantLocation: home + "/de" + testRestartQuery},
		{name: "live session without a TOTP step", method: http.MethodGet, target: "/login/totp/de",
			headers: navigate, cookie: lostFlowLiveCookie,
			wantStatus: http.StatusFound, wantLocation: home + "/de" + testRestartQuery},
		{name: "live session without an MFA selection", method: http.MethodGet, target: "/login/mfa/en",
			headers: navigate, cookie: lostFlowLiveCookie,
			wantStatus: http.StatusFound, wantLocation: home + "/en" + testRestartQuery},
		{name: "live session without a login flow", method: http.MethodGet, target: "/login/de",
			headers: navigate, cookie: lostFlowLiveCookie,
			wantStatus: http.StatusFound, wantLocation: home + "/de" + testRestartQuery},
		{name: "form post with expired session", method: http.MethodPost, target: "/login/totp/de",
			headers: navigate, wantStatus: http.StatusSeeOther, wantLocation: home + "/de" + testRestartQuery},
		{name: "script request keeps conflict", method: http.MethodGet, target: "/login/webauthn/begin/de",
			headers: script, wantStatus: http.StatusConflict},
		{name: "script request accepting HTML keeps conflict", method: http.MethodGet, target: "/login/totp/de",
			headers:    map[string]string{secFetchModeHeader: "cors", "Accept": htmlMediaType},
			wantStatus: http.StatusConflict},
		{name: "script request on live session keeps conflict", method: http.MethodGet, target: "/login/webauthn/begin/de",
			headers: script, cookie: lostFlowLiveCookie, wantStatus: http.StatusConflict},
		{name: "script post keeps conflict", method: http.MethodPost, target: "/login/totp/de",
			headers: map[string]string{"Accept": htmlMediaType}, wantStatus: http.StatusConflict},
		{name: "site root", method: http.MethodGet, target: "/",
			headers: navigate, wantStatus: http.StatusFound, wantLocation: home},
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
	} {
		if !isLostLoginStep(lost) {
			t.Errorf("isLostLoginStep(%v) = false, want true", lost)
		}
	}

	for _, transient := range []error{errors.New("redis: i/o timeout"), flowdomain.ErrAmbiguousLoginFlow} {
		if isLostLoginStep(transient) {
			t.Errorf("isLostLoginStep(%v) = true, want false", transient)
		}
	}
}

// assertLostFlowResponse checks status, redirect target, page text and, on redirects, cache suppression.
func assertLostFlowResponse(t *testing.T, tc lostFlowRequest, response *httptest.ResponseRecorder) {
	t.Helper()

	if response.Code != tc.wantStatus {
		t.Fatalf("status = %d, want %d (body %q)", response.Code, tc.wantStatus, response.Body.String())
	}

	if location := response.Header().Get("Location"); location != tc.wantLocation {
		t.Fatalf("location = %q, want %q", location, tc.wantLocation)
	}

	if tc.wantLocation != "" && response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("redirect Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
	}

	if !strings.Contains(response.Body.String(), tc.wantBody) {
		t.Fatalf("body = %q, want it to contain %q", response.Body.String(), tc.wantBody)
	}
}

// lostFlowErrorTemplate stands in for idp_error.html with the fields a lost-step page fills.
func lostFlowErrorTemplate() *template.Template {
	return template.Must(template.New("idp_error.html").Parse(
		`{{ .ErrorTitle }}|{{ .ErrorMessage }}|<a href="{{ .ErrorActionURL }}">{{ .ErrorActionLabel }}</a>`))
}

// lostFlowRestartCases lists the hops of a restart: its marker survives until the session proves to persist, and a
// restart that loses its session again ends on an explanation instead of looping.
func lostFlowRestartCases() []lostFlowRequest {
	navigate := map[string]string{secFetchModeHeader: secFetchModeNavigate, "Accept": htmlMediaType}
	home := frontendSelfServiceHomePath

	return []lostFlowRequest{
		{name: "restart without the new cookie explains instead of looping", method: http.MethodGet,
			target:  "/login/de?flow=" + testLostFlowTicket + "&" + testRestartQuery[1:],
			headers: navigate, wantStatus: http.StatusBadRequest, wantBody: sessionNotKeptMessage},
		{name: "restart lost again with a cookie explains instead of looping", method: http.MethodGet,
			target:  "/login/totp/DE?flow=" + testLostFlowTicket + "&" + testRestartQuery[1:],
			headers: navigate, cookie: lostFlowTamperedCookie,
			wantStatus: http.StatusBadRequest, wantBody: `href="` + home + `/de"`},
		{name: "authenticated portal drops the restart marker", method: http.MethodGet,
			target:  home + "/de" + testRestartQuery,
			headers: navigate, cookie: lostFlowAuthenticatedCookie,
			wantStatus: http.StatusFound, wantLocation: home + "/de"},
		{name: "expired session on recovery post", method: http.MethodPost, target: "/login/recovery/de",
			headers: navigate, wantStatus: http.StatusSeeOther, wantLocation: home + "/de" + testRestartQuery},

		{name: "restart reaching its login page drops the marker", method: http.MethodGet,
			target:  "/login/de?flow=" + testLostFlowTicket + "&" + testRestartQuery[1:],
			headers: navigate, cookie: lostFlowLiveCookie,
			wantStatus: http.StatusFound, wantLocation: "/login/de?flow=" + testLostFlowTicket},
	}
}

// serveLostFlowRequest sends one request through the registered canonical frontend routes, with a live session that
// holds one OIDC login flow.
func serveLostFlowRequest(t *testing.T, tc lostFlowRequest) *httptest.ResponseRecorder {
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
	handler.Register(router)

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
