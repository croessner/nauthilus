// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package cookie

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

func TestCanonicalMiddlewareCreatesEntrySession(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	for _, testCase := range []struct {
		name string
		path string
		mode CanonicalMode
	}{
		{name: "protocol", path: "/oidc/authorize", mode: CanonicalProtocolEntry},
		{name: "self_service", path: "/mfa/register/home/de", mode: CanonicalSelfServiceEntry},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			mini := miniredis.RunT(t)
			runtime := newCanonicalMiddlewareRuntime(t, mini, "canonical-entry-"+testCase.name)
			called := false
			router := gin.New()
			router.GET(testCase.path, CanonicalMiddleware(runtime, testCase.mode), func(ctx *gin.Context) {
				called = true

				if session := GetCanonicalSession(ctx); session == nil || !session.Created() {
					t.Fatalf("%s entry did not receive a canonical session created by this request", testCase.name)
				}

				ctx.Status(http.StatusNoContent)
			})

			writer := httptest.NewRecorder()
			router.ServeHTTP(writer, httptest.NewRequest(http.MethodGet, testCase.path, nil))

			if !called || writer.Code != http.StatusNoContent {
				t.Fatalf("%s entry: called=%t status=%d", testCase.name, called, writer.Code)
			}

			cookies := writer.Result().Cookies()
			if len(cookies) != 3 || cookies[2].Name != definitions.SecureDataCookieName {
				t.Fatalf("%s entry cookies = %#v, want purge pair and canonical envelope", testCase.name, cookies)
			}
		})
	}
}

func TestCanonicalMiddlewareRejectsLegacyContinuationBeforeHandler(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	mini := miniredis.RunT(t)
	runtime := newCanonicalMiddlewareRuntime(t, mini, "canonical-middleware-reject")
	legacyCodec := NewSecureCodec([]byte("canonical-middleware-test-secret-32bytes"))

	legacy, err := legacyCodec.Encode(definitions.SecureDataCookieName, map[string]any{"idp_flow_id": "legacy"})
	if err != nil {
		t.Fatalf("encode legacy cookie: %v", err)
	}

	called := false
	router := gin.New()
	router.GET("/login", CanonicalMiddleware(runtime, CanonicalContinuation), func(ctx *gin.Context) {
		called = true

		ctx.Status(http.StatusNoContent)
	})

	request := httptest.NewRequest(http.MethodGet, "/login", nil)
	request.AddCookie(&http.Cookie{Name: definitions.SecureDataCookieName, Value: legacy})

	writer := httptest.NewRecorder()
	router.ServeHTTP(writer, request)

	if called || writer.Code != http.StatusConflict {
		t.Fatalf("legacy continuation: called=%t status=%d", called, writer.Code)
	}

	assertCanonicalPurgeCookies(t, writer)
}

func TestCanonicalMiddlewareDoesNotRunHandlerWhenRedisCreateFails(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	mini := miniredis.RunT(t)
	runtime := newCanonicalMiddlewareRuntime(t, mini, "canonical-middleware-failure")
	mini.Close()

	called := false
	router := gin.New()
	router.GET("/saml/sso", CanonicalMiddleware(runtime, CanonicalProtocolEntry), func(ctx *gin.Context) {
		called = true

		ctx.Status(http.StatusNoContent)
	})

	writer := httptest.NewRecorder()
	router.ServeHTTP(writer, httptest.NewRequest(http.MethodGet, "/saml/sso", nil))

	if called || writer.Code != http.StatusServiceUnavailable {
		t.Fatalf("Redis failure: called=%t status=%d", called, writer.Code)
	}

	assertCanonicalPurgeCookies(t, writer)
}

func newCanonicalMiddlewareRuntime(t *testing.T, mini *miniredis.Miniredis, prefix string) *CanonicalRuntime {
	t.Helper()

	runtime, err := NewCanonicalRuntime(
		[]byte("canonical-middleware-test-secret-32bytes"), 1,
		redis.NewClient(&redis.Options{Addr: mini.Addr()}), prefix,
		canonicalRuntimeClock{now: time.Date(2026, time.August, 17, 12, 0, 0, 0, time.UTC)},
		sessionstate.NewRandomHandleGenerator(nil), false,
	)
	if err != nil {
		t.Fatalf("create runtime: %v", err)
	}

	return runtime
}

func assertCanonicalPurgeCookies(t *testing.T, writer *httptest.ResponseRecorder) {
	t.Helper()

	cookies := writer.Result().Cookies()
	if len(cookies) != 2 || cookies[0].MaxAge >= 0 || cookies[1].MaxAge >= 0 {
		t.Fatalf("purge cookies = %#v, want two browser deletions", cookies)
	}
}

// TestCanonicalMiddlewareRejectionReceivesOpenFailure pins that a route-owned rejection sees why the envelope could
// not be opened and that absent and legacy envelopes classify as a lost browser session.
func TestCanonicalMiddlewareRejectionReceivesOpenFailure(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	legacy, err := NewSecureCodec([]byte("canonical-middleware-test-secret-32bytes")).
		Encode(definitions.SecureDataCookieName, map[string]any{"idp_flow_id": "legacy"})
	if err != nil {
		t.Fatalf("encode legacy cookie: %v", err)
	}

	for _, tc := range []struct {
		cookie *http.Cookie
		name   string
	}{
		{name: "absent envelope"},
		{name: "legacy envelope", cookie: &http.Cookie{Name: definitions.SecureDataCookieName, Value: legacy}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			runtime := newCanonicalMiddlewareRuntime(t, miniredis.RunT(t), "canonical-middleware-rejection")

			var received error

			router := gin.New()
			router.GET("/login", CanonicalMiddlewareWithRejection(runtime, CanonicalContinuation,
				func(ctx *gin.Context, openErr error) {
					received = openErr

					ctx.AbortWithStatus(http.StatusTeapot)
				}), func(ctx *gin.Context) {
				ctx.Status(http.StatusNoContent)
			})

			request := httptest.NewRequest(http.MethodGet, "/login", nil)
			if tc.cookie != nil {
				request.AddCookie(tc.cookie)
			}

			writer := httptest.NewRecorder()
			router.ServeHTTP(writer, request)

			if writer.Code != http.StatusTeapot || !IsLostBrowserSession(received) {
				t.Fatalf("rejection: status=%d err=%v lost=%t", writer.Code, received, IsLostBrowserSession(received))
			}
		})
	}
}

// TestIsLostBrowserSessionSeparatesStoreFailures keeps store failures out of the lost-session class.
func TestIsLostBrowserSessionSeparatesStoreFailures(t *testing.T) {
	t.Parallel()

	if IsLostBrowserSession(errors.New("redis: connection refused")) || IsLostBrowserSession(nil) {
		t.Fatal("a store failure or no error must not classify as a lost browser session")
	}

	if !IsLostBrowserSession(fmt.Errorf("open: %w", ErrExpiredCookie)) {
		t.Fatal("an expired envelope must classify as a lost browser session")
	}
}

// TestCanonicalMiddlewareKeepsCookieOnStoreFailure pins that a store outage is not a lost session: the envelope is
// not purged, so the browser can resume once the store answers again, and the default answer is 503.
func TestCanonicalMiddlewareKeepsCookieOnStoreFailure(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	mini := miniredis.RunT(t)
	runtime := newCanonicalMiddlewareRuntime(t, mini, "canonical-middleware-outage")

	created := httptest.NewRecorder()
	if _, err := runtime.Create(t.Context(), created, false); err != nil {
		t.Fatalf("create canonical session: %v", err)
	}

	mini.Close()

	var received error

	router := gin.New()
	router.GET("/login", CanonicalMiddlewareWithRejection(runtime, CanonicalContinuation,
		func(ctx *gin.Context, openErr error) {
			received = openErr

			abortCanonicalConflict(ctx, openErr)
		}), func(ctx *gin.Context) {
		ctx.Status(http.StatusNoContent)
	})

	request := httptest.NewRequest(http.MethodGet, "/login", nil)
	request.AddCookie(created.Result().Cookies()[0])

	writer := httptest.NewRecorder()
	router.ServeHTTP(writer, request)

	if writer.Code != http.StatusServiceUnavailable || IsLostBrowserSession(received) {
		t.Fatalf("store outage: status=%d err=%v", writer.Code, received)
	}

	if cookies := writer.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("store outage purged browser cookies: %v", cookies)
	}
}

// TestCanonicalLogoutEntryFailsOnStoreFailure pins that a logout during a store outage fails instead of reporting a
// logout that revoked nothing: the session and its relying-party sessions would stay alive while the browser shows
// it signed out. The cookie is kept, so the logout can be retried once the store answers.
func TestCanonicalLogoutEntryFailsOnStoreFailure(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	mini := miniredis.RunT(t)
	runtime := newCanonicalMiddlewareRuntime(t, mini, "canonical-middleware-logout-outage")
	created := httptest.NewRecorder()

	if _, err := runtime.Create(t.Context(), created, false); err != nil {
		t.Fatalf("create canonical session: %v", err)
	}

	mini.Close()

	reached := false
	router := gin.New()
	router.GET("/logout", CanonicalMiddleware(runtime, CanonicalLogoutEntry), func(ctx *gin.Context) {
		reached = true

		ctx.Status(http.StatusNoContent)
	})

	request := httptest.NewRequest(http.MethodGet, "/logout", nil)
	request.AddCookie(created.Result().Cookies()[0])

	writer := httptest.NewRecorder()
	router.ServeHTTP(writer, request)

	if reached || writer.Code != http.StatusServiceUnavailable || len(writer.Result().Cookies()) != 0 {
		t.Fatalf("logout during store outage: reached=%t status=%d cookies=%v",
			reached, writer.Code, writer.Result().Cookies())
	}
}

// TestCanonicalOpenRejectsAuthenticatedAnchorWithoutMFAIdentity pins that a signed-in anchor whose MFA identity does
// not validate is unusable: the portal would start a step-up its MFA selection must refuse, and the browser would be
// sent back and forth between them. Opening it fails as a lost session, so the browser starts a fresh login.
func TestCanonicalOpenRejectsAuthenticatedAnchorWithoutMFAIdentity(t *testing.T) {
	t.Parallel()

	mini := miniredis.RunT(t)
	runtime := newCanonicalMiddlewareRuntime(t, mini, "canonical-open-mfa-identity")
	created := httptest.NewRecorder()

	session, err := runtime.Create(t.Context(), created, false)
	if err != nil {
		t.Fatalf("create canonical session: %v", err)
	}

	if err = session.CommitIdentity(t.Context(), IdentityUpdate{
		Reference: "identity-42", Account: "alice", Subject: "identity-42", DisplayName: "Alice", Protocol: "oidc",
	}); err != nil {
		t.Fatalf("authenticate canonical session: %v", err)
	}

	anchor := session.Anchor.Value
	anchor.MFAIdentityReference = "identity-other"

	if _, err = session.Stores.Session.Commit(t.Context(), sessionstate.CommitRequest[sessionstate.SessionAnchor]{
		Reference:        sessionstate.Reference{Session: session.Handle, Record: session.Handle},
		ExpectedRevision: session.Anchor.Revision, Value: anchor, TTL: time.Hour,
	}); err != nil {
		t.Fatalf("store inconsistent anchor: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "/mfa/register/home", nil)
	request.AddCookie(created.Result().Cookies()[0])

	if _, err = runtime.Open(t.Context(), request); !IsLostBrowserSession(err) {
		t.Fatalf("open inconsistent signed-in anchor: err=%v, want a lost browser session", err)
	}
}

// TestCanonicalSessionCreatedOnlyByItsOwnRequest pins that only the request that created a session reports it as
// created: a request that opens it again proves that the browser kept its cookie.
func TestCanonicalSessionCreatedOnlyByItsOwnRequest(t *testing.T) {
	t.Parallel()

	runtime := newCanonicalMiddlewareRuntime(t, miniredis.RunT(t), "canonical-created")
	created := httptest.NewRecorder()

	session, err := runtime.Create(t.Context(), created, false)
	if err != nil || !session.Created() {
		t.Fatalf("create: session created = %v, err = %v", session != nil && session.Created(), err)
	}

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, responseCookie := range created.Result().Cookies() {
		request.AddCookie(responseCookie)
	}

	opened, err := runtime.Open(t.Context(), request)
	if err != nil || opened.Created() {
		t.Fatalf("open: session created = %v, err = %v", opened != nil && opened.Created(), err)
	}

	if (*CanonicalSession)(nil).Created() {
		t.Fatal("nil session reports created")
	}
}
