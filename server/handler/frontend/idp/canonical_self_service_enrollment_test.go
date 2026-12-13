// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redismock/v9"
	"github.com/stretchr/testify/assert"
)

// TestSelfServiceWebAuthnRegistrationStartsEnrollment reproduces the direct portal registration conflict.
func TestSelfServiceWebAuthnRegistrationStartsEnrollment(t *testing.T) {
	runtime, browserCookie, _ := seedCanonicalIDPFlow(t, nil)
	authenticateCanonicalFixture(t, runtime, browserCookie)
	session := openCanonicalFixture(t, runtime, browserCookie)
	now := session.EvaluationTime()
	assert.NoError(t, session.CommitAssurance(context.Background(), cookie.SessionAssurance{
		Level: 1, Method: definitions.MFAMethodTOTP, Scope: canonicalSelfServiceAssuranceScope,
		ProvenAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}))
	handler := newLoginMFAViewHandler(t)
	router := canonicalWebAuthnEnrollmentRouter(runtime, handler)

	response := getCanonicalEnrollmentRequest(router, browserCookie, "/mfa/webauthn/register")
	if !assert.Equal(t, http.StatusSeeOther, response.Code) {
		return
	}

	assert.Contains(t, response.Header().Get("Location"), "/mfa/webauthn/register?flow=")
	page := getCanonicalEnrollmentRequest(router, browserCookie, response.Header().Get("Location"))
	assert.Equal(t, http.StatusOK, page.Code)

	location, err := url.Parse(response.Header().Get("Location"))
	assert.NoError(t, err)

	enrollment := sessionstate.Handle(location.Query().Get("flow"))
	ceremony := sessionstate.Handle("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")
	calls := 0
	handler.canonicalWebAuthnEnrollmentFinish = func(_ *gin.Context, selection canonicalEnrollmentSelectionState, got sessionstate.Handle) error {
		calls++

		assert.Nil(t, selection.parent)
		assert.True(t, selection.enrollment.Value.SelfService)
		assert.Equal(t, ceremony, got)

		return nil
	}
	finish := postCanonicalWebAuthnEnrollment(router, browserCookie, enrollment, ceremony)
	assert.Equal(t, http.StatusOK, finish.Code)
	assert.Contains(t, finish.Body.String(), "/mfa/webauthn/devices")

	replay := postCanonicalWebAuthnEnrollment(router, browserCookie, enrollment, ceremony)
	assert.Equal(t, http.StatusConflict, replay.Code)
	assert.Equal(t, 1, calls)
}

// TestWebAuthnDeleteInvalidatesCachedDuplicates prevents a stale duplicate list after deletion.
func TestWebAuthnDeleteInvalidatesCachedDuplicates(t *testing.T) {
	handler, _ := newMFASelfServiceTestHandler()
	db, mockRedis := redismock.NewClientMock()
	handler.deps.Redis = rediscli.NewTestClient(db)
	handler.deps.AccountCache = accountcache.NewManager(handler.deps.Cfg)
	writer := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(writer)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/mfa/webauthn/device/a", nil)
	ctx.Request.Header.Set("HX-Request", "true")
	auth := core.NewAuthStateFromContextWithDeps(ctx, handler.deps.Auth()).(*core.AuthState)
	mockRedis.ExpectDel(backend.WebAuthnUserCacheKey(handler.deps.Cfg, config.DefaultTenantName, "identity-42")).SetVal(1)

	user := &backend.User{ID: "identity-42", Credentials: make([]mfa.PersistentCredential, 2)}
	handler.finishLocalWebAuthnDeviceDelete(ctx, &UserBackendData{UniqueUserID: user.ID, WebAuthnUser: user, AuthState: auth})
	assert.NoError(t, mockRedis.ExpectationsWereMet())
	assert.Equal(t, http.StatusOK, writer.Code)
	assert.Equal(t, "/mfa/webauthn/devices", writer.Header().Get("HX-Redirect"))
}

// TestSelfServiceTOTPRegistrationStartsEnrollment reproduces the dead "Register TOTP" button of the portal home: a
// signed-in browser opening the TOTP registration without a ticket gets a self-service enrollment, and its completion
// returns to the portal home instead of a required-registration continuation.
func TestSelfServiceTOTPRegistrationStartsEnrollment(t *testing.T) {
	runtime, browserCookie := seedSelfServiceAssuredSession(t)

	var operation sessionstate.Handle

	handler := newLoginMFAViewHandler(t)
	handler.canonicalTOTPEnrollmentStarter = func(
		_ *gin.Context, selection canonicalEnrollmentSelectionState, started sessionstate.Handle,
	) (canonicalTOTPEnrollmentPending, error) {
		operation = started

		assert.Nil(t, selection.parent)
		assert.True(t, selection.enrollment.Value.SelfService)

		return canonicalTOTPEnrollmentPending{Secret: "SECRET", QRCodeURL: "otpauth://totp/test"}, nil
	}
	handler.canonicalTOTPEnrollmentFinisher = func(
		*gin.Context, canonicalEnrollmentSelectionState, canonicalTOTPEnrollmentPending, sessionstate.Handle, string,
	) (bool, error) {
		return true, nil
	}

	router := canonicalTOTPEnrollmentRouter(runtime, handler)

	response := getCanonicalEnrollmentRequest(router, browserCookie, "/mfa/totp/register")
	if !assert.Equal(t, http.StatusSeeOther, response.Code) {
		return
	}

	location, err := url.Parse(response.Header().Get("Location"))
	if !assert.NoError(t, err) || !assert.Equal(t, "/mfa/totp/register", location.Path) {
		return
	}

	page := getCanonicalEnrollmentRequest(router, browserCookie, location.String())
	if !assert.Equal(t, http.StatusOK, page.Code) {
		return
	}

	enrollment := sessionstate.Handle(location.Query().Get("flow"))
	finish := postCanonicalTOTPEnrollment(router, browserCookie, enrollment, operation, "123456")

	assert.Equal(t, http.StatusOK, finish.Code)
	assert.Equal(t, frontendSelfServiceHomePath, finish.Header().Get("HX-Redirect"))
}

// TestAbandonedSelfServiceEnrollmentsStayOutOfTheWay reproduces enrollments the portal left behind: each "Register"
// click and each render of the TOTP page added one more record to the session's bounded indexes, and a pending portal
// enrollment made the OIDC authorization of the same session fail while it looked for a protocol flow it never had.
// A portal enrollment of another method, as another tab holds it, stays.
func TestAbandonedSelfServiceEnrollmentsStayOutOfTheWay(t *testing.T) {
	runtime, browserCookie := seedSelfServiceAssuredSession(t)
	handler := newLoginMFAViewHandler(t)
	handler.canonicalTOTPEnrollmentStarter = func(
		*gin.Context, canonicalEnrollmentSelectionState, sessionstate.Handle,
	) (canonicalTOTPEnrollmentPending, error) {
		return canonicalTOTPEnrollmentPending{Secret: "SECRET", QRCodeURL: "otpauth://totp/test"}, nil
	}

	router := canonicalTOTPEnrollmentRouter(runtime, handler)
	router.GET("/mfa/webauthn/register", cookie.CanonicalMiddleware(runtime, cookie.CanonicalContinuation),
		handler.RegisterWebAuthn)

	webAuthn := startSelfServiceEnrollmentFixture(t, router, browserCookie, "/mfa/webauthn/register")
	totp := startSelfServiceEnrollmentFixture(t, router, browserCookie, "/mfa/totp/register")

	for range 2 {
		page := getCanonicalEnrollmentRequest(router, browserCookie, totp)
		assert.Equal(t, http.StatusOK, page.Code, "render of the TOTP page")
	}

	anchor := openCanonicalFixture(t, runtime, browserCookie).Anchor.Value
	assert.Len(t, anchor.TOTPRecovery, 1, "a reload replaces the pending TOTP setup")

	startSelfServiceEnrollmentFixture(t, router, browserCookie, "/mfa/totp/register")

	session := openCanonicalFixture(t, runtime, browserCookie)
	assert.Empty(t, session.Anchor.Value.TOTPRecovery, "a new start releases the setup of the enrollment it replaces")
	assert.Len(t, session.Anchor.Value.Enrollments, 2, "one portal enrollment per method")
	assert.Contains(t, session.Anchor.Value.Enrollments, enrollmentHandleOf(t, webAuthn))

	identity, _ := session.Identity()
	for _, handle := range session.Anchor.Value.Enrollments {
		target, err := canonicalPendingOIDCEnrollmentTarget(
			context.Background(), session, handle, identity, oidcAuthorizeRequest{},
		)

		assert.NoError(t, err)
		assert.Empty(t, target)
	}
}

// startSelfServiceEnrollmentFixture opens a registration page without a ticket and returns the page it starts.
func startSelfServiceEnrollmentFixture(t *testing.T, router http.Handler, browserCookie *http.Cookie, path string) string {
	t.Helper()

	response := getCanonicalEnrollmentRequest(router, browserCookie, path)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("start %s = %d, want %d", path, response.Code, http.StatusSeeOther)
	}

	return response.Header().Get("Location")
}

// enrollmentHandleOf returns the enrollment ticket of a registration page target.
func enrollmentHandleOf(t *testing.T, target string) sessionstate.Handle {
	t.Helper()

	location, err := url.Parse(target)
	if err != nil {
		t.Fatalf("parse %q: %v", target, err)
	}

	return sessionstate.Handle(location.Query().Get("flow"))
}

// seedSelfServiceAssuredSession returns a signed-in browser session whose portal assurance is fresh.
func seedSelfServiceAssuredSession(t *testing.T) (*cookie.CanonicalRuntime, *http.Cookie) {
	t.Helper()

	runtime, browserCookie, _ := seedCanonicalIDPFlow(t, nil)
	authenticateCanonicalFixture(t, runtime, browserCookie)
	session := openCanonicalFixture(t, runtime, browserCookie)
	now := session.EvaluationTime()
	assert.NoError(t, session.CommitAssurance(context.Background(), cookie.SessionAssurance{
		Level: 1, Method: definitions.MFAMethodWebAuthn, Scope: canonicalSelfServiceAssuranceScope,
		ProvenAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}))

	return runtime, browserCookie
}

// TestReplacedTOTPSetupReopensTheRegistrationPage pins what a tab whose setup another tab replaced gets when it submits
// its code: the registration page again, with the setup that is current now, instead of a silent conflict.
func TestReplacedTOTPSetupReopensTheRegistrationPage(t *testing.T) {
	runtime, browserCookie := seedSelfServiceAssuredSession(t)

	var operations []sessionstate.Handle

	handler := newLoginMFAViewHandler(t)
	handler.canonicalTOTPEnrollmentStarter = func(
		_ *gin.Context, _ canonicalEnrollmentSelectionState, started sessionstate.Handle,
	) (canonicalTOTPEnrollmentPending, error) {
		operations = append(operations, started)

		return canonicalTOTPEnrollmentPending{Secret: "SECRET", QRCodeURL: "otpauth://totp/test"}, nil
	}
	handler.canonicalTOTPEnrollmentFinisher = func(
		*gin.Context, canonicalEnrollmentSelectionState, canonicalTOTPEnrollmentPending, sessionstate.Handle, string,
	) (bool, error) {
		t.Fatal("a replaced setup must not be verified")

		return false, nil
	}

	router := canonicalTOTPEnrollmentRouter(runtime, handler)
	page := startSelfServiceEnrollmentFixture(t, router, browserCookie, "/mfa/totp/register")

	for range 2 {
		assert.Equal(t, http.StatusOK, getCanonicalEnrollmentRequest(router, browserCookie, page).Code)
	}

	if !assert.Len(t, operations, 2) {
		return
	}

	stale := postCanonicalTOTPEnrollment(router, browserCookie, enrollmentHandleOf(t, page), operations[0], "123456")

	assert.Equal(t, http.StatusOK, stale.Code)
	assert.Equal(t, page, stale.Header().Get("HX-Redirect"))
}
