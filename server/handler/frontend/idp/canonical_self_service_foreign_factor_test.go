// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package idp

import (
	"context"
	"html/template"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/gin-gonic/gin"
)

// TestCanonicalSelfServiceRefusesASessionWhoseFactorsBelongToAnotherAccount pins that the self-service portal opens
// only for a session whose account proved its own second factors. A master-user login binds the target as the account
// and the master as the MFA identity, so its OIDC or SAML session must not reach the portal of the target.
func TestCanonicalSelfServiceRefusesASessionWhoseFactorsBelongToAnotherAccount(t *testing.T) {
	ownAccount := cookie.SessionIdentity{
		Reference: "identity-42", Account: "alice", Subject: "identity-42", DisplayName: "Alice", Protocol: "oidc",
	}
	masterAccount := cookie.SessionIdentity{
		Reference: "identity-7", Account: "admin", Subject: "identity-7", DisplayName: "Admin", Protocol: "oidc",
	}

	tests := []struct {
		name        string
		mfaIdentity *cookie.SessionIdentity
		portalEntry bool
		wantStatus  int
	}{
		{name: "own account on a protected route", mfaIdentity: &ownAccount, wantStatus: http.StatusNoContent},
		{name: "no bound MFA identity on a protected route", wantStatus: http.StatusNoContent},
		{name: "master-user session on a protected route", mfaIdentity: &masterAccount, wantStatus: http.StatusForbidden},
		{name: "master-user session on the portal entry", mfaIdentity: &masterAccount, portalEntry: true,
			wantStatus: http.StatusForbidden},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := serveSelfServiceWithMFAIdentity(t, ownAccount, test.mfaIdentity, test.portalEntry)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", response.Code, test.wantStatus, response.Body.String())
			}

			if test.wantStatus == http.StatusForbidden && response.Body.String() != selfServiceForeignAccountTitle {
				t.Fatalf("refusal page = %q, want %q", response.Body.String(), selfServiceForeignAccountTitle)
			}
		})
	}
}

// TestCanonicalRequiredMFAEnrollmentFollowsTheAccountProvingMFA pins that a required-MFA policy checks the factors of
// the account that proves MFA. A master-user session proves MFA with the master's factors, so the master's enrollment
// decides; it can never enroll, because the factors would belong to the master while the session is the target's.
// A missing factor therefore ends the login with the unavailable-method page before any enrollment record exists,
// except for prompt=none, whose caller answers interaction_required.
func TestCanonicalRequiredMFAEnrollmentFollowsTheAccountProvingMFA(t *testing.T) {
	ownAccount := cookie.SessionIdentity{
		Reference: "identity-42", Account: "alice", Subject: "identity-42", DisplayName: "Alice", Protocol: "oidc",
	}
	masterAccount := cookie.SessionIdentity{
		Reference: "identity-7", Account: "admin", Subject: "identity-7", DisplayName: "Admin", Protocol: "oidc",
	}

	tests := []struct {
		name        string
		mfaIdentity *cookie.SessionIdentity
		missing     []string
		wantSubject string
		wantMissing int
		wantOK      bool
		promptNone  bool
	}{
		{name: "own account enrolls a missing factor", mfaIdentity: &ownAccount, missing: []string{"totp"},
			wantSubject: "alice", wantMissing: 1, wantOK: true},
		{name: "master-user session with the factor", mfaIdentity: &masterAccount, wantSubject: "admin", wantOK: true},
		{name: "master-user session without the factor", mfaIdentity: &masterAccount, missing: []string{"totp"},
			wantSubject: "admin"},
		{name: "master-user prompt=none without the factor", mfaIdentity: &masterAccount, missing: []string{"totp"},
			wantSubject: "admin", wantMissing: 1, wantOK: true, promptNone: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gin.SetMode(gin.TestMode)

			session := authenticatedCanonicalSession(t, ownAccount, test.mfaIdentity)

			subject, _ := canonicalEnrollmentSubject(session, ownAccount)
			if subject.Account != test.wantSubject {
				t.Fatalf("enrollment subject = %q, want %q", subject.Account, test.wantSubject)
			}

			handler := enrollmentHandlerMissing(test.missing)
			ctx, recorder := enrollmentErrorPageContext()

			missing, ok := handler.canonicalMissingEnrollment(ctx, session, enrollmentFlowState(test.promptNone), ownAccount,
				[]string{"totp"})
			if ok != test.wantOK || len(missing) != test.wantMissing {
				t.Fatalf("missing/ok = %v/%v, want %d/%v", missing, ok, test.wantMissing, test.wantOK)
			}

			if !test.wantOK && (recorder.Code != http.StatusConflict || !ctx.IsAborted()) {
				t.Fatalf("refusal = status:%d aborted:%v, want %d and aborted", recorder.Code, ctx.IsAborted(), http.StatusConflict)
			}
		})
	}
}

// enrollmentHandlerMissing returns a frontend handler whose enrollment resolver reports missing as not enrolled.
func enrollmentHandlerMissing(missing []string) *FrontendHandler {
	handler := &FrontendHandler{deps: &deps.Deps{
		Cfg: &mockFrontendCfg{}, Env: config.NewTestEnvironmentConfig(), Logger: slog.Default(),
	}}
	handler.canonicalEnrollmentResolver = func(
		*gin.Context, *cookie.CanonicalSession, *flowdomain.State, cookie.SessionIdentity, []string,
	) ([]string, error) {
		return missing, nil
	}

	return handler
}

// enrollmentErrorPageContext returns a request context whose error page renders only its title.
func enrollmentErrorPageContext() (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)

	engine := gin.New()
	engine.SetHTMLTemplate(template.Must(template.New("idp_error.html").Parse("{{ .ErrorTitle }}")))

	recorder := httptest.NewRecorder()
	ctx := gin.CreateTestContextOnly(recorder, engine)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/login", nil)

	return ctx, recorder
}

// enrollmentFlowState returns an OIDC prompt=none flow when promptNone is set, otherwise an interactive flow.
func enrollmentFlowState(promptNone bool) *flowdomain.State {
	if !promptNone {
		return &flowdomain.State{}
	}

	return &flowdomain.State{
		Protocol: flowdomain.FlowProtocolOIDC,
		Metadata: map[string]string{flowdomain.FlowMetadataPrompt: "none"},
	}
}

// authenticatedCanonicalSession opens a canonical session authenticated as identity with the given MFA identity.
func authenticatedCanonicalSession(
	t *testing.T,
	identity cookie.SessionIdentity,
	mfaIdentity *cookie.SessionIdentity,
) *cookie.CanonicalSession {
	t.Helper()

	runtime, browserCookie, _ := seedCanonicalIDPFlow(t, nil)
	session := openCanonicalFixture(t, runtime, browserCookie)

	if err := session.CommitIdentity(context.Background(), cookie.IdentityUpdate{
		Reference: identity.Reference, Account: identity.Account, Subject: identity.Subject,
		DisplayName: identity.DisplayName, Protocol: identity.Protocol, MFAIdentity: mfaIdentity,
	}); err != nil {
		t.Fatalf("authenticate canonical fixture: %v", err)
	}

	return openCanonicalFixture(t, runtime, browserCookie)
}

// serveSelfServiceWithMFAIdentity authenticates a canonical session as identity with the given MFA identity and sends
// one request through the protected self-service middleware, or the portal entry middleware when portalEntry is set.
func serveSelfServiceWithMFAIdentity(
	t *testing.T,
	identity cookie.SessionIdentity,
	mfaIdentity *cookie.SessionIdentity,
	portalEntry bool,
) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)

	runtime, browserCookie, _ := seedCanonicalIDPFlow(t, nil)
	session := openCanonicalFixture(t, runtime, browserCookie)

	if err := session.CommitIdentity(context.Background(), cookie.IdentityUpdate{
		Reference: identity.Reference, Account: identity.Account, Subject: identity.Subject,
		DisplayName: identity.DisplayName, Protocol: identity.Protocol, MFAIdentity: mfaIdentity,
	}); err != nil {
		t.Fatalf("authenticate canonical fixture: %v", err)
	}

	handler, err := NewCanonicalFrontendHandler(&deps.Deps{
		Cfg: &mockFrontendCfg{}, Env: config.NewTestEnvironmentConfig(), Logger: slog.Default(),
	}, runtime)
	if err != nil {
		t.Fatalf("compose canonical frontend handler: %v", err)
	}

	guard := handler.CanonicalAuthMiddleware()
	if portalEntry {
		guard = handler.CanonicalSelfServiceLoginMiddleware()
	}

	router := gin.New()
	router.SetHTMLTemplate(template.Must(template.New("idp_error.html").Parse("{{ .ErrorTitle }}")))
	router.GET(definitions.MFARoot+"/register/home", handler.newFrontendRouteMiddlewares().canonicalEntry, guard,
		func(ctx *gin.Context) { ctx.Status(http.StatusNoContent) })

	request := httptest.NewRequest(http.MethodGet, definitions.MFARoot+"/register/home", nil)
	request.AddCookie(browserCookie)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	return response
}
