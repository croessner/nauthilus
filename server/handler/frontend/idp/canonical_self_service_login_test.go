// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/gin-gonic/gin"
	"github.com/nicksnyder/go-i18n/v2/i18n"
)

func TestCanonicalSelfServiceMissingSessionCompletesPasswordLoginAndOpensPortal(t *testing.T) {
	gin.SetMode(gin.TestMode)

	journey := newCanonicalSelfServiceLoginJourney(t, false)
	entryCookie, loginTarget := journey.enter(t)
	rotatedCookie, portalTarget := journey.authenticate(t, entryCookie, loginTarget)

	assertCanonicalSelfServiceLoginState(t, journey.runtime, entryCookie, rotatedCookie)
	journey.assertPortal(t, rotatedCookie, portalTarget)
}

// TestCanonicalSelfServiceLoginSurvivesALanguageSwitch pins that switching the language on the portal login page
// keeps the flow: the page renders in the new language and the login opens the portal in that language.
func TestCanonicalSelfServiceLoginSurvivesALanguageSwitch(t *testing.T) {
	gin.SetMode(gin.TestMode)

	journey := newCanonicalSelfServiceLoginJourney(t, false)
	entryCookie, loginTarget := journey.enter(t)
	switched := strings.Replace(loginTarget, "/login/de?", "/login/en?", 1)

	pageRequest := httptest.NewRequest(http.MethodGet, switched, nil)
	pageRequest.AddCookie(entryCookie)

	page := httptest.NewRecorder()
	journey.router.ServeHTTP(page, pageRequest)

	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "LOGIN") {
		t.Fatalf("portal login page after a language switch = %d %q", page.Code, page.Body.String())
	}

	rotatedCookie, portalTarget := journey.authenticateTo(
		t, entryCookie, switched, definitions.MFARoot+"/register/home/en",
	)
	journey.assertPortal(t, rotatedCookie, portalTarget)
}

func TestCanonicalSelfServiceExistingFactorRequiresFreshAssurance(t *testing.T) {
	gin.SetMode(gin.TestMode)

	journey := newCanonicalSelfServiceLoginJourney(t, true)
	entryCookie, loginTarget := journey.enter(t)
	rotatedCookie, portalTarget := journey.authenticate(t, entryCookie, loginTarget)

	portalRequest := httptest.NewRequest(http.MethodGet, portalTarget, nil)
	portalRequest.AddCookie(rotatedCookie)

	portal := httptest.NewRecorder()
	journey.router.ServeHTTP(portal, portalRequest)

	location, err := url.Parse(portal.Header().Get("Location"))
	if portal.Code != http.StatusFound || err != nil || location.Path != "/login/mfa/de" ||
		location.Query().Get(flowdomain.FlowTicketParameter) == "" {
		t.Fatalf(
			"self-service portal without assurance = status %d location %q error %v",
			portal.Code,
			portal.Header().Get("Location"),
			err,
		)
	}
}

type canonicalSelfServiceLoginJourney struct {
	runtime *cookie.CanonicalRuntime
	router  *gin.Engine
}

// newCanonicalSelfServiceLoginJourney composes the real handlers with bounded test doubles at backend boundaries.
func newCanonicalSelfServiceLoginJourney(t *testing.T, haveTOTP bool) *canonicalSelfServiceLoginJourney {
	t.Helper()

	journey, _ := newCanonicalSelfServiceLoginJourneyWithConfig(t, haveTOTP, &mockFrontendCfg{})

	return journey
}

// newCanonicalSelfServiceLoginJourneyWithConfig composes the journey on cfg and returns its handler for further test
// doubles.
func newCanonicalSelfServiceLoginJourneyWithConfig(
	t *testing.T,
	haveTOTP bool,
	cfg *mockFrontendCfg,
) (*canonicalSelfServiceLoginJourney, *FrontendHandler) {
	t.Helper()

	runtime, _, _ := seedCanonicalIDPFlow(t, nil)

	handler, err := NewCanonicalFrontendHandler(&deps.Deps{
		Cfg: cfg, Env: config.NewTestEnvironmentConfig(),
		LangManager: &mockMultiLangManager{}, Logger: slog.Default(),
	}, runtime)
	if err != nil {
		t.Fatalf("compose canonical self-service login handler: %v", err)
	}

	handler.canonicalPasswordAuthenticator = canonicalSelfServicePasswordAuthenticator(t)
	handler.canonicalSelfServiceBackendResolver = newCanonicalSelfServiceBackendResolver(t, haveTOTP)
	handler.canonicalMFAAvailabilityResolver = newCanonicalSelfServiceAvailabilityResolver(t, haveTOTP)

	return &canonicalSelfServiceLoginJourney{
		runtime: runtime,
		router:  canonicalSelfServiceLoginRouter(t, runtime, handler),
	}, handler
}

// enter opens the portal without a browser envelope and returns its typed internal login continuation.
func (journey *canonicalSelfServiceLoginJourney) enter(t *testing.T) (*http.Cookie, string) {
	t.Helper()

	entry := httptest.NewRecorder()
	journey.router.ServeHTTP(
		entry,
		httptest.NewRequest(http.MethodGet, definitions.MFARoot+"/register/home/de", nil),
	)

	if entry.Code != http.StatusFound {
		t.Fatalf("self-service entry status = %d, want %d", entry.Code, http.StatusFound)
	}

	loginTarget, err := url.Parse(entry.Header().Get("Location"))
	if err != nil || loginTarget.Path != "/login/de" || loginTarget.Query().Get(flowdomain.FlowTicketParameter) == "" ||
		loginTarget.Query().Get(lostFlowRestartParameter) != lostFlowRestartValue {
		t.Fatalf("self-service login target = %q, want the login page of a fresh session marked; err = %v",
			entry.Header().Get("Location"), err)
	}

	// The page script takes the marker off the address bar, so the browser continues on the plain login page.
	loginTarget.RawQuery = withoutQueryParameter(loginTarget.RawQuery, lostFlowRestartParameter)

	return canonicalResponseCookie(t, entry), loginTarget.String()
}

// authenticate submits the primary credentials and returns the rotated browser envelope and portal target.
func (journey *canonicalSelfServiceLoginJourney) authenticate(
	t *testing.T,
	entryCookie *http.Cookie,
	loginTarget string,
) (*http.Cookie, string) {
	t.Helper()

	return journey.authenticateTo(t, entryCookie, loginTarget, definitions.MFARoot+"/register/home/de")
}

// authenticateTo submits the primary credentials at loginTarget and requires the redirect to wantPortal.
func (journey *canonicalSelfServiceLoginJourney) authenticateTo(
	t *testing.T,
	entryCookie *http.Cookie,
	loginTarget string,
	wantPortal string,
) (*http.Cookie, string) {
	t.Helper()

	form := url.Values{"username": {"alice"}, "password": {"correct-password"}}
	loginRequest := httptest.NewRequest(
		http.MethodPost,
		loginTarget,
		strings.NewReader(form.Encode()),
	)
	loginRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRequest.AddCookie(entryCookie)

	login := httptest.NewRecorder()
	journey.router.ServeHTTP(login, loginRequest)

	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != wantPortal {
		t.Fatalf(
			"self-service password completion = %d %q, want %d %q",
			login.Code,
			login.Header().Get("Location"),
			http.StatusSeeOther,
			wantPortal,
		)
	}

	return canonicalResponseCookie(t, login), wantPortal
}

// assertPortal verifies the rotated session renders the protected localized 2FA management view.
func (journey *canonicalSelfServiceLoginJourney) assertPortal(
	t *testing.T,
	rotatedCookie *http.Cookie,
	wantPortal string,
) {
	t.Helper()

	portalRequest := httptest.NewRequest(http.MethodGet, wantPortal, nil)
	portalRequest.AddCookie(rotatedCookie)

	portal := httptest.NewRecorder()
	journey.router.ServeHTTP(portal, portalRequest)

	if portal.Code != http.StatusOK || !strings.Contains(portal.Body.String(), "SELF-SERVICE alice") {
		t.Fatalf("self-service portal = status %d body %q", portal.Code, portal.Body.String())
	}
}

// canonicalSelfServiceLoginRouter composes the exact entry, login, and protected portal boundaries for the journey test.
func canonicalSelfServiceLoginRouter(
	t *testing.T,
	runtime *cookie.CanonicalRuntime,
	handler *FrontendHandler,
) *gin.Engine {
	t.Helper()

	router := gin.New()
	router.SetHTMLTemplate(template.Must(template.New("self-service-login").Parse(`
{{ define "idp_error_modal.html" }}{{ .Message }}{{ end }}
{{ define "idp_2fa_home.html" }}SELF-SERVICE {{ .Username }}{{ end }}
{{ define "idp_login.html" }}LOGIN {{ .PasswordlessLoginEndpoint }}{{ end }}
`)))

	localize := func(ctx *gin.Context) {
		ctx.Set(
			definitions.CtxLocalizedKey,
			i18n.NewLocalizer((&mockMultiLangManager{}).GetBundle(), "de"),
		)
		ctx.Next()
	}
	router.GET(
		definitions.MFARoot+"/register/home/:languageTag",
		cookie.CanonicalMiddleware(runtime, cookie.CanonicalSelfServiceEntry),
		localize,
		handler.CanonicalSelfServiceLoginMiddleware(),
		handler.TwoFAHome,
	)
	continuation := cookie.CanonicalMiddleware(runtime, cookie.CanonicalContinuation)
	router.GET("/login/:languageTag", continuation, localize, handler.Login)
	router.POST("/login/:languageTag", continuation, localize, handler.PostLogin)
	router.POST(frontendPasswordlessLoginPath+"/:languageTag", continuation, localize, handler.PostLoginPasswordless)
	router.POST(
		frontendPasswordlessCancelPath+"/:languageTag", continuation, localize, handler.PostLoginPasswordlessCancel,
	)
	router.POST("/login/webauthn/finish/:languageTag", continuation, localize, handler.PostLoginWebAuthnFinish)

	return router
}

// canonicalSelfServicePasswordAuthenticator returns the selected test identity for the internal login flow.
func canonicalSelfServicePasswordAuthenticator(t *testing.T) canonicalPasswordAuthenticator {
	t.Helper()

	return func(
		_ *gin.Context,
		flowContext postLoginFlowContext,
		credentials postLoginCredentials,
	) (canonicalPasswordAuthentication, error) {
		if flowContext.state == nil || flowContext.state.Type != flowdomain.FlowTypeSelfServiceLogin ||
			flowContext.state.Protocol != flowdomain.FlowProtocolInternal || flowContext.protocol != definitions.ProtoIDP ||
			credentials.username != "alice" || credentials.password != "correct-password" {
			t.Fatalf("self-service authentication context = %#v credentials = %#v", flowContext, credentials)
		}

		return canonicalPasswordAuthentication{
			user: backend.NewUser("alice", "Canonical Alice", "identity-42"),
			backendRef: core.RemoteBackendRef{
				Type: "remote", Name: "canonical-remote", Protocol: definitions.ProtoIDP,
				Authority: "canonical-authority", OpaqueToken: "canonical-target-capability",
			},
		}, nil
	}
}

// newCanonicalSelfServiceBackendResolver exposes the authenticated identity to the protected portal view.
func newCanonicalSelfServiceBackendResolver(t *testing.T, haveTOTP bool) canonicalSelfServiceBackendResolver {
	t.Helper()

	return func(
		_ *gin.Context,
		_ *cookie.CanonicalSession,
		identity cookie.SessionIdentity,
	) (*UserBackendData, uint8, error) {
		if identity.Account != "alice" || identity.Reference != "identity-42" || identity.Protocol != definitions.ProtoIDP {
			t.Fatalf("self-service portal identity = %#v", identity)
		}

		return &UserBackendData{
			Username: "alice", UniqueUserID: "identity-42", DisplayName: "Canonical Alice",
			HaveTOTP: haveTOTP,
		}, uint8(definitions.BackendRemote), nil
	}
}

// newCanonicalSelfServiceAvailabilityResolver exposes the factor inventory at the portal boundary.
func newCanonicalSelfServiceAvailabilityResolver(
	t *testing.T,
	haveTOTP bool,
) canonicalMFAAvailabilityResolver {
	t.Helper()

	return func(
		_ *gin.Context,
		_ *cookie.CanonicalSession,
		identity cookie.SessionIdentity,
		_ *flowdomain.State,
		_ []string,
	) (mfaAvailability, error) {
		if identity.Account != "alice" || identity.Reference != "identity-42" {
			t.Fatalf("self-service assurance identity = %#v", identity)
		}

		return mfaAvailability{haveTOTP: haveTOTP}, nil
	}
}

// canonicalResponseCookie returns the newest non-empty canonical envelope emitted by one response.
func canonicalResponseCookie(t *testing.T, response *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()

	var selected *http.Cookie

	for _, current := range response.Result().Cookies() {
		if current.Name == definitions.SecureDataCookieName && current.Value != "" && current.MaxAge >= 0 {
			selected = current
		}
	}

	if selected == nil {
		t.Fatalf("response has no live canonical envelope: %#v", response.Result().Cookies())
	}

	return selected
}

// assertCanonicalSelfServiceLoginState verifies rotation, identity publication, and one-shot flow consumption.
func assertCanonicalSelfServiceLoginState(
	t *testing.T,
	runtime *cookie.CanonicalRuntime,
	entryCookie *http.Cookie,
	rotatedCookie *http.Cookie,
) {
	t.Helper()

	oldRequest := httptest.NewRequest(http.MethodGet, "/login/de", nil)
	oldRequest.AddCookie(entryCookie)

	if _, err := runtime.Open(context.Background(), oldRequest); err == nil {
		t.Fatal("pre-authentication canonical envelope remained valid after rotation")
	}

	newRequest := httptest.NewRequest(http.MethodGet, definitions.MFARoot+"/register/home/de", nil)
	newRequest.AddCookie(rotatedCookie)

	session, err := runtime.Open(context.Background(), newRequest)
	if err != nil {
		t.Fatalf("open authenticated self-service session: %v", err)
	}

	identity, authenticated := session.Identity()
	if !authenticated || identity.Account != "alice" || identity.Reference != "identity-42" ||
		identity.Protocol != definitions.ProtoIDP || len(session.Anchor.Value.SelfServiceFlows) != 0 {
		t.Fatalf(
			"authenticated self-service session = identity %#v authenticated %t flows %#v",
			identity,
			authenticated,
			session.Anchor.Value.SelfServiceFlows,
		)
	}
}

// TestCanonicalSelfServiceLoginRendersADelayedFailureAsAnInvalidLogin pins that the portal login, which has no protocol
// peer and therefore no MFA policy, renders an authenticator's delayed failure as an ordinary invalid login instead
// of failing with a temporary error.
func TestCanonicalSelfServiceLoginRendersADelayedFailureAsAnInvalidLogin(t *testing.T) {
	journey, handler := newCanonicalSelfServiceLoginJourneyWithConfig(t, true, &mockFrontendCfg{})
	handler.canonicalPasswordAuthenticator = func(
		*gin.Context, postLoginFlowContext, postLoginCredentials,
	) (canonicalPasswordAuthentication, error) {
		return canonicalPasswordAuthentication{
			user:             backend.NewUser("alice", "Canonical Alice", "identity-42"),
			availableMethods: []string{definitions.MFAMethodTOTP},
			delayedResponse:  true,
		}, errors.New("invalid password")
	}
	entryCookie, loginTarget := journey.enter(t)

	form := url.Values{"username": {"alice"}, "password": {"wrong-password"}}
	request := httptest.NewRequest(http.MethodPost, loginTarget, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(entryCookie)

	response := httptest.NewRecorder()
	journey.router.ServeHTTP(response, request)

	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "LOGIN") {
		t.Fatalf("delayed portal login failure = %d %q, want the login page", response.Code, response.Body.String())
	}
}

// TestIDPRequestContextCarriesTheFlowReferenceOfProtocolFlowsOnly pins the flow_ref contract of login records: a
// protocol login carries the diagnostic reference of its flow, the internal portal login none, like its account
// events, because no protocol event shares that reference.
func TestIDPRequestContextCarriesTheFlowReferenceOfProtocolFlowsOnly(t *testing.T) {
	cases := map[string]struct {
		state *flowdomain.State
		want  string
	}{
		"oidc": {
			state: &flowdomain.State{FlowID: "flow-oidc", Type: flowdomain.FlowTypeOIDCAuthorization,
				Protocol: flowdomain.FlowProtocolOIDC},
			want: flowdomain.DiagnosticFlowRef("flow-oidc"),
		},
		"oidc device code": {
			state: &flowdomain.State{FlowID: "flow-device", Type: flowdomain.FlowTypeOIDCDeviceCode,
				Protocol: flowdomain.FlowProtocolOIDC},
			want: flowdomain.DiagnosticFlowRef("flow-device"),
		},
		"saml": {
			state: &flowdomain.State{FlowID: "flow-saml", Type: flowdomain.FlowTypeSAML, Protocol: flowdomain.FlowProtocolSAML},
			want:  flowdomain.DiagnosticFlowRef("flow-saml"),
		},
		"portal": {state: &flowdomain.State{FlowID: "flow-portal", Type: flowdomain.FlowTypeSelfServiceLogin,
			Protocol: flowdomain.FlowProtocolInternal}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := (postLoginFlowContext{state: tc.state}).idpRequestContext().FlowRef; got != tc.want {
				t.Fatalf("login flow_ref = %q, want %q", got, tc.want)
			}
		})
	}
}
