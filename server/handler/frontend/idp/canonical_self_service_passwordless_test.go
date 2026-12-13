// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/idp/mfastate"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
)

// canonicalSelfServicePortal is the localized portal page the self-service journeys open.
const canonicalSelfServicePortal = definitions.MFARoot + "/register/home/de"

// TestCanonicalSelfServicePasswordlessLoginOpensThePortalWithoutASecondPrompt pins that a passwordless portal login
// is the fresh self-service assurance: the portal opens right after the security key, although the account holds a
// TOTP factor that a password login would have to confirm first.
func TestCanonicalSelfServicePasswordlessLoginOpensThePortalWithoutASecondPrompt(t *testing.T) {
	journey := newCanonicalSelfServicePasswordlessJourney(t, true)
	emitter := &recordingAuthEventEmitter{}
	journey.handler.canonicalAuthEventEmitter = emitter
	entryCookie, loginTarget := journey.enter(t)

	if page := journey.serve(t, http.MethodGet, loginTarget, entryCookie, nil); page.Code != http.StatusOK ||
		!strings.Contains(page.Body.String(), "LOGIN "+frontendPasswordlessLoginPath) {
		t.Fatalf("self-service login page = %d %q, want the security-key button", page.Code, page.Body.String())
	}

	finish, _ := journey.finishPasswordless(t, entryCookie, loginTarget, "alice", "de")
	if finish.Code != http.StatusOK || decodeFinishRedirect(t, finish) != canonicalSelfServicePortal {
		t.Fatalf("self-service passwordless finish = %d %q", finish.Code, finish.Body.String())
	}

	rotated := canonicalResponseCookie(t, finish)
	assertPasswordlessPortalSession(t, journey.openSession(t, rotated))
	journey.assertPortal(t, rotated, canonicalSelfServicePortal)

	// Account events carry no flow reference: the internal login flow is no protocol flow.
	if events := emitter.snapshot(); len(events) != 1 || events[0].Method != definitions.MFAMethodPasswordless ||
		events[0].Protocol != canonicalSelfServiceProtocol || events[0].FlowRef != "" {
		t.Fatalf("self-service passwordless events = %#v", events)
	}
}

// TestCanonicalSelfServicePasswordlessLoginSurvivesALanguageSwitch pins that switching the language on the
// security-key page keeps the portal login: the key confirmed in the new language opens the portal in it.
func TestCanonicalSelfServicePasswordlessLoginSurvivesALanguageSwitch(t *testing.T) {
	journey := newCanonicalSelfServicePasswordlessJourney(t, true)
	entryCookie, loginTarget := journey.enter(t)

	finish, _ := journey.finishPasswordless(t, entryCookie, loginTarget, "alice", "en")
	if want := frontendSelfServiceHomePath + "/en"; finish.Code != http.StatusOK || decodeFinishRedirect(t, finish) != want {
		t.Fatalf("passwordless finish after a language switch = %d %q, want the portal %q",
			finish.Code, finish.Body.String(), want)
	}
}

// TestCanonicalSelfServicePasswordlessCancelReturnsToThePasswordForm pins that cancelling a passwordless portal login
// returns the internal flow to the password form, which then completes the login as before.
func TestCanonicalSelfServicePasswordlessCancelReturnsToThePasswordForm(t *testing.T) {
	journey := newCanonicalSelfServicePasswordlessJourney(t, false)
	entryCookie, loginTarget := journey.enter(t)

	start := journey.serve(t, http.MethodPost, journey.passwordlessTarget(t, loginTarget), entryCookie,
		url.Values{"username": {"alice"}})
	ticket := assertPasswordlessRedirect(t, start)
	startCookie := canonicalResponseCookieOr(start, entryCookie)

	cancel := journey.serve(t, http.MethodPost, frontendPasswordlessCancelPath+"/de?flow="+ticket, startCookie, nil)
	if cancel.Code != http.StatusFound || !strings.HasPrefix(cancel.Header().Get("Location"), "/login") {
		t.Fatalf("self-service passwordless cancel = %d %q", cancel.Code, cancel.Header().Get("Location"))
	}

	rotated, portal := journey.authenticate(t, canonicalResponseCookieOr(cancel, startCookie), loginTarget)
	journey.assertPortal(t, rotated, portal)
}

// TestCanonicalSelfServicePasswordlessLoginFollowsTheIdentityDefault pins that the portal has no switch of its own:
// with the identity default off it neither shows the button nor starts a passwordless login.
func TestCanonicalSelfServicePasswordlessLoginFollowsTheIdentityDefault(t *testing.T) {
	journey := newCanonicalSelfServicePasswordlessJourney(t, false)
	journey.cfg.IDP.WebAuthn.PasswordlessLogin = nil
	entryCookie, loginTarget := journey.enter(t)

	if page := journey.serve(t, http.MethodGet, loginTarget, entryCookie, nil); page.Code != http.StatusOK ||
		strings.Contains(page.Body.String(), frontendPasswordlessLoginPath) {
		t.Fatalf("self-service login page = %d %q, want no security-key button", page.Code, page.Body.String())
	}

	start := journey.serve(t, http.MethodPost, journey.passwordlessTarget(t, loginTarget), entryCookie,
		url.Values{"username": {"alice"}})
	if start.Code != http.StatusForbidden {
		t.Fatalf("self-service passwordless start with the default off = %d, want %d", start.Code, http.StatusForbidden)
	}
}

// canonicalSelfServicePasswordlessJourney is the self-service journey with passwordless login enabled by the identity
// default, a relying party, an account that holds a security key and a verifier that accepts every assertion.
type canonicalSelfServicePasswordlessJourney struct {
	*canonicalSelfServiceLoginJourney
	cfg     *mockFrontendCfg
	handler *FrontendHandler
}

// newCanonicalSelfServicePasswordlessJourney composes the passwordless self-service journey.
func newCanonicalSelfServicePasswordlessJourney(t *testing.T, haveTOTP bool) canonicalSelfServicePasswordlessJourney {
	t.Helper()
	gin.SetMode(gin.TestMode)

	enabled := true
	cfg := &mockFrontendCfg{}
	cfg.IDP = &config.IDPSection{}
	cfg.IDP.WebAuthn.PasswordlessLogin = &enabled

	journey, handler := newCanonicalSelfServiceLoginJourneyWithConfig(t, haveTOTP, cfg)
	handler.webAuthnRelyingPartyResolver = func(*gin.Context) mfa.RelyingPartyScope {
		return passwordlessTestRelyingParty
	}
	handler.canonicalPasskeyIdentityLookup = func(
		_ *gin.Context,
		flowContext postLoginFlowContext,
		username string,
	) (canonicalPasswordAuthentication, error) {
		if flowContext.state.Type != flowdomain.FlowTypeSelfServiceLogin || username != "alice" {
			t.Fatalf("self-service passkey lookup = %#v %q", flowContext.state, username)
		}

		return canonicalPasswordAuthentication{
			user: backend.NewUser(username, "Canonical Alice", "identity-42"),
			backendRef: core.RemoteBackendRef{
				Type: "remote", Name: "canonical-remote", Protocol: definitions.ProtoIDP,
				Authority: "canonical-authority", OpaqueToken: "canonical-target-capability",
			},
			availableMethods: []string{definitions.MFAMethodWebAuthn},
		}, nil
	}
	handler.canonicalWebAuthnFinish = func(
		_ *gin.Context,
		selection canonicalMFASelectionState,
		_ sessionstate.Handle,
	) (*backend.User, error) {
		if !selection.passkeyPending || !selection.availability.webAuthnUserVerification {
			t.Fatalf("self-service passwordless selection = %#v", selection.availability)
		}

		return nil, nil
	}

	return canonicalSelfServicePasswordlessJourney{canonicalSelfServiceLoginJourney: journey, cfg: cfg, handler: handler}
}

// passwordlessTarget turns the localized login target of the journey into its passwordless start.
func (journey canonicalSelfServicePasswordlessJourney) passwordlessTarget(t *testing.T, loginTarget string) string {
	t.Helper()

	target, err := url.Parse(loginTarget)
	if err != nil {
		t.Fatalf("parse login target %q: %v", loginTarget, err)
	}

	return frontendPasswordlessLoginPath + "/de?" + target.RawQuery
}

// finishPasswordless starts a passwordless portal login for username from loginTarget and finishes its ceremony on the
// security-key route of lang. It returns the finish response and the browser cookie the start left.
func (journey canonicalSelfServicePasswordlessJourney) finishPasswordless(
	t *testing.T,
	entryCookie *http.Cookie,
	loginTarget string,
	username string,
	lang string,
) (*httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()

	start := journey.serve(t, http.MethodPost, journey.passwordlessTarget(t, loginTarget), entryCookie,
		url.Values{"username": {username}})
	ticket := assertPasswordlessRedirect(t, start)
	startCookie := canonicalResponseCookieOr(start, entryCookie)
	finish := journey.serve(t, http.MethodPost,
		"/login/webauthn/finish/"+lang+"?flow="+ticket+"&ceremony="+passwordlessTestCeremony, startCookie, nil)

	return finish, startCookie
}

// assertPasswordlessPortalSession requires the session a passwordless portal login leaves: alice's identity with the
// passwordless method at level 4 as the self-service assurance.
func assertPasswordlessPortalSession(t *testing.T, session *cookie.CanonicalSession) {
	t.Helper()

	assurance := session.Anchor.Value.Assurance

	if identity, authenticated := session.Identity(); !authenticated || identity.Reference != "identity-42" ||
		identity.Protocol != definitions.ProtoIDP || assurance.Method != definitions.MFAMethodPasswordless ||
		assurance.Level != 4 || assurance.Scope != canonicalSelfServiceAssuranceScope {
		t.Fatalf("self-service passwordless session = %#v assurance = %#v", identity, assurance)
	}
}

// serve sends one request of the journey browser with browserCookie and an optional form.
func (journey canonicalSelfServicePasswordlessJourney) serve(
	t *testing.T,
	method string,
	target string,
	browserCookie *http.Cookie,
	form url.Values,
) *httptest.ResponseRecorder {
	t.Helper()

	request := httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	request.AddCookie(browserCookie)

	response := httptest.NewRecorder()
	journey.router.ServeHTTP(response, request)

	return response
}

// openSession opens the canonical session behind browserCookie.
func (journey canonicalSelfServicePasswordlessJourney) openSession(
	t *testing.T,
	browserCookie *http.Cookie,
) *cookie.CanonicalSession {
	t.Helper()

	request := httptest.NewRequest(http.MethodGet, canonicalSelfServicePortal, nil)
	request.AddCookie(browserCookie)

	session, err := journey.runtime.Open(context.Background(), request)
	if err != nil {
		t.Fatalf("open self-service session: %v", err)
	}

	return session
}

// canonicalResponseCookieOr returns the canonical envelope of response, or fallback when it sets none.
func canonicalResponseCookieOr(response *httptest.ResponseRecorder, fallback *http.Cookie) *http.Cookie {
	for _, current := range response.Result().Cookies() {
		if current.Name == definitions.SecureDataCookieName && current.Value != "" && current.MaxAge >= 0 {
			return current
		}
	}

	return fallback
}

// TestCanonicalSelfServicePasswordlessLoginAnswersUnknownAccountsWithADecoy pins that the portal answers accounts
// without a usable security key like the protocol logins do: a decoy step-up of the self-service scope.
func TestCanonicalSelfServicePasswordlessLoginAnswersUnknownAccountsWithADecoy(t *testing.T) {
	journey := newCanonicalSelfServicePasswordlessJourney(t, false)
	journey.handler.canonicalPasskeyIdentityLookup = unknownPasskeyAccount
	entryCookie, loginTarget := journey.enter(t)

	start := journey.serve(t, http.MethodPost, journey.passwordlessTarget(t, loginTarget), entryCookie,
		url.Values{"username": {"mallory"}})
	ticket := assertPasswordlessRedirect(t, start)

	session := journey.openSession(t, canonicalResponseCookieOr(start, entryCookie))
	stepUp, err := mfastate.NewAggregate(session.Stores, session.Handle, 0).
		LoadStepUp(context.Background(), sessionstate.Handle(ticket))

	if err != nil || !stepUp.Value.Decoy || stepUp.Value.Scope != canonicalSelfServiceAssuranceScope ||
		stepUp.Value.AuthOutcome != sessionstate.StepUpOutcomePasskeyPending ||
		stepUp.Value.PendingIdentity.Protocol != definitions.ProtoIDP {
		t.Fatalf("self-service decoy step-up = %#v, err = %v", stepUp.Value, err)
	}
}

// TestCanonicalSelfServicePasswordlessFinishNeverCompletesADecoy pins that a portal decoy fails even when its key
// verified, and that the session stays anonymous.
func TestCanonicalSelfServicePasswordlessFinishNeverCompletesADecoy(t *testing.T) {
	journey := newCanonicalSelfServicePasswordlessJourney(t, false)
	journey.handler.canonicalPasskeyIdentityLookup = unknownPasskeyAccount
	entryCookie, loginTarget := journey.enter(t)

	finish, startCookie := journey.finishPasswordless(t, entryCookie, loginTarget, "mallory", "de")
	if finish.Code != http.StatusBadRequest {
		t.Fatalf("verified portal decoy finish = %d %q, want %d", finish.Code, finish.Body.String(), http.StatusBadRequest)
	}

	if _, authenticated := journey.openSession(t, canonicalResponseCookieOr(finish, startCookie)).Identity(); authenticated {
		t.Fatal("a portal decoy authenticated the session")
	}
}

// TestCanonicalSelfServicePasswordlessFinishCapsRejectedKeys pins that the last tolerated rejected key on the portal
// returns the browser to the password form of the same flow, which then completes the login as usual.
func TestCanonicalSelfServicePasswordlessFinishCapsRejectedKeys(t *testing.T) {
	journey := newCanonicalSelfServicePasswordlessJourney(t, false)
	journey.handler.canonicalWebAuthnFinish = func(
		*gin.Context, canonicalMFASelectionState, sessionstate.Handle,
	) (*backend.User, error) {
		return nil, core.ErrWebAuthnAssertionRejected
	}
	entryCookie, loginTarget := journey.enter(t)

	start := journey.serve(t, http.MethodPost, journey.passwordlessTarget(t, loginTarget), entryCookie,
		url.Values{"username": {"alice"}})
	ticket := assertPasswordlessRedirect(t, start)
	cookie := canonicalResponseCookieOr(start, entryCookie)
	finishTarget := "/login/webauthn/finish/de?flow=" + ticket + "&ceremony=" + passwordlessTestCeremony

	for attempt := 1; attempt < passwordlessFailureLimit; attempt++ {
		response := journey.serve(t, http.MethodPost, finishTarget, cookie, nil)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("portal attempt %d = %d, want %d", attempt, response.Code, http.StatusBadRequest)
		}

		cookie = canonicalResponseCookieOr(response, cookie)
	}

	last := journey.serve(t, http.MethodPost, finishTarget, cookie, nil)
	if last.Code != http.StatusUnauthorized || decodeFinishRedirect(t, last) != loginTarget {
		t.Fatalf("last portal rejection = %d %q, want the password form %q", last.Code, last.Body.String(), loginTarget)
	}

	rotatedCookie, portalTarget := journey.authenticate(t, canonicalResponseCookieOr(last, cookie), loginTarget)
	journey.assertPortal(t, rotatedCookie, portalTarget)
}

// TestValidCanonicalStepUpParentAdmitsTheSelfServiceFlowOnlyForPasswordless pins that the internal self-service flow
// parents no step-up but the passwordless login of the portal.
func TestValidCanonicalStepUpParentAdmitsTheSelfServiceFlowOnlyForPasswordless(t *testing.T) {
	parent := &flowdomain.State{
		FlowID: "flow", Type: flowdomain.FlowTypeSelfServiceLogin, Protocol: flowdomain.FlowProtocolInternal,
		CurrentStep: flowdomain.FlowStepLogin, AuthOutcome: flowdomain.AuthOutcomePasskeyPending,
		ReturnTarget: frontendLoginPath,
		Metadata:     map[string]string{flowdomain.FlowMetadataResumeTarget: frontendSelfServiceHomePath},
	}
	passwordless := sessionstate.StepUpRecord{
		AuthOutcome: sessionstate.StepUpOutcomePasskeyPending, Scope: canonicalSelfServiceAssuranceScope,
	}

	cases := map[string]struct {
		stepUp sessionstate.StepUpRecord
		want   bool
	}{
		"portal passwordless login": {stepUp: passwordless, want: true},
		"ordinary step-up":          {stepUp: sessionstate.StepUpRecord{Scope: canonicalSelfServiceAssuranceScope}},
		"protocol scope": {stepUp: sessionstate.StepUpRecord{
			AuthOutcome: sessionstate.StepUpOutcomePasskeyPending, Scope: "oidc:client-a",
		}},
		"failed login": {stepUp: sessionstate.StepUpRecord{
			AuthOutcome: sessionstate.StepUpOutcomeFailLatched, Scope: canonicalSelfServiceAssuranceScope,
		}},
	}

	for name, tc := range cases {
		if got := validCanonicalStepUpParent(parent, tc.stepUp); got != tc.want {
			t.Errorf("%s: validCanonicalStepUpParent() = %t, want %t", name, got, tc.want)
		}
	}
}

// TestCanonicalSelfServicePortalReentryReleasesAPendingPasswordlessLogin pins that opening the portal again while a
// passwordless login waits abandons that login and serves the same flow's password form, so no step-up is orphaned.
func TestCanonicalSelfServicePortalReentryReleasesAPendingPasswordlessLogin(t *testing.T) {
	for _, language := range []string{"de", "en"} {
		t.Run(language, func(t *testing.T) {
			journey := newCanonicalSelfServicePasswordlessJourney(t, false)
			entryCookie, loginTarget := journey.enter(t)

			start := journey.serve(t, http.MethodPost, journey.passwordlessTarget(t, loginTarget), entryCookie,
				url.Values{"username": {"alice"}})
			ticket := assertPasswordlessRedirect(t, start)
			browserCookie := canonicalResponseCookieOr(start, entryCookie)

			// The pending flow continues on the login page of the re-entry language.
			wantLogin := strings.Replace(loginTarget, frontendLoginPath+"/de", frontendLoginPath+"/"+language, 1)

			reentry := journey.serve(t, http.MethodGet, frontendSelfServiceHomePath+"/"+language, browserCookie, nil)
			if reentry.Code != http.StatusFound || reentry.Header().Get("Location") != wantLogin {
				t.Fatalf("portal re-entry = %d %q, want the pending flow %q",
					reentry.Code, reentry.Header().Get("Location"), wantLogin)
			}

			browserCookie = canonicalResponseCookieOr(reentry, browserCookie)
			session := journey.openSession(t, browserCookie)

			if _, err := mfastate.NewAggregate(session.Stores, session.Handle, 0).
				LoadStepUp(context.Background(), sessionstate.Handle(ticket)); !errors.Is(err, sessionstate.ErrNotFound) {
				t.Fatalf("abandoned passwordless step-up still loads: %v", err)
			}

			rotated, portal := journey.authenticateTo(t, browserCookie, wantLogin, frontendSelfServiceHomePath+"/"+language)
			journey.assertPortal(t, rotated, portal)
		})
	}
}

// TestCanonicalSelfServiceTargetsAcceptOneSharedLanguageSegment pins the target pairs a self-service flow may carry:
// the portal login and home routes, both unlocalized or both with the same single language segment.
func TestCanonicalSelfServiceTargetsAcceptOneSharedLanguageSegment(t *testing.T) {
	home := frontendSelfServiceHomePath
	cases := []struct {
		login, resume string
		want          bool
	}{
		{login: frontendLoginPath, resume: home, want: true},
		{login: frontendLoginPath + "/de", resume: home + "/de", want: true},
		{login: frontendLoginPath + "/pt", resume: home + "/pt", want: true},
		{login: frontendLoginPath + "/pt-BR", resume: home + "/pt-BR"},
		{login: frontendLoginPath + "/totp", resume: home + "/totp"},
		{login: frontendLoginPath + "/..", resume: home + "/.."},
		{login: frontendLoginPath + "/xx", resume: home + "/xx"},
		{login: frontendLoginPath + "/EN", resume: home + "/EN"},
		{login: frontendLoginPath + "/eng", resume: home + "/eng"},
		{login: frontendLoginPath + "/ger", resume: home + "/ger"},
		{login: frontendLoginPath + "/iw", resume: home + "/iw"},
		{login: frontendLoginPath + "/und", resume: home + "/und"},
		{login: frontendLoginPath + "/mul", resume: home + "/mul"},
		{login: frontendLoginPath + "/fil", resume: home + "/fil", want: true},
		{login: frontendLoginPath + "/de", resume: home + "/en"},
		{login: frontendLoginPath + "/de", resume: home},
		{login: frontendLoginPath + "/", resume: home + "/"},
		{login: frontendLoginPath + "/de/x", resume: home + "/de/x"},
		{login: frontendLoginPath + "/de?x", resume: home + "/de?x"},
		{login: frontendMFASelectPath, resume: home},
		{login: frontendLoginPath + "x", resume: home + "x"},
	}

	for _, tc := range cases {
		t.Run(tc.login+" "+tc.resume, func(t *testing.T) {
			if got := canonicalSelfServiceTargets(tc.login, tc.resume); got != tc.want {
				t.Fatalf("canonicalSelfServiceTargets(%q, %q) = %t, want %t", tc.login, tc.resume, got, tc.want)
			}
		})
	}
}

// TestCanonicalSelfServiceTargetsAcceptEveryShippedLanguage pins that the portal flow accepts the language segment of
// every locale the server ships, so a new locale cannot silently break the portal login.
func TestCanonicalSelfServiceTargetsAcceptEveryShippedLanguage(t *testing.T) {
	locales, err := filepath.Glob(filepath.Join("..", "..", "..", "resources", "*.json"))
	if err != nil || len(locales) == 0 {
		t.Fatalf("locale files not found: %v", err)
	}

	for _, locale := range locales {
		tag := strings.TrimSuffix(filepath.Base(locale), ".json")
		if !canonicalSelfServiceTargets(frontendLoginPath+"/"+tag, frontendSelfServiceHomePath+"/"+tag) {
			t.Errorf("shipped locale %q is not accepted as a self-service language segment", tag)
		}
	}
}
