// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/idp/mfastate"
	"github.com/croessner/nauthilus/v4/server/middleware/limit"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
)

// passwordlessTestRelyingParty is the WebAuthn relying party of the passwordless login fixtures.
const passwordlessTestRelyingParty mfa.RelyingPartyScope = "login.example.test"

// TestCanonicalPasswordlessLoginBeginsPasskeyPendingStepUp pins that a passwordless start binds the account to a
// passkey-pending step-up that only a user-verified security key completes, and holds the flow at login.
func TestCanonicalPasswordlessLoginBeginsPasskeyPendingStepUp(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)
	response := fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}, "remember_me": {"on"}})
	ticket := assertPasswordlessRedirect(t, response)

	session := fixture.openResponseSession(t, response)
	if _, authenticated := session.Identity(); authenticated {
		t.Fatal("passwordless start authenticated the session")
	}

	fixture.assertRealPasswordlessStepUp(t, fixture.loadPasswordlessStepUp(t, session, ticket))

	parent := fixture.loadParentFlow(t, session)
	if parent.AuthOutcome != flowdomain.AuthOutcomePasskeyPending || parent.PendingMFA {
		t.Fatalf("parent flow = %#v, want passkey-pending without pending MFA", parent)
	}

	if begin := fixture.getWebAuthnBegin(t, ticket); begin.Code != http.StatusConflict {
		t.Fatalf("WebAuthn begin on a passkey-pending step-up = %d, want %d", begin.Code, http.StatusConflict)
	}
}

// TestCanonicalPasswordlessLoginKeepsTheFlowLifetime pins that starting and cancelling passwordless logins never
// extends the lifetime of the protocol request.
func TestCanonicalPasswordlessLoginKeepsTheFlowLifetime(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)
	session := fixture.openResponseSession(t, httptest.NewRecorder())
	before := fixture.loadParentFlow(t, session).ExpiresAt

	for range 2 {
		ticket := assertPasswordlessRedirect(
			t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}),
		)
		if response := fixture.postPasswordless(t, frontendPasswordlessCancelPath+"?flow="+ticket, nil); response.Code !=
			http.StatusFound {
			t.Fatalf("cancel = %d, want %d", response.Code, http.StatusFound)
		}
	}

	if after := fixture.loadParentFlow(t, session).ExpiresAt; before.IsZero() || !after.Equal(before) {
		t.Fatalf("flow expiry moved from %s to %s", before, after)
	}
}

// TestCanonicalPasswordLoginReleasesAHeldPasswordlessFlow pins that the password form works again after the browser
// left the security-key page without cancelling: the submission abandons the passwordless login first.
func TestCanonicalPasswordLoginReleasesAHeldPasswordlessFlow(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)
	ticket := assertPasswordlessRedirect(
		t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}),
	)

	login := fixture.post(t, fixture.password)
	if login.Code != http.StatusFound {
		t.Fatalf("password login on a held passwordless flow = %d, want %d", login.Code, http.StatusFound)
	}

	session := fixture.openResponseSession(t, login)
	if _, authenticated := session.Identity(); !authenticated {
		t.Fatal("password login after a released passwordless attempt did not authenticate")
	}

	if _, err := mfastate.NewAggregate(session.Stores, session.Handle, 0).
		LoadStepUp(context.Background(), sessionstate.Handle(ticket)); !errors.Is(err, sessionstate.ErrNotFound) {
		t.Fatalf("abandoned passwordless step-up still loads: %v", err)
	}
}

// TestCanonicalPasswordlessLoginAnswersUnusableAccountsWithADecoy pins that accounts without a usable passkey get the
// same answer as real ones: a decoy step-up under a stable pseudonymous subject.
func TestCanonicalPasswordlessLoginAnswersUnusableAccountsWithADecoy(t *testing.T) {
	cases := map[string]canonicalPasskeyIdentityLookup{
		"unknown account": func(*gin.Context, postLoginFlowContext, string) (canonicalPasswordAuthentication, error) {
			return canonicalPasswordAuthentication{}, idp.NewAuthFailureError(errors.New("unknown"), idp.AuthFailureStatus{})
		},
		"master user": func(*gin.Context, postLoginFlowContext, string) (canonicalPasswordAuthentication, error) {
			return canonicalPasswordAuthentication{}, idp.ErrPasskeyIdentityUnavailable
		},
		"no passkey": func(*gin.Context, postLoginFlowContext, string) (canonicalPasswordAuthentication, error) {
			return canonicalPasswordAuthentication{
				user:             backend.NewUser("canonical-post-login-alice", "Alice", "identity-42"),
				availableMethods: []string{definitions.MFAMethodTOTP},
			}, nil
		},
	}

	for name, lookup := range cases {
		t.Run(name, func(t *testing.T) {
			fixture := newCanonicalPasswordlessFixture(t, nil)
			fixture.handler.canonicalPasskeyIdentityLookup = lookup

			response := fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}})
			ticket := assertPasswordlessRedirect(t, response)

			session := fixture.openResponseSession(t, response)
			stepUp := fixture.loadPasswordlessStepUp(t, session, ticket)
			subject := session.Pseudonym(passkeyDecoyPurpose, fixture.username)

			if !stepUp.Decoy || subject == "" || stepUp.PendingIdentityReference != subject ||
				stepUp.PendingIdentity.Account != fixture.username || stepUp.PendingBackendAffinity != (sessionstate.BackendAffinitySummary{}) {
				t.Fatalf("decoy step-up = %#v", stepUp)
			}

			if parent := fixture.loadParentFlow(t, session); parent.AuthOutcome != flowdomain.AuthOutcomePasskeyPending {
				t.Fatalf("decoy parent outcome = %q", parent.AuthOutcome)
			}

			if begin := fixture.getWebAuthnBegin(t, ticket); begin.Code != http.StatusConflict {
				t.Fatalf("WebAuthn begin on a decoy step-up = %d, want %d", begin.Code, http.StatusConflict)
			}
		})
	}
}

// TestCanonicalPasswordlessLoginRefusesFlowsThatDoNotAllowIt pins the conjunction that admits a passwordless start.
func TestCanonicalPasswordlessLoginRefusesFlowsThatDoNotAllowIt(t *testing.T) {
	disabled := false
	cases := map[string]struct {
		client       func(*config.OIDCClient)
		relyingParty mfa.RelyingPartyScope
		deviceCode   bool
	}{
		"disabled":                 {client: func(c *config.OIDCClient) { c.PasswordlessLogin = &disabled }},
		"not supported":            {client: func(c *config.OIDCClient) { c.SupportedMFA = []string{definitions.MFAMethodTOTP} }},
		"level above passwordless": {client: func(c *config.OIDCClient) { c.RequiredMFALevel = 5 }},
		"no relying party":         {relyingParty: mfa.NoRelyingParty},
		"device verification":      {deviceCode: true},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			fixture := newCanonicalPasswordlessFixture(t, tc.client)
			if tc.deviceCode {
				fixture.updateParentFlow(t, func(state *flowdomain.State) {
					state.Type, state.GrantType = flowdomain.FlowTypeOIDCDeviceCode, definitions.OIDCFlowDeviceCode
					state.Metadata[flowdomain.FlowMetadataDeviceCode] = "device-code-1"
				})
			}

			if tc.relyingParty != "" {
				fixture.handler.webAuthnRelyingPartyResolver = func(*gin.Context) mfa.RelyingPartyScope {
					return tc.relyingParty
				}
			}

			response := fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}})
			if response.Code != http.StatusForbidden {
				t.Fatalf("passwordless start = %d, want %d", response.Code, http.StatusForbidden)
			}

			if parent := fixture.loadParentFlow(t, fixture.openResponseSession(t, response)); parent.AuthOutcome !=
				flowdomain.AuthOutcomeUnknown {
				t.Fatalf("refused start changed the parent outcome to %q", parent.AuthOutcome)
			}
		})
	}
}

// TestCanonicalPasswordlessLoginRejectsMalformedAndThrottledStarts pins the empty-username and per-IP guards.
func TestCanonicalPasswordlessLoginRejectsMalformedAndThrottledStarts(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)

	if response := fixture.postPasswordlessStart(t, url.Values{"username": {"  "}}); response.Code != http.StatusBadRequest {
		t.Fatalf("empty username = %d, want %d", response.Code, http.StatusBadRequest)
	}

	fixture.handler.passwordlessStartLimiter = limit.NewIPRateLimiter(limit.Rate(0.0001), 1)

	if response := fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}); response.Code !=
		http.StatusFound {
		t.Fatalf("first start = %d, want %d", response.Code, http.StatusFound)
	}

	if response := fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}); response.Code !=
		http.StatusTooManyRequests {
		t.Fatalf("throttled start = %d, want %d", response.Code, http.StatusTooManyRequests)
	}
}

// TestCanonicalPasswordlessLoginCancelReturnsToThePasswordForm pins that cancelling consumes the step-up, real or
// decoy, and releases the flow for a password login.
func TestCanonicalPasswordlessLoginCancelReturnsToThePasswordForm(t *testing.T) {
	for _, decoy := range []bool{false, true} {
		t.Run(map[bool]string{false: "real", true: "decoy"}[decoy], func(t *testing.T) {
			fixture := newCanonicalPasswordlessFixture(t, nil)
			if decoy {
				fixture.handler.canonicalPasskeyIdentityLookup = func(
					*gin.Context, postLoginFlowContext, string,
				) (canonicalPasswordAuthentication, error) {
					return canonicalPasswordAuthentication{}, idp.ErrPasskeyIdentityUnavailable
				}
			}

			ticket := assertPasswordlessRedirect(
				t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}),
			)

			response := fixture.postPasswordless(t, frontendPasswordlessCancelPath+"?flow="+ticket, nil)
			if response.Code != http.StatusFound ||
				response.Header().Get("Location") != flowdomain.AppendTicket(frontendLoginPath, fixture.flowID) {
				t.Fatalf("cancel = %d %q", response.Code, response.Header().Get("Location"))
			}

			session := fixture.openResponseSession(t, response)
			if _, err := mfastate.NewAggregate(session.Stores, session.Handle, 0).
				LoadStepUp(context.Background(), sessionstate.Handle(ticket)); !errors.Is(err, sessionstate.ErrNotFound) {
				t.Fatalf("cancelled step-up still loads: %v", err)
			}

			if parent := fixture.loadParentFlow(t, session); parent.AuthOutcome != flowdomain.AuthOutcomeUnknown {
				t.Fatalf("cancelled parent outcome = %q", parent.AuthOutcome)
			}

			if replay := fixture.postPasswordless(t, frontendPasswordlessCancelPath+"?flow="+ticket, nil); replay.Code !=
				http.StatusConflict {
				t.Fatalf("cancel replay = %d, want %d", replay.Code, http.StatusConflict)
			}

			if login := fixture.post(t, fixture.password); login.Code != http.StatusFound {
				t.Fatalf("password login after cancel = %d, want %d", login.Code, http.StatusFound)
			}
		})
	}
}

// newCanonicalPasswordlessFixture extends the post-login fixture with a client that allows passwordless login, a
// relying party and an account that holds a passkey there.
func newCanonicalPasswordlessFixture(t *testing.T, mutate func(*config.OIDCClient)) canonicalPostLoginFixture {
	t.Helper()

	fixture := newCanonicalPostLoginFixture(t)

	cfg, ok := fixture.handler.deps.Cfg.(*canonicalPostLoginConfig)
	if !ok {
		t.Fatalf("unexpected fixture config %T", fixture.handler.deps.Cfg)
	}

	enabled := true
	client := &cfg.IDP.OIDC.Clients[0]
	client.PasswordlessLogin = &enabled
	client.SupportedMFA = []string{definitions.MFAMethodTOTP, definitions.MFAMethodPasswordless}

	if mutate != nil {
		mutate(client)
	}

	fixture.handler.webAuthnRelyingPartyResolver = func(*gin.Context) mfa.RelyingPartyScope {
		return passwordlessTestRelyingParty
	}
	fixture.handler.canonicalPasskeyIdentityLookup = func(
		_ *gin.Context,
		_ postLoginFlowContext,
		username string,
	) (canonicalPasswordAuthentication, error) {
		return canonicalPasswordAuthentication{
			user: backend.NewUser(username, "Canonical Alice", "identity-42"),
			backendRef: core.RemoteBackendRef{
				Type: "remote", Name: "canonical-remote", Protocol: definitions.ProtoOIDC,
				Authority: "canonical-authority", OpaqueToken: "canonical-target-capability",
			},
			availableMethods: []string{definitions.MFAMethodWebAuthn},
		}, nil
	}

	return fixture
}

// postPasswordlessStart submits form to the passwordless start of the fixture flow.
func (fixture canonicalPostLoginFixture) postPasswordlessStart(
	t *testing.T,
	form url.Values,
) *httptest.ResponseRecorder {
	t.Helper()

	return fixture.postPasswordless(t, frontendPasswordlessLoginPath+"?flow="+fixture.flowID, form)
}

// postPasswordless serves one form post to the passwordless start or cancel route.
func (fixture canonicalPostLoginFixture) postPasswordless(
	t *testing.T,
	target string,
	form url.Values,
) *httptest.ResponseRecorder {
	t.Helper()

	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(fixture.browserCookie)

	writer := httptest.NewRecorder()
	router := gin.New()
	continuation := cookie.CanonicalMiddleware(fixture.runtime, cookie.CanonicalContinuation)
	router.POST(frontendPasswordlessLoginPath, continuation, fixture.handler.PostLoginPasswordless)
	router.POST(frontendPasswordlessCancelPath, continuation, fixture.handler.PostLoginPasswordlessCancel)
	router.ServeHTTP(writer, request)

	return writer
}

// loadPasswordlessStepUp loads the passkey-pending step-up behind ticket.
func (fixture canonicalPostLoginFixture) loadPasswordlessStepUp(
	t *testing.T,
	session *cookie.CanonicalSession,
	ticket string,
) sessionstate.StepUpRecord {
	t.Helper()

	stepUp, err := mfastate.NewAggregate(session.Stores, session.Handle, 0).
		LoadStepUp(context.Background(), sessionstate.Handle(ticket))
	if err != nil || stepUp.Value.AuthOutcome != sessionstate.StepUpOutcomePasskeyPending ||
		string(stepUp.Value.Flow) != fixture.flowID || stepUp.Value.Completed {
		t.Fatalf("passwordless step-up = %#v, err = %v", stepUp, err)
	}

	return stepUp.Value
}

// assertRealPasswordlessStepUp checks that stepUp binds the fixture account and its backend to the passwordless method
// with the remembered lifetime of the client.
func (fixture canonicalPostLoginFixture) assertRealPasswordlessStepUp(t *testing.T, stepUp sessionstate.StepUpRecord) {
	t.Helper()

	if stepUp.Decoy || stepUp.PendingIdentity.Account != fixture.username ||
		stepUp.PendingIdentityReference != "identity-42" || stepUp.PendingBackendAffinity.Name != "canonical-remote" ||
		len(stepUp.SupportedMethods) != 1 || stepUp.SupportedMethods[0] != definitions.MFAMethodPasswordless ||
		stepUp.Scope != "oidc:client-a" ||
		stepUp.RememberTTL != fixture.handler.getRememberMeTTL("client-a", "") {
		t.Fatalf("passwordless step-up = %#v", stepUp)
	}
}

// updateParentFlow changes the protocol flow of the fixture before a test submits to it.
func (fixture canonicalPostLoginFixture) updateParentFlow(t *testing.T, mutate func(*flowdomain.State)) {
	t.Helper()

	session := fixture.openResponseSession(t, httptest.NewRecorder())
	state := fixture.loadParentFlow(t, session)
	mutate(state)

	if err := flowdomain.NewTypedStore(session.Stores, session.Handle, state.Protocol, 10*time.Minute).
		Save(context.Background(), state); err != nil {
		t.Fatalf("update parent flow: %v", err)
	}
}

// getWebAuthnBegin requests the WebAuthn login options of the step-up behind ticket.
func (fixture canonicalPostLoginFixture) getWebAuthnBegin(t *testing.T, ticket string) *httptest.ResponseRecorder {
	t.Helper()

	request := httptest.NewRequest(http.MethodGet, "/login/webauthn/begin?flow="+ticket, nil)
	request.AddCookie(fixture.browserCookie)

	writer := httptest.NewRecorder()
	router := gin.New()
	router.GET(
		"/login/webauthn/begin",
		cookie.CanonicalMiddleware(fixture.runtime, cookie.CanonicalContinuation),
		fixture.handler.LoginWebAuthnBegin,
	)
	router.ServeHTTP(writer, request)

	return writer
}

// loadParentFlow loads the protocol flow of the fixture.
func (fixture canonicalPostLoginFixture) loadParentFlow(
	t *testing.T,
	session *cookie.CanonicalSession,
) *flowdomain.State {
	t.Helper()

	parent, err := flowdomain.NewProtocolAggregate(session.Stores, session.Handle, 0).
		Load(context.Background(), fixture.flowID)
	if err != nil {
		t.Fatalf("load parent flow: %v", err)
	}

	return parent
}

// assertPasswordlessRedirect checks that a passwordless start answers with the security-key page and returns its
// step-up ticket.
func assertPasswordlessRedirect(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()

	ticket := canonicalPostLoginRedirectTicket(t, response)

	target, err := url.Parse(response.Header().Get("Location"))
	if err != nil || target.Path != frontendWebAuthnLoginPath {
		t.Fatalf("passwordless redirect = %q, want %s", response.Header().Get("Location"), frontendWebAuthnLoginPath)
	}

	return ticket
}
