// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/middleware/limit"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// passwordlessTestCeremony is a well-formed ceremony handle; the injected verifier ignores it.
var passwordlessTestCeremony = strings.Repeat("C", 43)

// TestCanonicalPasswordlessFinishAuthenticatesWithPasswordlessAssurance pins that a verified security key completes
// the primary login with the passwordless proof and returns the browser to the flow's login page.
func TestCanonicalPasswordlessFinishAuthenticatesWithPasswordlessAssurance(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)
	fixture.injectPasswordlessVerifier(t, nil)
	ticket := assertPasswordlessRedirect(t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}))

	response := fixture.postWebAuthnFinish(t, ticket)
	if response.Code != http.StatusOK || decodeFinishRedirect(t, response) !=
		flowdomain.AppendTicket(frontendLoginPath, fixture.flowID) {
		t.Fatalf("finish = %d %q", response.Code, response.Body.String())
	}

	session := fixture.openResponseSession(t, response)
	identity, authenticated := session.Identity()
	assurance := session.Anchor.Value.Assurance

	if !authenticated || identity.Reference != "identity-42" || assurance.Method != definitions.MFAMethodPasswordless ||
		assurance.Level != 4 || assurance.Scope != "oidc:client-a" {
		t.Fatalf("session identity = %#v authenticated = %t assurance = %#v", identity, authenticated, assurance)
	}

	if parent := fixture.loadParentFlow(t, session); parent.AuthOutcome == flowdomain.AuthOutcomePasskeyPending {
		t.Fatalf("parent still waits for the passwordless login: %#v", parent)
	}
}

// TestCanonicalPasswordlessSessionNeedsTheSelfServiceStepUp pins that the passwordless proof of a login is scoped to
// its client, so a passwordless session still needs the self-service step-up before an MFA change.
func TestCanonicalPasswordlessSessionNeedsTheSelfServiceStepUp(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)
	fixture.injectPasswordlessVerifier(t, nil)
	ticket := assertPasswordlessRedirect(t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}))

	login := fixture.postWebAuthnFinish(t, ticket)
	if login.Code != http.StatusOK {
		t.Fatalf("passwordless finish = %d %q", login.Code, login.Body.String())
	}

	mutation := serveCanonicalSelfServiceMutation(t, fixture.runtime, fixture.responseCookie(login), &FrontendHandler{})
	if location := mutation.Header().Get("Location"); mutation.Code != http.StatusSeeOther ||
		!strings.HasPrefix(location, frontendMFASelectPath+"?") {
		t.Fatalf("MFA change after a passwordless login = %d to %q, want the self-service step-up", mutation.Code, location)
	}
}

// TestCanonicalPasswordlessFinishCapsRejectedKeys pins that real and decoy logins answer rejected keys alike and that
// the last tolerated rejection returns the browser to the password form.
func TestCanonicalPasswordlessFinishCapsRejectedKeys(t *testing.T) {
	bodies := map[bool][]string{}

	for _, decoy := range []bool{false, true} {
		fixture := newCanonicalPasswordlessFixture(t, nil)
		fixture.injectPasswordlessVerifier(t, core.ErrWebAuthnAssertionRejected)

		if decoy {
			fixture.handler.canonicalPasskeyIdentityLookup = unknownPasskeyAccount
		}

		ticket := assertPasswordlessRedirect(
			t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}),
		)

		for attempt := 1; attempt < passwordlessFailureLimit; attempt++ {
			response := fixture.postWebAuthnFinish(t, ticket)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("decoy=%t attempt %d = %d, want %d", decoy, attempt, response.Code, http.StatusBadRequest)
			}

			bodies[decoy] = append(bodies[decoy], response.Body.String())
		}

		last := fixture.postWebAuthnFinish(t, ticket)
		if last.Code != http.StatusUnauthorized ||
			decodeFinishRedirect(t, last) != flowdomain.AppendTicket(frontendLoginPath, fixture.flowID) {
			t.Fatalf("decoy=%t last rejection = %d %q", decoy, last.Code, last.Body.String())
		}

		session := fixture.openResponseSession(t, last)
		if parent := fixture.loadParentFlow(t, session); parent.AuthOutcome != flowdomain.AuthOutcomeUnknown {
			t.Fatalf("decoy=%t parent outcome after the cap = %q", decoy, parent.AuthOutcome)
		}

		if replay := fixture.postWebAuthnFinish(t, ticket); replay.Code != http.StatusConflict {
			t.Fatalf("decoy=%t finish after the cap = %d, want %d", decoy, replay.Code, http.StatusConflict)
		}
	}

	if strings.Join(bodies[false], "|") != strings.Join(bodies[true], "|") {
		t.Fatalf("rejection bodies differ: real %q, decoy %q", bodies[false], bodies[true])
	}
}

// TestCanonicalPasswordlessFinishNeverCompletesADecoy pins that a decoy fails even when its key verified.
func TestCanonicalPasswordlessFinishNeverCompletesADecoy(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)
	fixture.handler.canonicalPasskeyIdentityLookup = unknownPasskeyAccount
	fixture.injectPasswordlessVerifier(t, nil)
	ticket := assertPasswordlessRedirect(t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}))

	response := fixture.postWebAuthnFinish(t, ticket)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("verified decoy finish = %d, want %d", response.Code, http.StatusBadRequest)
	}

	if _, authenticated := fixture.openResponseSession(t, response).Identity(); authenticated {
		t.Fatal("a decoy authenticated the session")
	}
}

// TestCanonicalPasswordlessBeginSpendsTheCeremonyBudget pins that every passwordless ceremony, real or decoy, spends
// the per-IP ceremony budget, while the ceremonies of a password login do not.
func TestCanonicalPasswordlessBeginSpendsTheCeremonyBudget(t *testing.T) {
	for _, decoy := range []bool{false, true} {
		fixture := newCanonicalPasswordlessFixture(t, nil)
		fixture.handler.passwordlessCeremonyLimiter = limit.NewIPRateLimiter(limit.Rate(0.0001), 2)
		fixture.handler.canonicalWebAuthnBegin = func(
			*gin.Context,
			canonicalMFASelectionState,
		) (any, sessionstate.Handle, error) {
			return map[string]string{}, sessionstate.Handle(passwordlessTestCeremony), nil
		}

		if decoy {
			fixture.handler.canonicalPasskeyIdentityLookup = unknownPasskeyAccount
		}

		ticket := assertPasswordlessRedirect(
			t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}),
		)

		for attempt, want := range []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests} {
			if response := fixture.getWebAuthnBegin(t, ticket); response.Code != want {
				t.Fatalf("decoy=%t begin %d = %d, want %d", decoy, attempt, response.Code, want)
			}
		}
	}
}

// TestPasskeyFillersPadRealAndDecoyListsAlike pins the allow-list shape: at least three entries ordered by ID, stable
// fillers per relying party and case-insensitive account, real credentials kept and decoys built from fillers only.
func TestPasskeyFillersPadRealAndDecoyListsAlike(t *testing.T) {
	session := newCanonicalPostLoginFixture(t).openResponseSession(t, httptest.NewRecorder())
	fillers := newPasskeyFillers(session, passwordlessTestRelyingParty, "Alice")
	realCredential := protocol.CredentialDescriptor{
		Type: protocol.PublicKeyCredentialType, CredentialID: bytes.Repeat([]byte{7}, 64),
		Transport: []protocol.AuthenticatorTransport{protocol.USB},
	}

	padded := fillers.pad([]protocol.CredentialDescriptor{realCredential})
	decoy := newPasskeyFillers(session, passwordlessTestRelyingParty, "bob").decoyUser(
		cookie.SessionIdentity{Account: "bob", DisplayName: "bob", Reference: "decoy-subject"},
	)

	decoyAllowed := make([]protocol.CredentialDescriptor, 0, len(decoy.Credentials))
	for _, credential := range decoy.Credentials {
		decoyAllowed = append(decoyAllowed, credential.Descriptor())
	}

	for name, list := range map[string][]protocol.CredentialDescriptor{"real": padded, "decoy": fillers.pad(decoyAllowed)} {
		if len(list) != passkeyAllowListMinimum || !sortedByCredentialID(list) {
			t.Fatalf("%s allow list = %#v, want %d entries ordered by ID", name, list, passkeyAllowListMinimum)
		}
	}

	if !containsCredential(padded, realCredential.CredentialID) {
		t.Fatal("padding dropped the real credential")
	}

	again := newPasskeyFillers(session, passwordlessTestRelyingParty, "ALICE").pad([]protocol.CredentialDescriptor{realCredential})
	other := newPasskeyFillers(session, mfa.RelyingPartyScope("other.example.test"), "alice").descriptors(2)

	if !equalDescriptors(padded, again) || containsCredential(padded, other[0].CredentialID) {
		t.Fatal("fillers are not stable per relying party and case-insensitive account")
	}

	for _, transports := range passkeyFillerTransports {
		if !slices.IsSorted(transports) {
			t.Fatalf("filler transports %v are not in the lexical order of stored credentials", transports)
		}
	}

	long := fillers.descriptors(4)
	if len(fillers.pad(long)) != len(long) {
		t.Fatal("padding changed the length of a long allow list")
	}
}

// TestPasskeyFillersAnnounceTheRealTransports pins that the fillers of a real allow list announce the transports of
// the real credential, so that the list has one transport combination like a decoy's, whatever the account.
func TestPasskeyFillersAnnounceTheRealTransports(t *testing.T) {
	session := newCanonicalPostLoginFixture(t).openResponseSession(t, httptest.NewRecorder())

	for _, transports := range append(slices.Clone(passkeyFillerTransports), nil) {
		for _, account := range []string{"alice", "bob", "carol", "dave", "erin", "frank"} {
			realCredential := protocol.CredentialDescriptor{
				Type: protocol.PublicKeyCredentialType, CredentialID: bytes.Repeat([]byte{7}, 32), Transport: transports,
			}

			padded := newPasskeyFillers(session, passwordlessTestRelyingParty, account).pad(
				[]protocol.CredentialDescriptor{realCredential},
			)

			for _, entry := range padded {
				if !slices.Equal(entry.Transport, transports) {
					t.Fatalf("allow list of %s with transports %v holds an entry with %v", account, transports, entry.Transport)
				}
			}
		}
	}
}

// unknownPasskeyAccount answers every passwordless lookup like an unknown account.
func unknownPasskeyAccount(*gin.Context, postLoginFlowContext, string) (canonicalPasswordAuthentication, error) {
	return canonicalPasswordAuthentication{}, idp.ErrPasskeyIdentityUnavailable
}

// injectPasswordlessVerifier replaces the security-key verification of the fixture with one that returns err and
// checks that only user-verified passwordless ceremonies reach it.
func (fixture canonicalPostLoginFixture) injectPasswordlessVerifier(t *testing.T, err error) {
	t.Helper()

	fixture.handler.canonicalWebAuthnFinish = func(
		_ *gin.Context,
		selection canonicalMFASelectionState,
		_ sessionstate.Handle,
	) (*backend.User, error) {
		if !selection.passkeyPending || !selection.availability.webAuthnUserVerification {
			t.Fatalf("passwordless selection = %#v", selection.availability)
		}

		return nil, err
	}
}

// postWebAuthnFinish posts one assertion to the WebAuthn finish of the step-up behind ticket.
func (fixture canonicalPostLoginFixture) postWebAuthnFinish(t *testing.T, ticket string) *httptest.ResponseRecorder {
	t.Helper()

	request := httptest.NewRequest(
		http.MethodPost, "/login/webauthn/finish?flow="+ticket+"&ceremony="+passwordlessTestCeremony,
		strings.NewReader(`{}`),
	)
	request.Header.Set("Content-Type", "application/json")

	return fixture.serveCanonical(request, "/login/webauthn/finish", fixture.handler.PostLoginWebAuthnFinish)
}

// getWebAuthnBegin requests the WebAuthn login options of the step-up behind ticket.
func (fixture canonicalPostLoginFixture) getWebAuthnBegin(t *testing.T, ticket string) *httptest.ResponseRecorder {
	t.Helper()

	return fixture.serveCanonical(
		httptest.NewRequest(http.MethodGet, "/login/webauthn/begin?flow="+ticket, nil),
		"/login/webauthn/begin", fixture.handler.LoginWebAuthnBegin,
	)
}

// serveCanonical serves one request of the fixture browser on route through the continuation middleware. Pages
// render as their template data, one key=value pair per entry.
func (fixture canonicalPostLoginFixture) serveCanonical(
	request *http.Request,
	route string,
	handler gin.HandlerFunc,
) *httptest.ResponseRecorder {
	request.AddCookie(fixture.browserCookie)

	pages := template.New("pages")
	for _, name := range []string{"idp_login.html", "idp_webauthn_verify.html"} {
		template.Must(pages.New(name).Parse(`{{ range $key, $value := . }}{{ $key }}={{ $value }};{{ end }}`))
	}

	writer := httptest.NewRecorder()
	router := gin.New()
	router.SetHTMLTemplate(pages)
	router.Handle(
		request.Method, route, cookie.CanonicalMiddleware(fixture.runtime, cookie.CanonicalContinuation), handler,
	)
	router.ServeHTTP(writer, request)

	return writer
}

// decodeFinishRedirect returns the redirect of a WebAuthn finish answer.
func decodeFinishRedirect(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()

	var answer webAuthnFinishResponse
	if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
		t.Fatalf("decode finish answer %q: %v", response.Body.String(), err)
	}

	return answer.Redirect
}

// sortedByCredentialID reports whether list is ordered by credential ID.
func sortedByCredentialID(list []protocol.CredentialDescriptor) bool {
	for index := 1; index < len(list); index++ {
		if bytes.Compare(list[index-1].CredentialID, list[index].CredentialID) > 0 {
			return false
		}
	}

	return true
}

// containsCredential reports whether list names id.
func containsCredential(list []protocol.CredentialDescriptor, id []byte) bool {
	for _, descriptor := range list {
		if bytes.Equal(descriptor.CredentialID, id) {
			return true
		}
	}

	return false
}

// equalDescriptors compares the IDs and transports of two allow lists.
func equalDescriptors(left, right []protocol.CredentialDescriptor) bool {
	if len(left) != len(right) {
		return false
	}

	for index := range left {
		if !bytes.Equal(left[index].CredentialID, right[index].CredentialID) ||
			!slices.Equal(left[index].Transport, right[index].Transport) {
			return false
		}
	}

	return true
}

// TestCanonicalPasswordlessFinishCountsARejectedKeyOnceAsPasswordless pins that one rejected key of a passwordless
// login counts one failure with the passwordless method and none with webauthn.
func TestCanonicalPasswordlessFinishCountsARejectedKeyOnceAsPasswordless(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)
	fixture.injectPasswordlessVerifier(t, fmt.Errorf("%w: WebAuthn sign count rollback detected", core.ErrWebAuthnAssertionRejected))
	ticket := assertPasswordlessRedirect(t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}))

	assertMFALoginFailureCountedOnce(t, definitions.MFAMethodPasswordless, func() {
		if response := fixture.postWebAuthnFinish(t, ticket); response.Code != http.StatusBadRequest {
			t.Fatalf("rejected passwordless finish = %d, want %d", response.Code, http.StatusBadRequest)
		}
	})
}

// TestCanonicalPasswordlessFinishCountsAMissingCeremonyOnceAsPasswordless pins that a finish whose ceremony is gone
// answers a temporary error and counts one passwordless failure through the real verification path.
func TestCanonicalPasswordlessFinishCountsAMissingCeremonyOnceAsPasswordless(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)
	ticket := assertPasswordlessRedirect(t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}))

	assertMFALoginFailureCountedOnce(t, definitions.MFAMethodPasswordless, func() {
		if response := fixture.postWebAuthnFinish(t, ticket); response.Code != http.StatusServiceUnavailable {
			t.Fatalf("finish without ceremony = %d %q, want %d",
				response.Code, response.Body.String(), http.StatusServiceUnavailable)
		}
	})
}

// assertMFALoginFailureCountedOnce runs request and fails unless it counted exactly one failed login with method and
// none with the other WebAuthn method. Callers must not run in parallel, since the counters are process-wide.
func assertMFALoginFailureCountedOnce(t *testing.T, method string, request func()) {
	t.Helper()

	other := definitions.MFAMethodWebAuthn
	if method == definitions.MFAMethodWebAuthn {
		other = definitions.MFAMethodPasswordless
	}

	operations := stats.GetMetrics().GetIdpMfaOperationsTotal()
	count := func(label string) float64 {
		return testutil.ToFloat64(operations.WithLabelValues("login", label, canonicalMFAStatusFail))
	}
	before, otherBefore := count(method), count(other)

	request()

	if got := count(method) - before; got != 1 {
		t.Fatalf("%s failures counted = %v, want 1", method, got)
	}

	if got := count(other) - otherBefore; got != 0 {
		t.Fatalf("%s failures counted for a %s login = %v, want 0", other, method, got)
	}
}

// TestCanonicalPasswordlessFinishHidesBackendFailures pins that a credential write the backend refused after a valid
// key answers a generic temporary error without the backend text.
func TestCanonicalPasswordlessFinishHidesBackendFailures(t *testing.T) {
	const backendDetail = "ldap: Result Code 50 insufficientAccessRights cn=admin,dc=example,dc=test"

	fixture := newCanonicalPasswordlessFixture(t, nil)
	fixture.injectPasswordlessVerifier(t, fmt.Errorf("%w: %s", core.ErrWebAuthnStateUnavailable, backendDetail))
	ticket := assertPasswordlessRedirect(t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}))

	response := fixture.postWebAuthnFinish(t, ticket)
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "ldap") {
		t.Fatalf("backend failure answer = %d %q, want a bare %d", response.Code, response.Body.String(), http.StatusServiceUnavailable)
	}
}
