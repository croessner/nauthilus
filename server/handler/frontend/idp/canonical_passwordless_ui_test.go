// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestLoginPageOffersAnAllowedPasswordlessLogin pins that the login form, first rendered or after a failed password,
// offers the security-key login when the flow allows it; TestCanonicalPasswordlessLoginRefusesFlowsThatDoNotAllowIt
// pins its absence.
func TestLoginPageOffersAnAllowedPasswordlessLogin(t *testing.T) {
	fixture := newCanonicalPasswordlessFixture(t, nil)
	parent := fixture.loadParentFlow(t, fixture.openResponseSession(t, httptest.NewRecorder()))

	for _, want := range []string{
		"PasswordlessLoginEndpoint=" + frontendPasswordlessLoginPath + ";",
		"PasswordlessLoginLabel=" + passwordlessLoginLabel + ";",
	} {
		if login := fixture.getLoginPage(t); !strings.Contains(login, want) {
			t.Fatalf("login page %q misses %q", login, want)
		}
	}

	failureKeys := renderedLoginPageKeys(t, func(ctx *gin.Context) {
		fixture.handler.renderDetailedPostLoginFailure(
			ctx, fixture.handler.readPostLoginFlowContext(ctx, parent), errors.New("invalid login"),
		)
	})
	if !slices.Contains(failureKeys, "PasswordlessLoginEndpoint") {
		t.Fatalf("failed-login page keys %v miss the passwordless login", failureKeys)
	}
}

// TestPasswordlessVerifyPageOffersThePasswordForRealAndDecoyLogins pins the security-key page of a passwordless
// login: the same wording and the same way back to the password form for real accounts and decoys.
func TestPasswordlessVerifyPageOffersThePasswordForRealAndDecoyLogins(t *testing.T) {
	pages := map[bool]string{}

	for _, decoy := range []bool{false, true} {
		fixture := newCanonicalPasswordlessFixture(t, nil)
		if decoy {
			fixture.handler.canonicalPasskeyIdentityLookup = unknownPasskeyAccount
		}

		ticket := assertPasswordlessRedirect(
			t, fixture.postPasswordlessStart(t, url.Values{"username": {fixture.username}}),
		)

		page := fixture.serveCanonical(
			httptest.NewRequest(http.MethodGet, "/login/webauthn?flow="+ticket, nil), "/login/webauthn",
			fixture.handler.LoginWebAuthn,
		)
		body := page.Body.String()

		for _, want := range []string{
			"Title=" + passwordlessLoginLabel + ";",
			"WebAuthnVerifyMessage=Confirm with your security key and its PIN;",
			"PasswordlessCancelEndpoint=" + frontendPasswordlessCancelPath + ";",
			"PasswordlessCancelLabel=Use password instead;",
			"FlowTicket=" + ticket + ";",
		} {
			if page.Code != http.StatusOK || !strings.Contains(body, want) {
				t.Fatalf("decoy=%t verify page = %d %q, want %q", decoy, page.Code, body, want)
			}
		}

		pages[decoy] = withoutRequestValues(body, ticket, fixture.flowID)
	}

	if pages[false] != pages[true] {
		t.Fatalf("verify page data differs: real %q, decoy %q", pages[false], pages[true])
	}
}

// TestPasswordlessTemplatesRenderTheirControls pins the passwordless button of the login form and the password
// fallback form of the security-key page, and that both stay away without their endpoints.
func TestPasswordlessTemplatesRenderTheirControls(t *testing.T) {
	login := renderIDPTemplateData(t, "idp_login.html", map[string]any{
		"PasswordlessLoginEndpoint": "/login/passwordless", "PasswordlessLoginLabel": "Sign in with a security key",
	})
	for _, want := range []string{
		`data-passwordless-login`, `formaction="/login/passwordless"`, `formnovalidate`,
		`data-action="passwordless-login"`, `autocomplete="username"`, `autocomplete="current-password"`,
	} {
		if !strings.Contains(login, want) {
			t.Fatalf("login template misses %q:\n%s", want, login)
		}
	}

	verify := renderIDPTemplateData(t, "idp_webauthn_verify.html", map[string]any{
		"PasswordlessCancelEndpoint": "/login/passwordless/cancel", "PasswordlessCancelLabel": "Use password instead",
		"FlowTicket": "step-up-ticket", "CSRFToken": "csrf", "BackURL": "/back", "Back": "Back",
	})
	for _, want := range []string{
		`action="/login/passwordless/cancel"`, `name="csrf_token" type="hidden" value="csrf"`,
		`name="flow" type="hidden" value="step-up-ticket"`, `Use password instead`,
	} {
		if !strings.Contains(verify, want) || strings.Contains(verify, `href="/back"`) {
			t.Fatalf("verify template misses %q or keeps the back link:\n%s", want, verify)
		}
	}

	if plain := renderIDPTemplateData(t, "idp_login.html", nil); strings.Contains(plain, "data-passwordless-login") {
		t.Fatal("login template offers the passwordless login without an endpoint")
	}

	if plain := renderIDPTemplateData(t, "idp_webauthn_verify.html", map[string]any{"BackURL": "/back"}); !strings.Contains(
		plain, `href="/back"`,
	) || strings.Contains(plain, "passwordless/cancel") {
		t.Fatal("verify template without a passwordless login lost its back link")
	}
}

// renderIDPTemplateData renders one static IdP template with data.
func renderIDPTemplateData(t *testing.T, name string, data map[string]any) string {
	t.Helper()

	var buffer bytes.Buffer
	if err := loadIDPChromeTemplate(t, name).Execute(&buffer, data); err != nil {
		t.Fatalf("render %s: %v", name, err)
	}

	return buffer.String()
}

// withoutRequestValues masks the values of a key=value page dump that differ per request: the tickets and the CSRF
// token.
func withoutRequestValues(page string, ticket string, flowID string) string {
	entries := strings.Split(strings.NewReplacer(ticket, "TICKET", flowID, "FLOW").Replace(page), ";")

	for index, entry := range entries {
		if key, _, _ := strings.Cut(entry, "="); key == "CSRFToken" {
			entries[index] = key + "=TOKEN"
		}
	}

	return strings.Join(entries, ";")
}

// getLoginPage renders the login page of the fixture flow as its template data.
func (fixture canonicalPostLoginFixture) getLoginPage(t *testing.T) string {
	t.Helper()

	response := fixture.serveCanonical(
		httptest.NewRequest(http.MethodGet, frontendLoginPath+"?flow="+fixture.flowID, nil),
		frontendLoginPath, fixture.handler.Login,
	)
	if response.Code != http.StatusOK {
		t.Fatalf("login page = %d %q", response.Code, response.Body.String())
	}

	return response.Body.String()
}
