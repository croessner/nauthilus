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
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	domainidp "github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	"github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/middleware/securityheaders"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/testing/redisslot"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
)

const (
	openPageRedirect = "com.example.calendar:/callback"
	openPageScope    = "calendars"
	openPageVerifier = "a-code-verifier-that-has-at-least-forty-three-characters"
	openPageState    = "open-state"
)

// openClientSite is a login server that accepts registrations of the open profile, and one signed-in browser.
type openClientSite struct {
	router  *gin.Engine
	browser *http.Cookie
}

// newOpenClientSite serves registration, login, consent and tokens with the real templates and security headers.
func newOpenClientSite(t *testing.T) *openClientSite {
	t.Helper()
	gin.SetMode(gin.TestMode)

	runtime, browser, _ := seedCanonicalIDPFlowWithClock(t, nil, canonicalLoginClock{now: time.Now()})
	authenticateCanonicalFixture(t, runtime, browser)

	_, handle, _ := redisslot.NewGuardedMiniredis(t, "test:")
	enabled := true
	dependencies := &deps.Deps{
		Cfg: &mockOIDCCfg{
			issuer: "https://auth.example.com", signingKey: secret.New(testpki.RSAPrivateKeyPEM()), dynamicRegistration: true,
			dynamicPolicy: config.OIDCDynamicClientRegistrationConfig{
				Profile: dcr.ProfileOpenClientV1, AllowRefreshTokens: true, AccessTokenLifetime: time.Hour,
				OptionalScopes: []string{openPageScope, definitions.ScopeOfflineAccess},
				SourceHMACKey:  secret.New("0123456789abcdef0123456789abcdef"),
			},
		},
		Env: config.NewTestEnvironmentConfig(), LangManager: &mockLangManager{},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Redis: rediscli.NewTestClient(handle),
	}
	util.SetDefaultEnvironment(dependencies.Env)

	handler := NewOIDCHandler(dependencies, domainidp.NewNauthilusIDP(dependencies), nil)
	handler.canonicalAuthorizeUserLoader = func(
		_ *gin.Context, _ *cookie.CanonicalSession, identity cookie.SessionIdentity, _ *config.OIDCClient, _ []string,
	) (*backend.User, error) {
		return &backend.User{ID: identity.Reference, Name: identity.Account, DisplayName: identity.DisplayName}, nil
	}

	headers := securityheaders.New(securityheaders.MiddlewareConfig{Config: &config.FileSettings{
		Server: &config.ServerSection{Frontend: config.Frontend{SecurityHeaders: config.FrontendSecurityHeaders{
			Enabled:               &enabled,
			ContentSecurityPolicy: config.NewContentSecurityPolicyValueFromString("form-action 'self'"),
		}}},
	}}).Handler()

	pages := template.Must(template.New("frame").Parse(`{{ define "idp_header.html" }}{{ end }}{{ define "idp_footer.html" }}{{ end }}`))
	template.Must(pages.New("idp_consent.html").Parse(loadStaticTemplate(t, "idp_consent.html")))

	router := gin.New()
	router.SetHTMLTemplate(pages)
	router.POST(oidcRegistrationEndpointPath, handler.RegisterDynamicClient)
	router.POST(oidcEndpointPathToken, handler.Token)
	router.GET("/oidc/authorize", cookie.CanonicalMiddleware(runtime, cookie.CanonicalProtocolEntry), handler.AuthorizeCanonical)
	router.GET("/oidc/consent", headers, cookie.CanonicalMiddleware(runtime, cookie.CanonicalContinuation), handler.ConsentGETCanonical)
	router.POST("/oidc/consent", headers, cookie.CanonicalMiddleware(runtime, cookie.CanonicalContinuation), handler.ConsentPOSTCanonical)

	return &openClientSite{router: router, browser: browser}
}

// send makes one request of the browser or the program.
func (s *openClientSite) send(method string, target string, contentType string, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.Header.Set("Content-Type", contentType)
	request.AddCookie(s.browser)

	recorder := httptest.NewRecorder()
	s.router.ServeHTTP(recorder, request)

	return recorder
}

// answer makes one request that must give a JSON object with the status.
func (s *openClientSite) answer(t *testing.T, status int, target string, contentType string, body string) map[string]any {
	t.Helper()

	recorder := s.send(http.MethodPost, target, contentType, body)

	var object map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &object); err != nil || recorder.Code != status {
		t.Fatalf("%s = %d %s, want %d", target, recorder.Code, recorder.Body.String(), status)
	}

	return object
}

// token sends one token request with form values.
func (s *openClientSite) token(t *testing.T, status int, values url.Values) map[string]any {
	t.Helper()

	return s.answer(t, status, oidcEndpointPathToken, "application/x-www-form-urlencoded", values.Encode())
}

// register registers a program whose name tries to leave the text of the page.
func (s *openClientSite) register(t *testing.T) string {
	t.Helper()

	metadata := s.answer(t, http.StatusCreated, oidcRegistrationEndpointPath, "application/json", `{
		"client_name":"<b>Calendar</b>","client_uri":"https://example.com/?a=1&b=2","policy_uri":"https://example.com/privacy",
		"logo_uri":"https://example.com/logo.png","redirect_uris":["`+openPageRedirect+`"],"token_endpoint_auth_method":"none",
		"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":"calendars unknown"}`)

	if metadata[oidcParamScope] != openPageScope+" offline_access" || metadata["client_uri"] == nil || metadata["client_secret"] != nil {
		t.Fatalf("registration = %v", metadata)
	}

	clientID, _ := metadata[oidcParamClientID].(string)

	return clientID
}

// authorize returns the address the browser is sent to for an authorization request.
func (s *openClientSite) authorize(t *testing.T, clientID string, change func(url.Values)) *url.URL {
	t.Helper()

	digest := sha256.Sum256([]byte(openPageVerifier))
	query := url.Values{
		oidcParamClientID: {clientID}, oidcParamRedirectURI: {openPageRedirect}, oidcParamScope: {openPageScope},
		oidcParamState: {openPageState}, oidcParamResponseType: {oidcResponseTypeCode}, oidcParamCodeChallengeMethod: {"S256"},
		oidcParamCodeChallenge: {base64.RawURLEncoding.EncodeToString(digest[:])},
	}

	if change != nil {
		change(query)
	}

	recorder := s.send(http.MethodGet, "/oidc/authorize?"+query.Encode(), "", "")

	location, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil || recorder.Code != http.StatusFound {
		t.Fatalf("authorize = %d %s", recorder.Code, recorder.Body.String())
	}

	return location
}

func TestOpenClientSignsInThroughItsPrivateScheme(t *testing.T) {
	site := newOpenClientSite(t)
	clientID := site.register(t)
	consent := site.authorize(t, clientID, nil)
	page := site.send(http.MethodGet, consent.String(), "", "")

	if got := page.Header().Get("Content-Security-Policy"); got != "form-action 'self' com.example.calendar:" {
		t.Fatalf("Content-Security-Policy = %q", got)
	}

	assertUnverifiedClientPage(t, page)

	query := consent.Query()
	decision := site.send(http.MethodPost, "/oidc/consent", "application/x-www-form-urlencoded", url.Values{
		flow.FlowTicketParameter: {query.Get(flow.FlowTicketParameter)}, "consent_challenge": {query.Get("consent_challenge")},
		"submit": {oidcConsentDecisionAllow},
	}.Encode())

	target, err := url.Parse(decision.Header().Get("Location"))
	if err != nil || target.Scheme != "com.example.calendar" || target.Query().Get(oidcParamState) != openPageState {
		t.Fatalf("consent = %d %q", decision.Code, decision.Header().Get("Location"))
	}

	tokens := site.token(t, http.StatusOK, url.Values{
		"grant_type": {"authorization_code"}, oidcParamCode: {target.Query().Get(oidcParamCode)}, oidcParamClientID: {clientID},
		oidcParamRedirectURI: {openPageRedirect}, "code_verifier": {openPageVerifier},
	})
	refresh := assertOpenClientTokens(t, tokens)

	renewal := url.Values{"grant_type": {oidcGrantTypeRefreshToken}, oidcParamRefreshToken: {refresh}, oidcParamClientID: {clientID}}
	first := assertOpenClientTokens(t, site.token(t, http.StatusOK, renewal))

	// The same request again is what a program sends that never got the first answer.
	if again := assertOpenClientTokens(t, site.token(t, http.StatusOK, renewal)); again != first || first == refresh {
		t.Fatal("a repeated renewal must get the same new refresh token")
	}
}

// assertUnverifiedClientPage checks that the page shows the statements of the program as text and as such.
func assertUnverifiedClientPage(t *testing.T, page *httptest.ResponseRecorder) {
	t.Helper()

	body := page.Body.String()

	if page.Code != http.StatusOK || !strings.Contains(body, "&lt;b&gt;Calendar&lt;/b&gt;") || strings.Contains(body, "<b>Calendar") {
		t.Fatalf("consent page = %d %s", page.Code, body)
	}

	if !strings.Contains(html.UnescapeString(body), unverifiedClientNote) || strings.Contains(body, "logo.png") {
		t.Fatalf("consent page = %s", body)
	}

	links := regexp.MustCompile(`href="([^"]*)" rel="noopener noreferrer nofollow"`).FindAllStringSubmatch(body, -1)
	if len(links) != 2 || links[0][1] != "https://example.com/?a=1&amp;b=2" || links[1][1] != "https://example.com/privacy" {
		t.Fatalf("links = %v", links)
	}
}

// assertOpenClientTokens checks a token answer and returns its refresh token.
func assertOpenClientTokens(t *testing.T, tokens map[string]any) string {
	t.Helper()

	refresh, _ := tokens[oidcParamRefreshToken].(string)
	if refresh == "" || tokens["access_token"] == "" || tokens["id_token"] != nil || tokens["expires_in"] != float64(3600) ||
		tokens["token_type"] != "Bearer" || tokens[oidcParamScope] != openPageScope+" offline_access" {
		t.Fatalf("tokens = %v", tokens)
	}

	return refresh
}

func TestOpenClientMustSendCompleteAuthorizationRequests(t *testing.T) {
	site := newOpenClientSite(t)
	clientID := site.register(t)

	for _, name := range []string{oidcParamScope, oidcParamState, oidcParamCodeChallenge} {
		target := site.authorize(t, clientID, func(query url.Values) { query.Del(name) })
		if target.Scheme != "com.example.calendar" || target.Query().Get("error") != oidcErrorInvalidRequest {
			t.Errorf("without %s: %s", name, target)
		}
	}
}

func TestUnknownOpenClientGetsBadRequest(t *testing.T) {
	site := newOpenClientSite(t)
	values := url.Values{
		"grant_type": {oidcGrantTypeRefreshToken}, oidcParamRefreshToken: {"x"}, oidcParamClientID: {dcr.ClientIDPrefix + strings.Repeat("A", 43)},
	}

	if answer := site.token(t, http.StatusBadRequest, values); answer["error"] != oidcErrorInvalidClient {
		t.Fatalf("answer = %v", answer)
	}

	values.Set(oidcParamClientID, "portal")

	if answer := site.token(t, http.StatusUnauthorized, values); answer["error"] != oidcErrorInvalidClient {
		t.Fatalf("answer = %v", answer)
	}
}
