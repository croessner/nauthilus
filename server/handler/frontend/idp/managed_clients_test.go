// Copyright (C) 2025 Christian Rößner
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
	"crypto/rand"
	"crypto/rsa"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	domainidp "github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/idp/clientauth"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
)

const managedReaderClientID = "managed-app"

// managedReaderFixture is a set of handler dependencies whose tenant has the file client "portal" and the
// managed client "managed-app", a public native client with a loopback redirect.
type managedReaderFixture struct {
	deps    *deps.Deps
	service *managedclient.Service
	store   *managedclienttest.Store
}

// newManagedReaderFixture builds the dependencies over a store in memory.
func newManagedReaderFixture(t *testing.T) *managedReaderFixture {
	t.Helper()

	return newManagedReaderFixtureAt(t, nil)
}

// newManagedReaderFixtureAt builds the fixture with a clock for the managed clients and further clients of the
// file. The provider signs tokens, so that a test can issue one and present it.
func newManagedReaderFixtureAt(t *testing.T, clock *managedclienttest.Clock, fileClients ...config.OIDCClient) *managedReaderFixture {
	t.Helper()

	enabled := true
	configured := &config.FileSettings{
		Server: &config.ServerSection{Frontend: config.Frontend{SecurityHeaders: config.FrontendSecurityHeaders{
			Enabled:               &enabled,
			ContentSecurityPolicy: config.NewContentSecurityPolicyValueFromString("form-action 'self'"),
		}}},
		IDP: managedclienttest.Identity(append([]config.OIDCClient{{ClientID: "portal", Name: "Portal"}}, fileClients...)...),
	}
	configured.IDP.OIDC.SigningKeys = []config.OIDCKey{{ID: "default", Key: secret.New(testpki.RSAPrivateKeyPEM()), Active: true}}
	service, store := managedclienttest.Start(t, configured, clock)

	native := managedclienttest.Confidential()
	native.Resource.Name = "Native application"
	native.Resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
	native.Resource.RedirectURIs = []string{"http://127.0.0.1:53000/callback"}
	native.Resource.PostLogoutRedirectURIs = []string{"https://app.example.test/bye"}

	managedclienttest.Create(t, service, store, config.DefaultTenantName, managedReaderClientID, native)

	handlerDeps := &deps.Deps{Cfg: configured, ManagedClients: service}
	handlerDeps.BindFileViews()

	return &managedReaderFixture{deps: handlerDeps, service: service, store: store}
}

// remove deletes the managed client of the fixture.
func (f *managedReaderFixture) remove(t *testing.T) {
	t.Helper()
	f.removeClient(t, managedReaderClientID)
}

// removeClient deletes a managed client and waits until the copy shows that.
func (f *managedReaderFixture) removeClient(t *testing.T, clientID string) {
	t.Helper()

	if _, err := f.service.Delete(context.Background(), managedclient.Write{
		Tenant: config.DefaultTenantName, ID: clientID, Revision: managedstore.AnyRevision,
	}); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)
}

// TestManagedClientsShareOneMetricLabel covers the label of request metrics: a file client keeps its
// identifier, every managed client is counted under one value, and a dynamic client under its profile.
func TestManagedClientsShareOneMetricLabel(t *testing.T) {
	gin.SetMode(gin.TestMode)

	f := newManagedReaderFixture(t)
	handler := &OIDCHandler{deps: f.deps, idp: domainidp.NewNauthilusIDP(f.deps)}

	labels := map[string]*config.OIDCClient{
		"portal":                              {ClientID: "portal"},
		definitions.MetricLabelManagedClients: {ClientID: managedReaderClientID},
		"dynamic/" + dcr.ProfileMailClientV1: {
			ClientID: "dcr_abc", Source: config.OIDCClientSourceDCR, DynamicProfile: dcr.ProfileMailClientV1,
		},
		"dynamic/" + dcr.ProfileOpenClientV1: {
			ClientID: "dcr_def", Source: config.OIDCClientSourceDCR, DynamicProfile: dcr.ProfileOpenClientV1,
		},
	}
	for want, client := range labels {
		if got := handler.metricClientID(client); got != want {
			t.Errorf("metric label of %s = %q, want %q", client.ClientID, got, want)
		}
	}

	if got := (&OIDCHandler{deps: &deps.Deps{Cfg: f.deps.Cfg}}).metricClientID(&config.OIDCClient{ClientID: "unknown"}); got != "unknown" {
		t.Errorf("without managed clients an identifier keeps its label, got %q", got)
	}
}

// TestReadersSeeManagedClients covers the readers that knew file clients only: the name a page shows, the
// client of a logout, and the form-action sources of the content security policy.
func TestReadersSeeManagedClients(t *testing.T) {
	gin.SetMode(gin.TestMode)

	f := newManagedReaderFixture(t)
	handler := &OIDCHandler{deps: f.deps, idp: domainidp.NewNauthilusIDP(f.deps)}

	policy := func() string {
		engine := gin.New()
		engine.GET("/", securityHeadersMiddleware(f.deps), func(ctx *gin.Context) { ctx.Status(http.StatusNoContent) })

		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

		return recorder.Header().Get("Content-Security-Policy")
	}

	name := func(clientID string) string {
		return resolveIDPClientName(basePageSessionData{
			flowType: definitions.ProtoOIDC, oidcClientID: clientID, operatorClient: f.deps.FindOperatorClient,
		})
	}

	if name(managedReaderClientID) != "Native application" || name("portal") != "Portal" || name("dcr_abc") != "" {
		t.Fatalf("names = %q, %q, %q", name(managedReaderClientID), name("portal"), name("dcr_abc"))
	}

	claims := map[string]any{definitions.ClaimAuthorizedParty: managedReaderClientID, "iat": float64(time.Now().Unix())}
	if client := handler.oidcLogoutClientFromClaims(claims); client == nil || len(client.PostLogoutRedirectURIs) != 1 {
		t.Fatalf("the logout does not find the managed client: %+v", client)
	}

	// A hint that is older than the client was issued to a deleted client with the same identifier.
	former := map[string]any{definitions.ClaimAuthorizedParty: managedReaderClientID, "iat": float64(time.Now().Add(-time.Hour).Unix())}
	if client := handler.oidcLogoutClientFromClaims(former); client != nil {
		t.Fatal("the hint of a former client selects the client that holds its identifier now")
	}

	if got := policy(); got != "form-action 'self' http://127.0.0.1:*" {
		t.Fatalf("policy with a managed native client = %q", got)
	}

	f.remove(t)

	if got := policy(); got != "form-action 'self'" {
		t.Fatalf("policy after the delete = %q", got)
	}

	if name(managedReaderClientID) != "" || handler.oidcLogoutClientFromClaims(claims) != nil {
		t.Fatal("a deleted client is still named or found by a logout")
	}
}

// TestManagedServiceClientGetsAServiceToken pins the client credentials grant for a managed client an operator
// gave it: the token endpoint issues an access token, and a managed client without the grant gets none.
func TestManagedServiceClientGetsAServiceToken(t *testing.T) {
	gin.SetMode(gin.TestMode)

	f := newManagedReaderFixture(t)
	handler := f.newTokenHandler(t)

	service := managedclienttest.Confidential()
	service.Resource.RedirectURIs = nil
	service.Resource.Scopes = []string{definitions.ScopeConfigRead}
	service.Resource.GrantTypes = []string{definitions.OIDCFlowClientCredentials}

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, "reporting", service)

	issue := func(clientID string) *httptest.ResponseRecorder {
		client, err := handler.idp.ResolveClient(t.Context(), clientID)
		if err != nil {
			t.Fatal(err)
		}

		ctx, recorder := tokenRequest(url.Values{"grant_type": {oidcGrantTypeClientCredentials}, "scope": {definitions.ScopeConfigRead}})
		handler.handleClientCredentialsTokenExchange(ctx, client, oidcGrantTypeClientCredentials)

		return recorder
	}

	if recorder := issue("reporting"); recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "access_token") {
		t.Fatalf("client credentials of a managed service client = %d %s", recorder.Code, recorder.Body.String())
	}

	if recorder := issue(managedReaderClientID); recorder.Code != http.StatusBadRequest || strings.Contains(recorder.Body.String(), "access_token") {
		t.Fatalf("client credentials of a managed client without the grant = %d %s", recorder.Code, recorder.Body.String())
	}
}

// TestManagedDeviceClientStartsADeviceAuthorization pins that the device endpoint knows a managed client an
// operator gave the device grant, and still refuses a managed client without it.
func TestManagedDeviceClientStartsADeviceAuthorization(t *testing.T) {
	gin.SetMode(gin.TestMode)

	f := newManagedReaderFixture(t)
	handler := f.newTokenHandler(t)

	device := managedclienttest.Confidential()
	device.Resource.RedirectURIs = nil
	device.Resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
	device.Resource.GrantTypes = []string{definitions.OIDCGrantTypeDeviceCode, definitions.OIDCFlowRefreshToken}

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, "television", device)

	ctx, recorder := tokenRequest(url.Values{oidcParamClientID: {"television"}})
	if client, ok := handler.deviceAuthorizationClient(ctx, "television"); !ok || !client.IsManaged() {
		t.Fatalf("device authorization of a managed device client = %d %s", recorder.Code, recorder.Body.String())
	}

	ctx, recorder = tokenRequest(url.Values{oidcParamClientID: {managedReaderClientID}})
	if _, ok := handler.deviceAuthorizationClient(ctx, managedReaderClientID); ok || recorder.Code != http.StatusBadRequest {
		t.Fatalf("device authorization of a managed client without the grant = %d %s", recorder.Code, recorder.Body.String())
	}
}

// TestManagedClientUsesOnlyItsGrants pins that the token endpoint holds a managed client to the grants of its
// record before a grant is looked at: a client without the refresh, the client credentials or the device grant
// reaches none of them.
func TestManagedClientUsesOnlyItsGrants(t *testing.T) {
	gin.SetMode(gin.TestMode)

	f := newManagedReaderFixture(t)
	handler := &OIDCHandler{deps: f.deps, idp: domainidp.NewNauthilusIDP(f.deps)}

	codeOnly := managedclienttest.Confidential()
	codeOnly.Resource.GrantTypes = []string{definitions.OIDCFlowAuthorizationCode}

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, "code-only", codeOnly)

	client, err := handler.idp.ResolveClient(t.Context(), "code-only")
	if err != nil {
		t.Fatal(err)
	}

	for _, grantType := range []string{oidcGrantTypeRefreshToken, oidcGrantTypeClientCredentials, definitions.OIDCGrantTypeDeviceCode} {
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader("grant_type="+grantType+"&refresh_token=x"))
		ctx.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		handler.dispatchOIDCTokenGrant(ctx, client, grantType)

		if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), oidcErrorUnauthorizedClient) {
			t.Errorf("grant %s of a managed client without it = %d %s", grantType, recorder.Code, recorder.Body.String())
		}
	}
}

// TestRememberedConsentBelongsToOneManagedClient pins that consent a user gave to a deleted client does not
// pass to a later client with the same identifier.
func TestRememberedConsentBelongsToOneManagedClient(t *testing.T) {
	gin.SetMode(gin.TestMode)

	runtime, browserCookie, _ := seedCanonicalIDPFlow(t, nil)
	authenticateCanonicalFixture(t, runtime, browserCookie)

	session := openCanonicalFixture(t, runtime, browserCookie)
	identity := cookie.SessionIdentity{Reference: "identity-42"}
	scopes := []string{definitions.ScopeOpenID, "profile"}
	now := session.EvaluationTime()

	reference, err := sessionstate.ConsentGrantReference(identity.Reference, managedReaderClientID)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = session.Stores.Consent.Commit(context.Background(), sessionstate.CommitRequest[sessionstate.ConsentGrant]{
		Reference: reference, TTL: time.Hour,
		Value: sessionstate.ConsentGrant{
			Record: sessionstate.Record{Handle: reference.Record}, IdentityReference: identity.Reference,
			ClientID: managedReaderClientID, Scopes: scopes, GrantedAt: now, GrantExpiresAt: now.Add(time.Hour),
		},
	}); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		created time.Time
		source  config.OIDCClientSource
		want    bool
	}{
		{name: "the client the consent was given to", created: now.Add(-time.Hour), source: config.OIDCClientSourceManaged},
		{name: "a later client with the identifier", created: now.Add(time.Hour), source: config.OIDCClientSourceManaged, want: true},
		{name: "a file client has no creation time", source: config.OIDCClientSourceFile},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &config.OIDCClient{ClientID: managedReaderClientID, Source: test.source, ManagedSince: test.created}

			required, err := (&OIDCHandler{}).canonicalOIDCAuthorizeNeedsConsent(context.Background(), session, identity, client, scopes, "")
			if err != nil || required != test.want {
				t.Fatalf("consent required = %t, %v; want %t", required, err, test.want)
			}
		})
	}
}

// TestPendingAuthorizationBelongsToOneManagedClient pins that an authorization which began with a deleted
// client does not end with a later client under its identifier: neither the consent that is still open nor
// the authorization code that was already issued passes on.
func TestPendingAuthorizationBelongsToOneManagedClient(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const redirectURI = "https://app.example.test/callback"

	began := time.Date(2026, time.December, 15, 9, 0, 0, 0, time.UTC)
	handler := &OIDCHandler{deps: &deps.Deps{Cfg: &config.FileSettings{IDP: managedclienttest.Identity()}}}
	handler.idp = domainidp.NewNauthilusIDP(handler.deps)

	identity := cookie.SessionIdentity{Reference: "identity-42", Account: "alice"}
	state := &flowdomain.State{Metadata: map[string]string{
		flowdomain.FlowMetadataClientID: managedReaderClientID, flowdomain.FlowMetadataRedirectURI: redirectURI,
		flowdomain.FlowMetadataScope: definitions.ScopeOpenID,
	}}
	pending := &domainidp.OIDCSession{
		ClientID: managedReaderClientID, RedirectURI: redirectURI, UserID: identity.Reference, Username: identity.Account,
		Scopes: []string{definitions.ScopeOpenID}, GrantedAt: began,
	}

	tests := []struct {
		name    string
		created time.Time
		source  config.OIDCClientSource
		refused bool
	}{
		{name: "the client the authorization began with", created: began.Add(-time.Hour), source: config.OIDCClientSourceManaged},
		{name: "a later client with the identifier", created: began.Add(time.Hour), source: config.OIDCClientSourceManaged, refused: true},
		{name: "a file client has no creation time", source: config.OIDCClientSourceFile},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := &config.OIDCClient{
				ClientID: managedReaderClientID, Source: test.source, ManagedSince: test.created,
				Scopes: []string{definitions.ScopeOpenID}, RedirectURIs: []string{redirectURI},
			}

			err := handler.validateCanonicalOIDCConsentSelection(canonicalOIDCConsentSelection{
				identity: identity, state: state, client: client, pending: pending,
			})
			if refused := err != nil; refused != test.refused {
				t.Errorf("open consent: %v, want refused = %v", err, test.refused)
			}

			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader("redirect_uri="+url.QueryEscape(redirectURI)))
			ctx.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			outcome, refused := authorizationCodeRequestMismatch(ctx, client, pending)
			if refused != test.refused || (refused && outcome != oidcRedemptionClientMismatch) {
				t.Errorf("issued code: refused = %v with %+v, want refused = %v as a client mismatch", refused, outcome, test.refused)
			}
		})
	}
}

// logoutNotified lists the identifiers of the clients a logout calls.
func logoutNotified(participants oidcLogoutParticipants) []string {
	ids := make([]string, 0, len(participants.notified))
	for _, client := range participants.notified {
		ids = append(ids, client.ClientID)
	}

	return ids
}

// TestLogoutLeavesOutTheSuccessorOfAClient covers the clients a logout notifies. A session that recorded an
// identifier before the managed client under it existed used a deleted client; the client of today gets no
// logout call for it, which would tell it the subject of a user who never signed in to it. An identifier that
// resolves to no operator client still counts as a client of the session and is called by nobody.
func TestLogoutLeavesOutTheSuccessorOfAClient(t *testing.T) {
	f := newManagedReaderFixture(t)
	handler := &OIDCHandler{deps: f.deps, idp: domainidp.NewNauthilusIDP(f.deps)}
	now := time.Now()
	session := []string{managedReaderClientID, "portal", "unknown"}

	tests := []struct {
		name       string
		recordedAt map[string]time.Time
		counted    []string
		notified   []string
	}{
		{"used the client of today", map[string]time.Time{managedReaderClientID: now}, session, []string{managedReaderClientID, "portal"}},
		{"used its predecessor", map[string]time.Time{managedReaderClientID: now.Add(-time.Hour)}, []string{"portal", "unknown"}, []string{"portal"}},
		{"index without times", nil, []string{"portal", "unknown"}, []string{"portal"}},
	}

	for _, test := range tests {
		got := handler.oidcLogoutParticipants(cookie.OIDCLogoutContext{ClientIDs: session, RecordedAt: test.recordedAt})
		if !slices.Equal(got.clientIDs, test.counted) || !slices.Equal(logoutNotified(got), test.notified) {
			t.Errorf("%s: session clients = %v, notified = %v", test.name, got.clientIDs, logoutNotified(got))
		}
	}
}

// TestLogoutCallsTheClientItDecidedOn covers a client that appears while a logout runs. The session recorded
// an identifier that resolves to nothing when the logout looks, and a client is created under it before the
// calls go out: the logout resolves once, so the new client is not called.
func TestLogoutCallsTheClientItDecidedOn(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const later = "later-app"

	f := newManagedReaderFixture(t)
	handler := &OIDCHandler{deps: f.deps, idp: domainidp.NewNauthilusIDP(f.deps)}

	participants := handler.oidcLogoutParticipants(cookie.OIDCLogoutContext{
		ClientIDs: []string{later}, RecordedAt: map[string]time.Time{later: time.Now().Add(-time.Hour)},
	})

	successor := managedclienttest.Confidential()
	successor.Resource.FrontChannelLogoutURI = "https://app.example.test/fc-logout"
	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, later, successor)

	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest(http.MethodGet, "/oidc/logout", nil)

	if tasks := handler.oidcFrontChannelLogoutTasks(ctx, participants.notified, ""); len(tasks) != 0 {
		t.Fatalf("a client created during the logout is called: %+v", tasks)
	}

	if !slices.Equal(participants.clientIDs, []string{later}) {
		t.Fatalf("session clients = %v", participants.clientIDs)
	}
}

// TestCanonicalLogoutCallsOnlyTheClientTheSessionUsed runs the logout handler for a session that recorded a
// managed client with a front-channel logout address. A session that recorded the identifier after the client
// was created gets the page that calls the client; one that recorded it before ends without a call.
func TestCanonicalLogoutCallsOnlyTheClientTheSessionUsed(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const (
		notifiedClient = "notified-app"
		frontChannel   = "https://app.example.test/fc-logout"
	)

	f := newManagedReaderFixture(t)

	resource := managedclienttest.Confidential()
	resource.Resource.FrontChannelLogoutURI = frontChannel
	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, notifiedClient, resource)

	f.deps.Env = config.NewTestEnvironmentConfig()
	f.deps.Redis = rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()}))
	f.deps.LangManager = &mockLangManager{}
	f.deps.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewOIDCHandler(f.deps, domainidp.NewNauthilusIDP(f.deps), nil)

	tests := []struct {
		name     string
		recorded time.Time
		called   bool
	}{
		{"the client of today", time.Now(), true},
		{"its predecessor", time.Now().Add(-time.Hour), false},
	}

	for _, test := range tests {
		runtime, browserCookie, _ := seedCanonicalIDPFlowWithClock(t, nil, canonicalLoginClock{now: test.recorded})
		authenticateCanonicalFixture(t, runtime, browserCookie)

		session := openCanonicalFixture(t, runtime, browserCookie)
		identity, _ := session.Identity()

		if err := session.RecordOIDCClient(context.Background(), identity, notifiedClient, time.Time{}); err != nil {
			t.Fatalf("%s: record the client: %v", test.name, err)
		}

		router := canonicalOIDCLogoutTestRouter(runtime, nil, handler.LogoutCanonical)
		router.SetHTMLTemplate(template.Must(template.New("idp_logout_frames.html").Parse("{{.FrontChannelLogoutTaskConfig}}")))

		request := httptest.NewRequest(http.MethodGet, "/oidc/logout", nil)
		request.AddCookie(browserCookie)

		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)

		if called := strings.Contains(response.Body.String(), "fc-logout"); called != test.called {
			t.Errorf("%s: client called = %t, status %d, body %q", test.name, called, response.Code, response.Body.String())
		}
	}
}

// TestResourceServerSeesManagedClientTokensBySwitchOrList runs the introspection decision for a user token of a
// managed client. A resource server of the file sees it when its token_introspection block has managed clients
// switched on or names the client in its clients list, and no longer once the client is deleted.
func TestResourceServerSeesManagedClientTokensBySwitchOrList(t *testing.T) {
	f := newManagedReaderFixture(t)
	handler := &OIDCHandler{deps: f.deps, idp: domainidp.NewNauthilusIDP(f.deps)}
	claims := userTokenClaims(managedReaderClientID, managedReaderClientID)

	resourceServer := func(allowlist config.OIDCTokenIntrospection) *config.OIDCClient {
		return &config.OIDCClient{ClientID: "mail-rs", ClientSecret: secret.New("test-secret"), TokenIntrospection: allowlist}
	}

	allows := func(allowlist config.OIDCTokenIntrospection) bool {
		return handler.introspectionPolicy().allows(context.Background(), resourceServer(allowlist), claims)
	}

	if !allows(config.OIDCTokenIntrospection{ManagedClients: true}) {
		t.Fatal("a resource server with the switch does not see the token of a managed client")
	}

	if !allows(config.OIDCTokenIntrospection{Clients: []string{managedReaderClientID}}) {
		t.Fatal("the clients list does not admit the managed client it names")
	}

	f.remove(t)

	if allows(config.OIDCTokenIntrospection{ManagedClients: true}) || allows(config.OIDCTokenIntrospection{Clients: []string{managedReaderClientID}}) {
		t.Fatal("the token of a deleted managed client is still visible")
	}
}

// assertionRequest returns a request context that presents an assertion a key signed for a client and an
// endpoint. Every request carries an assertion identifier of its own, so that none counts as a replay.
func assertionRequest(t *testing.T, key *rsa.PrivateKey, clientID, audience string) *gin.Context {
	t.Helper()

	ctx, _ := tokenRequest(url.Values{
		oidcParamClientID:            {clientID},
		oidcParamClientAssertionType: {clientauth.AssertionTypeJWTBearer},
		oidcParamClientAssertion:     {signTestClientAssertionWithJWTID(t, key, clientID, audience, t.Name()+rand.Text())},
	})

	return ctx
}

// newTokenHandler returns a handler over the fixture whose assertion identifiers and tokens live in a Redis
// of the test.
func (f *managedReaderFixture) newTokenHandler(t *testing.T) *OIDCHandler {
	t.Helper()

	f.deps.Redis = rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()}))
	f.deps.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))

	return NewOIDCHandler(f.deps, domainidp.NewNauthilusIDP(f.deps), nil)
}

// TestManagedClientSignsInWithItsKey covers private_key_jwt for a managed client: the token endpoint accepts
// an assertion of the registered key and of no other, a managed client without a key cannot use an assertion,
// a deleted client is gone at once, and the key authenticates the client at introspection too.
func TestManagedClientSignsInWithItsKey(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const keyedClient = "keyed-app"

	f := newManagedReaderFixture(t)
	key, publicKey := generateTestClientKeyPair(t)
	foreignKey, _ := generateTestClientKeyPair(t)

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, keyedClient, managedclienttest.Keyed(publicKey))

	handler := f.newTokenHandler(t)
	token := handler.oidcEndpointURL(oidcEndpointPathToken)

	signsIn := func(signer *rsa.PrivateKey, clientID string) bool {
		client, ok := handler.authenticateClientPrivateKeyJWT(assertionRequest(t, signer, clientID, token), token)

		return ok && client.IsManaged() && client.ClientID == clientID
	}

	if !signsIn(key, keyedClient) {
		t.Fatal("the managed client does not sign in with its key")
	}

	if signsIn(foreignKey, keyedClient) {
		t.Fatal("an assertion of another key was accepted")
	}

	if signsIn(key, managedReaderClientID) {
		t.Fatal("a managed client without a key signed in with an assertion")
	}

	introspect := handler.oidcEndpointURL(oidcEndpointPathIntrospect)
	if client, ok := handler.authenticateIntrospectionClient(assertionRequest(t, key, keyedClient, introspect)); !ok || client.ClientID != keyedClient {
		t.Fatal("the key of a managed client does not authenticate it at introspection")
	}

	f.removeClient(t, keyedClient)

	if signsIn(key, keyedClient) {
		t.Fatal("a deleted managed client still signs in")
	}
}

// TestKeyedManagedClientNeedsItsAssertion covers a client that signs in with its key and holds no secret: no
// request without an assertion authenticates it, whatever it presents in place of one.
func TestKeyedManagedClientNeedsItsAssertion(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const keyedClient = "keyed-app"

	f := newManagedReaderFixture(t)
	_, publicKey := generateTestClientKeyPair(t)

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, keyedClient, managedclienttest.Keyed(publicKey))

	handler := f.newTokenHandler(t)
	guessed, empty := "a-guessed-secret-0123456789abcdef0123456789", ""
	refresh := url.Values{oidcParamGrantType: {definitions.OIDCFlowRefreshToken}, oidcParamClientID: {keyedClient}}

	attempts := []struct {
		name   string
		form   url.Values
		header *string
	}{
		{name: "identifier only", form: url.Values{oidcParamClientID: {keyedClient}}},
		{name: "secret in the form", form: url.Values{oidcParamClientID: {keyedClient}, oidcParamClientSecret: {guessed}}},
		{name: "assertion type without an assertion", form: url.Values{
			oidcParamClientID: {keyedClient}, oidcParamClientAssertionType: {clientauth.AssertionTypeJWTBearer},
		}},
		{name: "secret in the header", header: &guessed},
		{name: "empty secret in the header", header: &empty},
		{name: "refresh grant with a secret in the header", form: refresh, header: &guessed},
		{name: "refresh grant with an empty secret in the header", form: refresh, header: &empty},
	}

	for _, attempt := range attempts {
		t.Run(attempt.name, func(t *testing.T) {
			ctx, recorder := tokenRequest(attempt.form)
			if attempt.header != nil {
				ctx.Request.SetBasicAuth(keyedClient, *attempt.header)
			}

			if _, ok := handler.authenticateOIDCTokenClient(ctx); ok || recorder.Code != http.StatusUnauthorized {
				t.Fatalf("authenticated = %v with status %d, want a refusal with 401", ok, recorder.Code)
			}
		})
	}
}

// keyAndSecretState says which credentials of a client the token endpoint accepts at one moment.
type keyAndSecretState struct {
	firstKey  bool
	secondKey bool
	secret    bool
}

// TestManagedClientCredentialsFollowReplace moves a managed client from one key to another, on to a secret and
// back to a key. After every step the token endpoint accepts the credential of the record and none before it.
func TestManagedClientCredentialsFollowReplace(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const movingClient = "moving-app"

	f := newManagedReaderFixture(t)
	firstKey, firstPublic := generateTestClientKeyPair(t)
	secondKey, secondPublic := generateTestClientKeyPair(t)

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, movingClient, managedclienttest.Keyed(firstPublic))

	handler := f.newTokenHandler(t)
	token := handler.oidcEndpointURL(oidcEndpointPathToken)
	clientSecret := "no-secret-was-issued-0123456789abcdef"

	signsIn := func(key *rsa.PrivateKey) bool {
		_, ok := handler.authenticateOIDCTokenClient(assertionRequest(t, key, movingClient, token))

		return ok
	}
	accepted := func() keyAndSecretState {
		ctx, _ := tokenRequest(url.Values{})
		ctx.Request.SetBasicAuth(movingClient, clientSecret)
		_, withSecret := handler.authenticateOIDCTokenClient(ctx)

		return keyAndSecretState{firstKey: signsIn(firstKey), secondKey: signsIn(secondKey), secret: withSecret}
	}

	steps := []struct {
		name  string
		input *managedclient.Input
		want  keyAndSecretState
	}{
		{name: "the first key", want: keyAndSecretState{firstKey: true}},
		{name: "another key", input: new(managedclienttest.Keyed(secondPublic)), want: keyAndSecretState{secondKey: true}},
		{name: "a secret", input: new(managedclienttest.Confidential()), want: keyAndSecretState{secret: true}},
		{name: "the first key again", input: new(managedclienttest.Keyed(firstPublic)), want: keyAndSecretState{firstKey: true}},
	}

	for _, step := range steps {
		if step.input != nil {
			clientSecret = f.replaceClient(t, movingClient, *step.input, clientSecret)
		}

		if got := accepted(); got != step.want {
			t.Fatalf("with %s the token endpoint accepts %+v, want %+v", step.name, got, step.want)
		}
	}
}

// replaceClient replaces a managed client and waits until the copy shows that. It returns the secret the
// replace generated, or the one before when it generated none.
func (f *managedReaderFixture) replaceClient(t *testing.T, clientID string, input managedclient.Input, secretBefore string) string {
	t.Helper()

	result, err := f.service.Replace(context.Background(), managedclient.Write{
		Tenant: config.DefaultTenantName, ID: clientID, Revision: managedstore.AnyRevision,
	}, input)
	if err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	if result.Generated == "" {
		return secretBefore
	}

	return result.Generated
}

// TestIntrospectionRefusesTokensOfAFormerManagedClient presents a user token of a managed client to a resource
// server that has managed clients switched on: while the client lives, after it is deleted, and when a
// successor holds its identifier. For the successor the allowlist alone would admit the token, because the
// identifier resolves as a managed client again; the token is refused before, when it is validated.
func TestIntrospectionRefusesTokensOfAFormerManagedClient(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// The managed clients run on a clock behind the time tokens are issued at, so that the successor created
	// after the grace period is younger than the token.
	clock := managedclienttest.NewClock()
	clock.Advance(time.Since(clock.Now()) - 20*time.Minute)

	f := newManagedReaderFixtureAt(t, clock, config.OIDCClient{
		ClientID: "mail-rs", ClientSecret: secret.New("test-secret"),
		TokenIntrospection: config.OIDCTokenIntrospection{ManagedClients: true},
	})
	handler := f.newTokenHandler(t)

	resourceServer, found := handler.idp.FindClient("mail-rs")
	if !found {
		t.Fatal("the resource server is not in the file")
	}

	_, accessToken, _, _, err := handler.idp.IssueTokens(context.Background(), &domainidp.OIDCSession{
		ClientID: managedReaderClientID, UserID: "user", AuthTime: time.Now(), Scopes: []string{definitions.ScopeOpenID},
	})
	if err != nil {
		t.Fatal(err)
	}

	introspected := func() (jwt.MapClaims, bool) {
		ctx, _ := tokenRequest(url.Values{})

		claims, outcome := handler.activeIntrospectionClaims(ctx, resourceServer, accessToken)

		return claims, outcome == introspectionActive
	}

	claims, active := introspected()
	if !active {
		t.Fatal("the token of a live managed client is not active for the resource server")
	}

	f.remove(t)

	if _, active = introspected(); active {
		t.Fatal("the token of a deleted managed client is active")
	}

	clock.Advance(30 * time.Minute)
	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, managedReaderClientID, managedclienttest.Confidential())

	if !handler.introspectionPolicy().allows(context.Background(), resourceServer, claims) {
		t.Fatal("the allowlist does not admit the identifier of the successor; the test proves nothing")
	}

	if _, active = introspected(); active {
		t.Fatal("the token of the former client is active for its successor")
	}
}

// TestADeviceSessionBelongsToTheManagedClientThatRedeemsIt pins the session a device authorization turns into:
// it records when it was granted, so the refresh token it brings is redeemed by the managed client that holds it.
func TestADeviceSessionBelongsToTheManagedClientThatRedeemsIt(t *testing.T) {
	client := &config.OIDCClient{ClientID: "tv-app", Source: config.OIDCClientSourceManaged, ManagedSince: time.Now().Add(-time.Minute)}
	session := newDeviceCodeOIDCSession(&domainidp.DeviceCodeRequest{ClientID: client.ClientID, UserID: "alice"})

	if !client.OwnsStateFrom(session.GrantedAt) {
		t.Fatalf("the device session granted at %v does not belong to the managed client", session.GrantedAt)
	}
}
