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
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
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

	enabled := true
	configured := &config.FileSettings{
		Server: &config.ServerSection{Frontend: config.Frontend{SecurityHeaders: config.FrontendSecurityHeaders{
			Enabled:               &enabled,
			ContentSecurityPolicy: config.NewContentSecurityPolicyValueFromString("form-action 'self'"),
		}}},
		IDP: managedclienttest.Identity(config.OIDCClient{ClientID: "portal", Name: "Portal"}),
	}
	service, store := managedclienttest.Start(t, configured, nil)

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

	if _, err := f.service.Delete(context.Background(), managedclient.Write{
		Tenant: config.DefaultTenantName, ClientID: managedReaderClientID, Revision: managedstore.AnyRevision,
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

	labels := map[string]string{
		"portal":              "portal",
		managedReaderClientID: definitions.MetricLabelManagedClients,
		"dcr_abc":             "dynamic/" + dcr.ProfileMailClientV1,
	}
	for clientID, want := range labels {
		if got := handler.metricClientID(clientID); got != want {
			t.Errorf("metric label of %s = %q, want %q", clientID, got, want)
		}
	}

	if got := (&OIDCHandler{deps: &deps.Deps{Cfg: f.deps.Cfg}}).metricClientID("unknown"); got != "unknown" {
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
		return resolveIDPClientName(f.deps.Cfg, basePageSessionData{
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

// TestManagedClientGetsNoServiceToken pins the answer of the token endpoint to the client credentials grant
// of a managed client: unauthorized_client, and no token.
func TestManagedClientGetsNoServiceToken(t *testing.T) {
	gin.SetMode(gin.TestMode)

	f := newManagedReaderFixture(t)
	handler := &OIDCHandler{deps: f.deps, idp: domainidp.NewNauthilusIDP(f.deps)}

	client, err := handler.idp.ResolveClient(t.Context(), managedReaderClientID)
	if err != nil {
		t.Fatal(err)
	}

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader("grant_type=client_credentials"))
	ctx.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	handler.handleClientCredentialsTokenExchange(ctx, client, oidcGrantTypeClientCredentials)

	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), oidcErrorUnauthorizedClient) ||
		strings.Contains(recorder.Body.String(), "access_token") {
		t.Fatalf("client credentials of a managed client = %d %s", recorder.Code, recorder.Body.String())
	}
}

// TestManagedClientUsesOnlyItsGrants pins that the token endpoint holds a managed client to the grants of its
// record before a grant is looked at: a client without the refresh grant redeems no refresh token, and no
// managed client reaches the client credentials or the device grant.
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
