// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package idp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/clientauth"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/gin-gonic/gin"
)

const (
	fileOnlyLookupClientID   = "portal"
	fileOnlyLookupSecret     = "portal-secret"
	fileOnlyLookupLogoutURI  = "https://portal.example.com/signed-out"
	fileOnlyLookupFrontURI   = "https://portal.example.com/front-channel-logout"
	fileOnlyLookupRememberMe = 12 * time.Hour
)

// fileOnlyLookup is one handler lookup that reads the clients of the configuration file alone. It is run for a
// client of the file and for a client with the same settings that another owner holds and the resolver knows.
type fileOnlyLookup struct {
	run        func(f *oidcIntrospectionTest) string
	name       string
	authMethod string
	wantFile   string
	wantOther  string
}

// fileOnlyLookupContext builds a token endpoint request with the given form.
func fileOnlyLookupContext(form url.Values) (*gin.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	ctx.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return ctx, recorder
}

// fileOnlyLookupClient returns a client that carries every setting the lookups below read.
func fileOnlyLookupClient(authMethod string, source config.OIDCClientSource) config.OIDCClient {
	client := config.OIDCClient{
		ClientID:   fileOnlyLookupClientID,
		GrantTypes: []string{definitions.OIDCGrantTypeDeviceCode, oidcGrantTypeClientCredentials, oidcGrantTypeRefreshToken},
		//nolint:staticcheck // The deprecated per-client lifetime is what the remember-me lookup still reads.
		RememberMeTTL:                       fileOnlyLookupRememberMe,
		LogoutRedirectURI:                   fileOnlyLookupLogoutURI,
		FrontChannelLogoutURI:               fileOnlyLookupFrontURI,
		TokenEndpointAuthMethod:             authMethod,
		AllowRefreshTokenCombinedClientAuth: true,
		Source:                              source,
	}

	if authMethod != clientauth.MethodPrivateKeyJWT {
		client.ClientSecret = secret.New(fileOnlyLookupSecret)
	}

	return client
}

// lookUpDeviceAuthorizationClient asks for the client of a device authorization request.
func lookUpDeviceAuthorizationClient(f *oidcIntrospectionTest) string {
	ctx, recorder := fileOnlyLookupContext(nil)
	_, ok := f.handler.deviceAuthorizationClient(ctx, fileOnlyLookupClientID)

	return fmt.Sprintf("%v %d", ok, recorder.Code)
}

// lookUpPrivateKeyJWTClient asks for the client a signed assertion names.
func lookUpPrivateKeyJWTClient(f *oidcIntrospectionTest) string {
	ctx, recorder := fileOnlyLookupContext(url.Values{
		oidcParamClientAssertionType: {clientauth.AssertionTypeJWTBearer},
		oidcParamClientAssertion:     {"header.claims.signature"},
		oidcParamClientID:            {fileOnlyLookupClientID},
	})
	_, ok := f.handler.parsePrivateKeyJWTClientAuthRequest(ctx, f.issuer)

	return fmt.Sprintf("%v %d", ok, recorder.Code)
}

// lookUpCombinedAuthClient sends a refresh request that repeats the credentials of the header in the body.
func lookUpCombinedAuthClient(f *oidcIntrospectionTest) string {
	ctx, _ := fileOnlyLookupContext(url.Values{oidcParamGrantType: {oidcGrantTypeRefreshToken}})

	return fmt.Sprint(f.handler.allowRefreshGrantCombinedClientAuth(
		ctx, clientauth.MethodClientSecretBasic,
		fileOnlyLookupClientID, fileOnlyLookupSecret, fileOnlyLookupClientID, fileOnlyLookupSecret,
	))
}

// lookUpServiceTokenClient asks for a service token. An identity scope is refused after the lookup, so a known
// client gets no further than that.
func lookUpServiceTokenClient(f *oidcIntrospectionTest) string {
	const unknown = "client not found"

	_, _, err := f.handler.idp.IssueClientCredentialsToken(
		context.Background(), fileOnlyLookupClientID, []string{definitions.ScopeOpenID},
	)
	if err != nil && err.Error() == unknown {
		return unknown
	}

	return "known"
}

// lookUpLogoutTarget asks where a logout of a session with one client ends.
func lookUpLogoutTarget(f *oidcIntrospectionTest) string {
	return f.handler.calculateLogoutTarget(nil, []string{fileOnlyLookupClientID})
}

// lookUpLogoutHintClient asks for the client that a logout hint was issued to.
func lookUpLogoutHintClient(f *oidcIntrospectionTest) string {
	client := f.handler.oidcLogoutClientFromClaims(map[string]any{"aud": fileOnlyLookupClientID})

	return fmt.Sprint(client != nil)
}

// lookUpFrontChannelLogout asks for the front-channel logout URLs of the clients of a session.
func lookUpFrontChannelLogout(f *oidcIntrospectionTest) string {
	ctx, _ := fileOnlyLookupContext(nil)
	urls := make([]string, 0, 1)

	participants := f.handler.oidcLogoutParticipants(cookie.OIDCLogoutContext{ClientIDs: []string{fileOnlyLookupClientID}})

	for _, task := range f.handler.oidcFrontChannelLogoutTasks(ctx, participants.notified, "") {
		urls = append(urls, task.URL)
	}

	return strings.Join(urls, " ")
}

// lookUpRememberMeLifetime asks for the deprecated remember-me lifetime of the client.
func lookUpRememberMeLifetime(f *oidcIntrospectionTest) string {
	frontend := &FrontendHandler{deps: f.handler.deps}

	return frontend.getRememberMeTTL(fileOnlyLookupClientID, "").String()
}

// fileOnlyLookups lists the lookups with their answers. The last column is today's behaviour for a client that
// another owner holds: each of these call sites treats it as unknown.
func fileOnlyLookups() []fileOnlyLookup {
	const (
		found, unknown = "true 200", "false 401"
		yes, no        = "true", "false"
	)

	return []fileOnlyLookup{
		{name: "device authorization client", run: lookUpDeviceAuthorizationClient, wantFile: found, wantOther: unknown},
		{
			name: "private_key_jwt client", authMethod: clientauth.MethodPrivateKeyJWT,
			run: lookUpPrivateKeyJWTClient, wantFile: found, wantOther: unknown,
		},
		{name: "combined client authentication of a refresh request", run: lookUpCombinedAuthClient, wantFile: yes, wantOther: no},
		{
			name: "service token of the client credentials grant", run: lookUpServiceTokenClient,
			wantFile: "known", wantOther: "client not found",
		},
		{
			name: "logout target of the only client of a session", run: lookUpLogoutTarget,
			wantFile: fileOnlyLookupLogoutURI, wantOther: "/logged_out",
		},
		{name: "client named by a logout hint", run: lookUpLogoutHintClient, wantFile: yes, wantOther: no},
		{
			name: "front-channel logout of the clients of a session", run: lookUpFrontChannelLogout,
			wantFile: fileOnlyLookupFrontURI, wantOther: "",
		},
		{
			name: "deprecated remember-me lifetime", run: lookUpRememberMeLifetime,
			wantFile: fileOnlyLookupRememberMe.String(), wantOther: "0s",
		},
	}
}

// TestLookupsOfTheFileIgnoreClientsOfOtherOwners pins the call sites that read the configuration file alone. A
// client that a store owns stays unknown to them even though the resolver finds it, so it gets no service token,
// no key-based or combined authentication, no device authorization, and none of its logout settings apply. A
// dynamically registered client cannot carry those settings at all; a managed client could, which is why the
// logout rows are to become aware of every owner before managed clients exist.
func TestLookupsOfTheFileIgnoreClientsOfOtherOwners(t *testing.T) {
	gin.SetMode(gin.TestMode)

	owners := []struct {
		name   string
		source config.OIDCClientSource
	}{
		{name: "file", source: config.OIDCClientSourceFile},
		{name: "dynamically registered", source: config.OIDCClientSourceDCR},
		{name: "managed", source: config.OIDCClientSourceManaged},
	}

	for _, lookup := range fileOnlyLookups() {
		for _, owner := range owners {
			t.Run(lookup.name+"/"+owner.name, func(t *testing.T) {
				f := newOIDCIntrospectionTest(t)
				client := fileOnlyLookupClient(lookup.authMethod, owner.source)
				want := lookup.wantOther

				if client.IsFileOwned() {
					cfg := f.handler.deps.Cfg.(*mockOIDCCfg)
					cfg.clients = append(cfg.clients, client)
					want = lookup.wantFile
				} else {
					f.withClientAnswer(&client, nil)
				}

				if got := lookup.run(f); got != want {
					t.Fatalf("lookup answered %q, want %q", got, want)
				}
			})
		}
	}
}
