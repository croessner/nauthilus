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
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/clientauth"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/gin-gonic/gin"
)

// clientSecretTestValue is the secret of the confidential client in the client secret tests.
const clientSecretTestValue = "correct horse battery staple"

// clientSecretCase is one presentation of client credentials and whether it authenticates the client.
type clientSecretCase struct {
	client      config.OIDCClient
	form        url.Values
	name        string
	basicSecret string
	basic       bool
	want        bool
}

// clientSecretCases lists how a shared secret reaches the server and which presentations it accepts. A client
// without a secret is public: it authenticates with its ID alone, and a secret it sends anyway is ignored,
// because some clients include one for compatibility. So whether a client holds a secret decides whether a
// presented secret is checked at all.
func clientSecretCases() []clientSecretCase {
	confidential := config.OIDCClient{ClientID: "caller", ClientSecret: secret.New(clientSecretTestValue)}
	public := config.OIDCClient{ClientID: "caller"}
	postOnly := confidential
	postOnly.TokenEndpointAuthMethod = clientauth.MethodClientSecretPost
	digest := config.OIDCClient{ClientID: "caller", ClientSecretDigest: config.NewOIDCClientSecretDigest(clientSecretTestValue)}
	inBody := func(clientSecret string) url.Values {
		return url.Values{oidcParamClientID: {"caller"}, oidcParamClientSecret: {clientSecret}}
	}

	return []clientSecretCase{
		{name: "basic with the secret", client: confidential, basic: true, basicSecret: clientSecretTestValue, want: true},
		{name: "body with the secret", client: confidential, form: inBody(clientSecretTestValue), want: true},
		{name: "basic with another secret", client: confidential, basic: true, basicSecret: "something else"},
		{name: "basic with a prefix of the secret", client: confidential, basic: true, basicSecret: "correct horse"},
		{name: "basic with an empty password", client: confidential, basic: true},
		{name: "body with another secret", client: confidential, form: inBody("something else")},
		{name: "client ID alone for a confidential client", client: confidential, form: url.Values{oidcParamClientID: {"caller"}}},
		{name: "basic where only the body is allowed", client: postOnly, basic: true, basicSecret: clientSecretTestValue},
		{name: "body where only the body is allowed", client: postOnly, form: inBody(clientSecretTestValue), want: true},
		{name: "basic with the secret behind a digest", client: digest, basic: true, basicSecret: clientSecretTestValue, want: true},
		{name: "body with the secret behind a digest", client: digest, form: inBody(clientSecretTestValue), want: true},
		{name: "basic with another secret for a digest", client: digest, basic: true, basicSecret: "something else"},
		{name: "basic with the digest itself", client: digest, basic: true, basicSecret: string(digest.ClientSecretDigest)},
		{name: "basic with an empty password for a digest", client: digest, basic: true},
		{name: "client ID alone for a client with a digest", client: digest, form: url.Values{oidcParamClientID: {"caller"}}},
		{name: "client ID alone for a public client", client: public, form: url.Values{oidcParamClientID: {"caller"}}, want: true},
		{name: "basic with an empty password for a public client", client: public, basic: true, want: true},
		{name: "basic with a password for a public client", client: public, basic: true, basicSecret: "anything", want: true},
		{name: "body with a secret for a public client", client: public, form: inBody("anything"), want: true},
	}
}

// confidentialTestClients returns one client per form in which the test secret is held, with the given grants.
func confidentialTestClients(grantTypes []string) map[string]*config.OIDCClient {
	return map[string]*config.OIDCClient{
		"plain text": {ClientID: "caller", GrantTypes: grantTypes, ClientSecret: secret.New(clientSecretTestValue)},
		"digest": {
			ClientID: "caller", GrantTypes: grantTypes,
			ClientSecretDigest: config.NewOIDCClientSecretDigest(clientSecretTestValue),
		},
	}
}

// request builds the token endpoint request of the case.
func (c clientSecretCase) request() (*gin.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/oidc/token", nil)
	ctx.Request.PostForm = c.form

	if c.basic {
		ctx.Request.SetBasicAuth("caller", c.basicSecret)
	}

	return ctx, recorder
}

// TestClientAuthenticationAcceptsOnlyTheSecretOfTheClient pins the answers of client authentication at the token
// endpoint for every way a shared secret is presented.
func TestClientAuthenticationAcceptsOnlyTheSecretOfTheClient(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, test := range clientSecretCases() {
		t.Run(test.name, func(t *testing.T) {
			f := newOIDCIntrospectionTest(t)
			f.withClientAnswer(&test.client, nil)

			ctx, recorder := test.request()

			client, ok := f.handler.authenticateClient(ctx)
			if ok != test.want || (ok && client != &test.client) {
				t.Fatalf("authenticateClient() = %+v, %v; want authenticated = %v", client, ok, test.want)
			}

			if !test.want && recorder.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d for a refused client, want 401", recorder.Code)
			}
		})
	}
}

// TestDeviceAuthorizationAcceptsOnlyTheSecretOfTheClient pins the same comparison on the device authorization
// path, which collects its credentials separately.
func TestDeviceAuthorizationAcceptsOnlyTheSecretOfTheClient(t *testing.T) {
	gin.SetMode(gin.TestMode)

	clients := confidentialTestClients(nil)

	tests := []clientSecretCase{
		{name: "basic with the secret", basic: true, basicSecret: clientSecretTestValue, want: true},
		{name: "basic with another secret", basic: true, basicSecret: "something else"},
		{name: "basic with an empty password", basic: true},
		{name: "body with the secret", form: url.Values{oidcParamClientSecret: {clientSecretTestValue}}, want: true},
		{name: "body with another secret", form: url.Values{oidcParamClientSecret: {"something else"}}},
		{name: "no secret at all"},
	}

	for form, client := range clients {
		for _, test := range tests {
			t.Run(form+"/"+test.name, func(t *testing.T) {
				f := newOIDCIntrospectionTest(t)
				ctx, recorder := test.request()

				if ok := f.handler.authenticateDeviceAuthorizationSecret(ctx, client, "caller"); ok != test.want {
					t.Fatalf("authenticateDeviceAuthorizationSecret() = %v, want %v", ok, test.want)
				}

				if !test.want && recorder.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d for a refused client, want 401", recorder.Code)
				}
			})
		}
	}
}

// TestAnEmptySecretDoesNotMatchAClientWithoutOne covers a client that demands a secret method but holds no
// secret. The token endpoint refuses it, because a client without a secret counts as public and "none" is not
// the demanded method; the device authorization endpoint must not accept an empty password in its place.
func TestAnEmptySecretDoesNotMatchAClientWithoutOne(t *testing.T) {
	gin.SetMode(gin.TestMode)

	client := config.OIDCClient{ClientID: "caller", TokenEndpointAuthMethod: clientauth.MethodClientSecretBasic}
	test := clientSecretCase{basic: true}

	f := newOIDCIntrospectionTest(t)
	f.withClientAnswer(&client, nil)

	ctx, recorder := test.request()
	if _, ok := f.handler.authenticateClient(ctx); ok || recorder.Code != http.StatusUnauthorized {
		t.Fatalf("token endpoint: authenticated = %v, status = %d; want a refused client", ok, recorder.Code)
	}

	ctx, recorder = test.request()
	if ok := f.handler.authenticateDeviceAuthorizationSecret(ctx, &client, "caller"); ok ||
		recorder.Code != http.StatusUnauthorized {
		t.Fatalf("device authorization: authenticated = %v, status = %d; want a refused client", ok, recorder.Code)
	}
}

// TestDeviceAuthorizationEntryChecksTheSecretOfConfidentialClients runs the device authorization entry, which
// decides whether a client needs to authenticate at all: a client with a secret in either form does, and so does
// a client that demands a secret method without holding one, which then cannot authenticate.
func TestDeviceAuthorizationEntryChecksTheSecretOfConfidentialClients(t *testing.T) {
	gin.SetMode(gin.TestMode)

	deviceGrant := []string{definitions.OIDCGrantTypeDeviceCode}
	clients := confidentialTestClients(deviceGrant)
	clients["no secret behind a demanded method"] = &config.OIDCClient{
		ClientID: "caller", GrantTypes: deviceGrant, TokenEndpointAuthMethod: clientauth.MethodClientSecretBasic,
	}
	clients["public"] = &config.OIDCClient{ClientID: "caller", GrantTypes: deviceGrant}

	tests := []struct {
		client string
		clientSecretCase
	}{
		{client: "plain text", clientSecretCase: clientSecretCase{name: "secret", basic: true, basicSecret: clientSecretTestValue, want: true}},
		{client: "plain text", clientSecretCase: clientSecretCase{name: "another secret", basic: true, basicSecret: "x"}},
		{client: "plain text", clientSecretCase: clientSecretCase{name: "client ID alone", form: url.Values{oidcParamClientID: {"caller"}}}},
		{client: "digest", clientSecretCase: clientSecretCase{name: "secret", basic: true, basicSecret: clientSecretTestValue, want: true}},
		{client: "digest", clientSecretCase: clientSecretCase{name: "another secret", basic: true, basicSecret: "x"}},
		{client: "digest", clientSecretCase: clientSecretCase{name: "empty password", basic: true}},
		{client: "digest", clientSecretCase: clientSecretCase{name: "client ID alone", form: url.Values{oidcParamClientID: {"caller"}}}},
		{client: "no secret behind a demanded method", clientSecretCase: clientSecretCase{name: "empty password", basic: true}},
		{client: "no secret behind a demanded method", clientSecretCase: clientSecretCase{name: "any password", basic: true, basicSecret: "x"}},
		{client: "public", clientSecretCase: clientSecretCase{name: "client ID alone", form: url.Values{oidcParamClientID: {"caller"}}, want: true}},
	}

	for _, test := range tests {
		t.Run(test.client+"/"+test.name, func(t *testing.T) {
			f := newOIDCIntrospectionTest(t)
			f.handler.deps.Cfg.(*mockOIDCCfg).clients = []config.OIDCClient{*clients[test.client]}

			ctx, recorder := test.request()

			if _, ok := f.handler.authenticateDeviceAuthorizationClient(ctx); ok != test.want {
				t.Fatalf("authenticateDeviceAuthorizationClient() = %v, want %v (status %d)", ok, test.want, recorder.Code)
			}

			if !test.want && recorder.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d for a refused client, want 401", recorder.Code)
			}
		})
	}
}

// TestSecretMismatchDiagnosticsRevealNoSecret pins the log fields of a refused secret: lengths and hints only, and
// no expected length for a client that holds a digest, which does not know it.
func TestSecretMismatchDiagnosticsRevealNoSecret(t *testing.T) {
	plain := &config.OIDCClient{ClientSecret: secret.New(clientSecretTestValue)}
	digest := &config.OIDCClient{ClientSecretDigest: config.NewOIDCClientSecretDigest(clientSecretTestValue)}

	tests := []struct {
		client    *config.OIDCClient
		name      string
		presented string
		want      []any
	}{
		{name: "plain text", client: plain, presented: "guess", want: []any{"received_len", 5, "expected_len", len(clientSecretTestValue)}},
		{name: "digest", client: digest, presented: "guess", want: []any{"received_len", 5}},
		{
			name: "literal placeholder", client: digest, presented: "secret",
			want: []any{"received_len", 6, "hint", "Client sent literal string 'secret' - check client configuration"},
		},
		{
			name: "surrounding space", client: digest, presented: " guess",
			want: []any{"received_len", 6, "hint", "Received secret contains leading/trailing whitespace"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := oidcClientSecretMismatchDiagnostics(test.client, test.presented)
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("diagnostics = %v, want %v", got, test.want)
			}
		})
	}
}

// TestCombinedClientAuthDependsOnWhetherTheClientHoldsASecret pins the compatibility rule for refresh requests
// that carry credentials in the header and in the body: a public client must not send a secret in the body, a
// confidential one must repeat the secret of the header.
func TestCombinedClientAuthDependsOnWhetherTheClientHoldsASecret(t *testing.T) {
	confidential := &config.OIDCClient{ClientID: "caller", ClientSecret: secret.New(clientSecretTestValue)}
	public := &config.OIDCClient{ClientID: "caller"}
	withDigest := &config.OIDCClient{ClientID: "caller", ClientSecretDigest: config.NewOIDCClientSecretDigest(clientSecretTestValue)}
	declaredPublic := &config.OIDCClient{
		ClientID: "caller", ClientSecret: secret.New(clientSecretTestValue), TokenEndpointAuthMethod: oidcClientAuthMethodNone,
	}

	tests := []struct {
		client *config.OIDCClient
		name   string
		header string
		body   string
		want   bool
	}{
		{name: "public client without a body secret", client: public, want: true},
		{name: "public client with a body secret", client: public, body: "anything"},
		{name: "client declared public without a body secret", client: declaredPublic, header: "x", want: true},
		{name: "confidential client repeating the secret", client: confidential, header: "s", body: "s", want: true},
		{name: "confidential client with differing secrets", client: confidential, header: "s", body: "t"},
		{name: "confidential client without a body secret", client: confidential, header: "s"},
		{name: "client with a digest repeating the secret", client: withDigest, header: "s", body: "s", want: true},
		{name: "client with a digest without a body secret", client: withDigest, header: "s"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := combinedClientAuthSecretMatches(test.client, test.header, test.body); got != test.want {
				t.Fatalf("combinedClientAuthSecretMatches() = %v, want %v", got, test.want)
			}
		})
	}
}
