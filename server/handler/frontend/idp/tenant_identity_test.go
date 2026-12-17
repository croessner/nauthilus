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
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
)

// tenantIdentityFixture describes the identity a tenant must publish.
type tenantIdentityFixture struct {
	issuer   string
	keyID    string
	entityID string
}

// identitySection returns an identity section that publishes the fixture with fresh OIDC and SAML keys.
func (f tenantIdentityFixture) identitySection(t *testing.T) *config.IDPSection {
	t.Helper()

	samlKey, _, samlCert := mustGenerateRSACertificate(t, f.entityID)

	return &config.IDPSection{
		OIDC: config.OIDCConfig{
			Enabled:     true,
			Issuer:      f.issuer,
			SigningKeys: []config.OIDCKey{{ID: f.keyID, Key: secret.New(testpki.RSAPrivateKeyPEM()), Active: true}},
		},
		SAML2: config.SAML2Config{
			Enabled:  true,
			EntityID: f.entityID,
			Cert:     string(samlCert),
			Key:      secret.New(string(mustEncodeRSAPrivateKeyPEM(t, samlKey))),
		},
	}
}

// newTenantIdentityRouter mounts the OIDC and SAML handlers of one tenant configuration view, as the Host dispatcher
// does for each tenant engine, and returns the router with the IdP behind it.
func newTenantIdentityRouter(t *testing.T, view config.File, redisClient rediscli.Client) (*gin.Engine, *idp.NauthilusIDP) {
	t.Helper()

	handlerDeps := &deps.Deps{
		Cfg:         view,
		Env:         config.NewTestEnvironmentConfig(),
		LangManager: &mockLangManager{},
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Redis:       redisClient,
	}
	nauthilusIDP := idp.NewNauthilusIDP(handlerDeps)
	runtime, _, _ := seedCanonicalIDPFlow(t, nil)
	router := gin.New()

	NewOIDCHandler(handlerDeps, nauthilusIDP, nil).Register(router, runtime)
	NewSAMLHandler(handlerDeps, nauthilusIDP).Register(router, runtime)

	return router, nauthilusIDP
}

// TestTenantEnginesPublishTheirOwnIdentity serves discovery, JWKS and SAML metadata through the default tenant and
// through the view of tenant acme, and signs a token with each IdP. Every published identity value, the token issuer
// and its signing key must be the serving tenant's own. The handlers are mounted per tenant view, as the Host
// dispatcher does; the Host selection itself is covered by the dispatcher tests.
func TestTenantEnginesPublishTheirOwnIdentity(t *testing.T) {
	gin.SetMode(gin.TestMode)
	util.SetDefaultEnvironment(config.NewTestEnvironmentConfig())

	fixtures := map[string]tenantIdentityFixture{
		config.DefaultTenantName: {issuer: "https://login.default.test", keyID: "default-key", entityID: "https://login.default.test/saml"},
		"acme":                   {issuer: "https://login.acme.test", keyID: "acme-key", entityID: "https://login.acme.test/saml"},
	}
	tenants := config.NewTestTenantSet(false, map[string][]string{"acme": {"login.acme.test"}}).
		WithTestIdentity("acme", fixtures["acme"].identitySection(t))
	cfg := (&config.FileSettings{
		Server: &config.ServerSection{Redis: config.Redis{Prefix: "tenant-identity:"}},
		IDP:    fixtures[config.DefaultTenantName].identitySection(t),
	}).WithTestTenantSet(tenants)
	redisClient := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()}))

	for _, tenant := range config.AllTenantsOf(cfg) {
		t.Run(tenant.Name(), func(t *testing.T) {
			want := fixtures[tenant.Name()]
			router, nauthilusIDP := newTenantIdentityRouter(t, tenant.View(cfg), redisClient)

			var discovery struct {
				Issuer  string `json:"issuer"`
				JWKSURI string `json:"jwks_uri"`
			}

			decodeTenantIdentityResponse(t, router, "/.well-known/openid-configuration", json.Unmarshal, &discovery)

			if discovery.Issuer != want.issuer || discovery.JWKSURI != want.issuer+"/oidc/jwks" {
				t.Fatalf("discovery = %+v, want issuer %s", discovery, want.issuer)
			}

			var jwks struct {
				Keys []struct {
					KeyID string `json:"kid"`
				} `json:"keys"`
			}

			decodeTenantIdentityResponse(t, router, "/oidc/jwks", json.Unmarshal, &jwks)

			if len(jwks.Keys) != 1 || jwks.Keys[0].KeyID != want.keyID {
				t.Fatalf("JWKS = %+v, want only key %s", jwks, want.keyID)
			}

			var metadata struct {
				EntityID string `xml:"entityID,attr"`
			}

			decodeTenantIdentityResponse(t, router, "/saml/metadata", xml.Unmarshal, &metadata)

			if metadata.EntityID != want.entityID {
				t.Fatalf("SAML metadata entityID = %q, want %q", metadata.EntityID, want.entityID)
			}

			assertTenantSignedToken(t, nauthilusIDP, want)
		})
	}
}

// decodeTenantIdentityResponse requests path, requires 200 and decodes the body into target.
func decodeTenantIdentityResponse(t *testing.T, router http.Handler, path string, decode func([]byte, any) error, target any) {
	t.Helper()

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))

	if response.Code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", path, response.Code, response.Body.String())
	}

	if err := decode(response.Body.Bytes(), target); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
}

// assertTenantSignedToken signs a logout token with the IdP and requires the issuer and signing key of the fixture.
func assertTenantSignedToken(t *testing.T, nauthilusIDP *idp.NauthilusIDP, want tenantIdentityFixture) {
	t.Helper()

	signed, err := nauthilusIDP.IssueLogoutToken(context.Background(), "client", "alice")
	if err != nil {
		t.Fatalf("IssueLogoutToken() error = %v", err)
	}

	claims := jwt.MapClaims{}

	token, _, err := jwt.NewParser().ParseUnverified(signed, claims)
	if err != nil {
		t.Fatalf("parse token: %v", err)
	}

	if claims["iss"] != want.issuer || token.Header["kid"] != want.keyID {
		t.Fatalf("token iss = %v, kid = %v; want %s signed with %s", claims["iss"], token.Header["kid"], want.issuer, want.keyID)
	}
}
