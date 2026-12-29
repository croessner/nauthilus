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

package securityheaders

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

type fixedNonceGenerator struct {
	nonce string
	err   error
}

func (f fixedNonceGenerator) Generate() (string, error) {
	if f.err != nil {
		return "", f.err
	}

	return f.nonce, nil
}

func TestMiddleware_SetsStrictHeadersAndNonce(t *testing.T) {
	gin.SetMode(gin.TestMode)

	enabled := true
	cfg := &config.FileSettings{
		Server: &config.ServerSection{
			Frontend: config.Frontend{
				SecurityHeaders: config.FrontendSecurityHeaders{
					Enabled:                 &enabled,
					ContentSecurityPolicy:   config.NewContentSecurityPolicyValueFromString("default-src 'self'; script-src 'self' 'nonce-{{nonce}}'"),
					StrictTransportSecurity: config.NewStrictTransportSecurityValueFromString("max-age=31536000; includeSubDomains"),
					XContentTypeOptions:     "nosniff",
					XFrameOptions:           "DENY",
					ReferrerPolicy:          "no-referrer",
					PermissionsPolicy:       config.NewPermissionsPolicyValueFromString("geolocation=()"),
				},
			},
		},
	}

	mw := New(MiddlewareConfig{
		Config:         cfg,
		NonceGenerator: fixedNonceGenerator{nonce: "testnonce123"},
	})

	r := gin.New()
	r.Use(mw.Handler())
	r.GET("/", func(ctx *gin.Context) {
		ctx.String(http.StatusOK, NonceFromContext(ctx))
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-Proto", "https")

	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "testnonce123", w.Body.String())
	assert.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "DENY", w.Header().Get("X-Frame-Options"))
	assert.Equal(t, "no-referrer", w.Header().Get("Referrer-Policy"))
	assert.Equal(t, "geolocation=()", w.Header().Get("Permissions-Policy"))
	assert.Equal(t, "max-age=31536000; includeSubDomains", w.Header().Get("Strict-Transport-Security"))
	assert.Equal(t, "default-src 'self'; script-src 'self' 'nonce-testnonce123'", w.Header().Get("Content-Security-Policy"))
}

func TestMiddleware_DisabledSkipsHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)

	enabled := false
	cfg := &config.FileSettings{
		Server: &config.ServerSection{
			Frontend: config.Frontend{
				SecurityHeaders: config.FrontendSecurityHeaders{
					Enabled:               &enabled,
					ContentSecurityPolicy: config.NewContentSecurityPolicyValueFromString("default-src 'self'; script-src 'self' 'nonce-{{nonce}}'"),
				},
			},
		},
	}

	mw := New(MiddlewareConfig{
		Config:         cfg,
		NonceGenerator: fixedNonceGenerator{nonce: "testnonce123"},
	})

	r := gin.New()
	r.Use(mw.Handler())
	r.GET("/", func(ctx *gin.Context) {
		ctx.String(http.StatusOK, "ok")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Empty(t, w.Header().Get("Content-Security-Policy"))
	assert.Empty(t, w.Header().Get("X-Frame-Options"))
	assert.Empty(t, w.Header().Get("X-Content-Type-Options"))
}

func TestMiddleware_NonceFailureAborts(t *testing.T) {
	gin.SetMode(gin.TestMode)

	enabled := true
	cfg := &config.FileSettings{
		Server: &config.ServerSection{
			Frontend: config.Frontend{
				SecurityHeaders: config.FrontendSecurityHeaders{
					Enabled:               &enabled,
					ContentSecurityPolicy: config.NewContentSecurityPolicyValueFromString("default-src 'self'; script-src 'self' 'nonce-{{nonce}}'"),
				},
			},
		},
	}

	mw := New(MiddlewareConfig{
		Config:         cfg,
		NonceGenerator: fixedNonceGenerator{err: errors.New("nonce generation failed")},
	})

	r := gin.New()
	r.Use(mw.Handler())
	r.GET("/", func(ctx *gin.Context) {
		ctx.String(http.StatusOK, "ok")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, "", w.Header().Get("Content-Security-Policy"))
}

// assertCSPMiddlewareResponse runs the security-header middleware and checks the CSP result.
func assertCSPMiddlewareResponse(t *testing.T, policy string, expectedPolicy string) {
	t.Helper()

	assertCSPMiddlewareResponseWithIDP(t, policy, nil, expectedPolicy)
}

// assertCSPMiddlewareResponseWithIDP runs the middleware with an optional identity-provider section.
func assertCSPMiddlewareResponseWithIDP(t *testing.T, policy string, idp *config.IDPSection, expectedPolicy string) {
	t.Helper()

	gin.SetMode(gin.TestMode)

	enabled := true
	cfg := &config.FileSettings{
		Server: &config.ServerSection{
			Frontend: config.Frontend{
				SecurityHeaders: config.FrontendSecurityHeaders{
					Enabled:               &enabled,
					ContentSecurityPolicy: config.NewContentSecurityPolicyValueFromString(policy),
				},
			},
		},
		IDP: idp,
	}

	assert.Equal(t, expectedPolicy, servedCSP(t, cspTestEngine(MiddlewareConfig{Config: cfg})))
}

// cspTestEngine returns an engine with one security middleware of the given configuration and a fixed nonce.
func cspTestEngine(middleware MiddlewareConfig) *gin.Engine {
	middleware.NonceGenerator = fixedNonceGenerator{nonce: "testnonce123"}
	mw := New(middleware)

	r := gin.New()
	r.Use(mw.Handler())
	r.GET("/", func(ctx *gin.Context) {
		ctx.String(http.StatusOK, "ok")
	})

	return r
}

// servedCSP requests the test route and returns the policy header of the answer.
func servedCSP(t *testing.T, engine *gin.Engine) string {
	t.Helper()

	w := httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusOK, w.Code)

	return w.Header().Get("Content-Security-Policy")
}

func TestMiddleware_StyleSrcUnsafeInlineDropsNonce(t *testing.T) {
	assertCSPMiddlewareResponse(
		t,
		"default-src 'self'; style-src 'self' 'nonce-{{nonce}}' 'unsafe-inline'; script-src 'self' 'nonce-{{nonce}}'",
		"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-testnonce123'",
	)
}

func TestMiddleware_FormActionSelfRemainsStrict(t *testing.T) {
	assertCSPMiddlewareResponse(
		t,
		"default-src 'self'; form-action 'self'; script-src 'self' 'nonce-{{nonce}}'",
		"default-src 'self'; form-action 'self'; script-src 'self' 'nonce-testnonce123'",
	)
}

func TestMiddleware_FormActionAllowsNativeLoopbackPorts(t *testing.T) {
	// Native apps receive the authorization response on a runtime-chosen loopback port (RFC 8252).
	// A port-less CSP source only matches port 80, so the consent redirect would be blocked.
	idp := &config.IDPSection{
		OIDC: config.OIDCConfig{
			Enabled:                   true,
			DynamicClientRegistration: config.OIDCDynamicClientRegistrationConfig{Enabled: true},
		},
	}

	assertCSPMiddlewareResponseWithIDP(
		t,
		"default-src 'self'; form-action 'self' http://127.0.0.1; script-src 'self' 'nonce-{{nonce}}'",
		idp,
		"default-src 'self'; form-action 'self' http://127.0.0.1 http://127.0.0.1:*; script-src 'self' 'nonce-testnonce123'",
	)
}

// TestMiddleware_FormActionSourcesComeFromTheirOwnerOrTheConfiguration covers both suppliers of the extra
// form-action sources: without one the middleware derives them from its configuration on every request and so
// follows it, and a supplied function replaces that derivation.
func TestMiddleware_FormActionSourcesComeFromTheirOwnerOrTheConfiguration(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const (
		policy   = "default-src 'self'; form-action 'self'; script-src 'self' 'nonce-{{nonce}}'"
		strict   = "default-src 'self'; form-action 'self'; script-src 'self' 'nonce-testnonce123'"
		loopback = "default-src 'self'; form-action 'self' http://127.0.0.1:*; script-src 'self' 'nonce-testnonce123'"
	)

	enabled := true
	cfg := &config.FileSettings{
		Server: &config.ServerSection{Frontend: config.Frontend{SecurityHeaders: config.FrontendSecurityHeaders{
			Enabled: &enabled, ContentSecurityPolicy: config.NewContentSecurityPolicyValueFromString(policy),
		}}},
		IDP: &config.IDPSection{OIDC: config.OIDCConfig{Enabled: true}},
	}
	derived := cspTestEngine(MiddlewareConfig{Config: cfg})
	supplied := cspTestEngine(MiddlewareConfig{
		Config: cfg, FormActionSources: func() []string { return []string{"http://127.0.0.1:*"} },
	})

	assert.Equal(t, strict, servedCSP(t, derived))
	assert.Equal(t, loopback, servedCSP(t, supplied))

	cfg.IDP.OIDC.Clients = []config.OIDCClient{{ClientID: "native", RedirectURIs: []string{"http://127.0.0.1/callback"}}}

	assert.Equal(t, loopback, servedCSP(t, derived), "the derived sources follow the configuration")

	cfg.IDP.OIDC.Clients = nil

	assert.Equal(t, loopback, servedCSP(t, supplied), "the supplied sources replace the derivation")
}

func TestNonceFromTemplateData(t *testing.T) {
	nonce := NonceFromTemplateData(gin.H{"CSPNonce": "abc"})
	assert.Equal(t, "abc", nonce)

	nonce = NonceFromTemplateData(map[string]any{"CSPNonce": "xyz"})
	assert.Equal(t, "xyz", nonce)

	nonce = NonceFromTemplateData(nil)
	assert.Equal(t, "", nonce)
}

// TestAllowFormActionAddsOneSourceToThisAnswerOnly pins that a page may widen its own policy, in both header forms, and
// that the next answer does not carry the source.
func TestAllowFormActionAddsOneSourceToThisAnswerOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for header, reportOnly := range map[string]bool{headerContentSecurityPolicy: false, headerContentSecurityPolicyReportOnly: true} {
		enabled := true
		middleware := New(MiddlewareConfig{Config: &config.FileSettings{Server: &config.ServerSection{Frontend: config.Frontend{
			SecurityHeaders: config.FrontendSecurityHeaders{
				Enabled: &enabled, ContentSecurityPolicyReportOnly: reportOnly,
				ContentSecurityPolicy: config.NewContentSecurityPolicyValueFromString("default-src 'self'; form-action 'self'"),
			},
		}}}})

		router := gin.New()
		router.GET("/page", middleware.Handler(), func(ctx *gin.Context) { AllowFormAction(ctx, "com.example:"); ctx.Status(http.StatusNoContent) })
		router.GET("/other", middleware.Handler(), func(ctx *gin.Context) { ctx.Status(http.StatusNoContent) })

		for path, want := range map[string]string{
			"/page": "default-src 'self'; form-action 'self' com.example:", "/other": "default-src 'self'; form-action 'self'",
		} {
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))

			if got := recorder.Header().Get(header); got != want {
				t.Errorf("%s of %s = %q, want %q", header, path, got, want)
			}
		}
	}
}
