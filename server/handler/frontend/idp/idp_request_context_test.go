// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/gin-gonic/gin"
)

// TestIDPRequestContextRunsOncePerRequest pins that the frontend, OIDC and SAML registrars, which each install the IDP
// request context on the shared engine, set it up once per request: a later installation must not replace the Lua
// data exchange context that earlier middleware already holds.
func TestIDPRequestContextRunsOncePerRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)

	router := gin.New()
	registerIDPContextMiddleware(router)
	router.Use(func(ctx *gin.Context) {
		ctx.Set("first_data_exchange", ctx.MustGet(definitions.CtxDataExchangeKey))
		ctx.Next()
	})
	registerIDPContextMiddleware(router)

	router.GET("/probe", func(ctx *gin.Context) {
		if ctx.MustGet(definitions.CtxDataExchangeKey) != ctx.MustGet("first_data_exchange") {
			t.Error("a repeated IDP context installation replaced the request's Lua context")
		}

		if ctx.GetString(definitions.CtxServiceKey) != definitions.ServIDP {
			t.Errorf("service = %q, want %q", ctx.GetString(definitions.CtxServiceKey), definitions.ServIDP)
		}

		ctx.Status(http.StatusNoContent)
	})

	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/probe", nil))
}
