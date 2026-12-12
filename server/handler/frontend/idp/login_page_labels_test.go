// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/gin-gonic/gin"
)

// TestLoginPageRenderersShareFormData verifies that the failed-login page renders the same
// form data as the initial login page, so login form fields are wired in one place.
func TestLoginPageRenderersShareFormData(t *testing.T) {
	gin.SetMode(gin.TestMode)

	handler := NewFrontendHandler(&deps.Deps{
		Cfg:         &mockFrontendCfg{},
		Env:         config.NewTestEnvironmentConfig(),
		LangManager: &mockLangManager{},
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	loginKeys := renderedLoginPageKeys(t, func(ctx *gin.Context) {
		handler.renderLoginPage(ctx, postLoginFlowContext{})
	})
	failureKeys := renderedLoginPageKeys(t, func(ctx *gin.Context) {
		handler.renderDetailedPostLoginFailure(ctx, postLoginFlowContext{}, errors.New("invalid login"))
	})

	for _, key := range failureKeys {
		if !slices.Contains(loginKeys, key) {
			t.Errorf("failed-login page sets %q, which the login page does not render", key)
		}
	}

	for _, key := range loginKeys {
		if key != "LoginHint" && !slices.Contains(failureKeys, key) {
			t.Errorf("failed-login page misses %q of the login page", key)
		}
	}
}

// renderedLoginPageKeys renders one login page variant and returns the sorted template data keys.
func renderedLoginPageKeys(t *testing.T, render func(ctx *gin.Context)) []string {
	t.Helper()

	recorder := httptest.NewRecorder()
	ctx, engine := gin.CreateTestContext(recorder)
	engine.SetHTMLTemplate(template.Must(template.New("idp_login.html").Parse(
		`{{ range $key, $value := . }}{{ $key }};{{ end }}`,
	)))

	ctx.Request = httptest.NewRequest(http.MethodGet, "/login", nil)

	render(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("render status = %d, want %d", recorder.Code, http.StatusOK)
	}

	return strings.Split(strings.TrimSuffix(recorder.Body.String(), ";"), ";")
}
