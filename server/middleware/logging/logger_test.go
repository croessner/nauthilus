package logging

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/gin-gonic/gin"
)

func TestLoggerMiddlewareIncludesExternalSessionWhenSet(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const externalSessionID = "external-session-1"

	var buf bytes.Buffer

	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	router := gin.New()
	router.Use(LoggerMiddleware(logger))
	router.GET("/test", func(ctx *gin.Context) {
		ctx.Set(definitions.CtxExternalSessionKey, externalSessionID)
		ctx.Status(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected status %d, got %d", http.StatusNoContent, rec.Code)
	}

	logLine := buf.String()
	if !strings.Contains(logLine, `external_session=external-session-1`) {
		t.Fatalf("expected external session in log line, got %q", logLine)
	}
}

func TestLoggerMiddlewareUsesTrustedForwardedClientIPFromConfig(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var buf bytes.Buffer

	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg := &config.FileSettings{
		Server: &config.ServerSection{
			TrustedProxies: []string{"192.168.0.5"},
		},
	}

	router := gin.New()
	if err := router.SetTrustedProxies(nil); err != nil {
		t.Fatalf("SetTrustedProxies() failed: %v", err)
	}

	router.Use(LoggerMiddlewareWithConfig(logger, cfg))
	router.POST("/login/totp/:languageTag", func(ctx *gin.Context) {
		ctx.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/login/totp/de", nil)
	req.RemoteAddr = "192.168.0.5:44321"
	req.Header.Set("X-Forwarded-For", "203.0.113.10")

	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, rec.Code)
	}

	logLine := buf.String()
	if !strings.Contains(logLine, `client_ip=203.0.113.10`) {
		t.Fatalf("expected forwarded client IP in log line, got %q", logLine)
	}
}

// TestLoggerMiddlewareLogsAPIRequestsAtNotice reproduces API requests that were access-logged at info: requests below
// /api/v1 use notice whatever their status, other paths stay at info, and errors and rate limits keep their levels.
func TestLoggerMiddlewareLogsAPIRequestsAtNotice(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name   string
		path   string
		status int
		want   string
	}{
		{name: "api request", path: "/api/v1/auth/json", status: http.StatusOK, want: "level=INFO+2"},
		{name: "api client error", path: "/api/v1/auth/json", status: http.StatusUnauthorized, want: "level=INFO+2"},
		{name: "api rate limit", path: "/api/v1/auth/json", status: http.StatusTooManyRequests, want: "level=WARN"},
		{name: "path that only shares the prefix", path: "/api/v10/auth", status: http.StatusOK, want: "level=INFO "},
		{name: "other request", path: "/login", status: http.StatusOK, want: "level=INFO "},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var buf bytes.Buffer

			logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			router := gin.New()
			router.Use(LoggerMiddleware(logger))
			router.GET(test.path, func(ctx *gin.Context) { ctx.Status(test.status) })

			router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, test.path, nil))

			if line := buf.String(); !strings.Contains(line, test.want) {
				t.Fatalf("access log line = %q, want %q", line, test.want)
			}
		})
	}
}
