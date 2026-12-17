package auth

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/stats"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
)

// serveBasicAuthAttempt executes one Basic Auth request against a minimal test route.
func serveBasicAuthAttempt(path string, cfg config.File, clientIP string, password string) int {
	w := httptest.NewRecorder()
	router := gin.New()
	router.GET(path, func(c *gin.Context) {
		if CheckAndRequireBasicAuth(c, cfg) {
			c.Status(http.StatusOK)
		}
	})

	req := httptest.NewRequest("GET", path, nil)
	req.RemoteAddr = clientIP + ":12345"
	req.SetBasicAuth("admin", password)
	router.ServeHTTP(w, req)

	return w.Code
}

// basicAuthTestConfig enables Basic auth together with the brute-force control, which must never turn into
// a lockout of backchannel callers.
func basicAuthTestConfig() *config.FileSettings {
	f := &config.RuntimeModule{}
	_ = f.Set(definitions.ControlBruteForce)

	return &config.FileSettings{
		Server: &config.ServerSection{
			RuntimeModules: []*config.RuntimeModule{f},
			BasicAuth: config.BackchannelBasicAuth{
				Enabled:  true,
				Username: "admin",
				Password: secret.New("password"),
			},
		},
	}
}

// httpCallerAuthCount reads one HTTP outcome of the backchannel caller authentication counter.
func httpCallerAuthCount(outcome string) float64 {
	return testutil.ToFloat64(stats.GetMetrics().GetBackchannelCallerAuthTotal().WithLabelValues(CallerTransportHTTP, outcome))
}

// TestBasicAuthRepeatedRejectionsNeverBlock pins that wrong Basic credentials never block a caller address,
// neither on backchannel routes nor on the bypass routes, and that the right password always passes.
func TestBasicAuthRepeatedRejectionsNeverBlock(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Cleanup(SetCallerRejectionDelayForTest(time.Millisecond))

	cfg := basicAuthTestConfig()
	clientIP := "1.2.3.4"

	for _, path := range []string{"/metrics", "/other"} {
		t.Run(path, func(t *testing.T) {
			for range 20 {
				assert.Equal(t, http.StatusUnauthorized, serveBasicAuthAttempt(path, cfg, clientIP, "wrong"))
			}

			assert.Equal(t, http.StatusOK, serveBasicAuthAttempt(path, cfg, clientIP, "password"))
		})
	}
}

// TestBasicAuthAccountsOnlyBackchannelRoutes pins that rejections on backchannel routes are recorded while
// the bypass routes are only delayed.
func TestBasicAuthAccountsOnlyBackchannelRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Cleanup(SetCallerRejectionDelayForTest(time.Millisecond))

	cfg := basicAuthTestConfig()
	rejectedBefore := httpCallerAuthCount(callerOutcomeRejected)
	acceptedBefore := httpCallerAuthCount(callerOutcomeAccepted)

	for _, path := range []string{"/ping", "/livez", "/healthz", "/metrics"} {
		assert.Equal(t, http.StatusUnauthorized, serveBasicAuthAttempt(path, cfg, "1.2.3.5", "wrong"), path)
		assert.Equal(t, http.StatusOK, serveBasicAuthAttempt(path, cfg, "1.2.3.5", "password"), path)
	}

	assert.Equal(t, http.StatusUnauthorized, serveBasicAuthAttempt("/other", cfg, "1.2.3.5", "wrong"))
	assert.Equal(t, http.StatusOK, serveBasicAuthAttempt("/other", cfg, "1.2.3.5", "password"))

	assert.InDelta(t, 1, httpCallerAuthCount(callerOutcomeRejected)-rejectedBefore, 0)
	assert.InDelta(t, 1, httpCallerAuthCount(callerOutcomeAccepted)-acceptedBefore, 0)
}

// TestBasicAuthRejectionIsDelayed pins the fixed delay of a rejected Basic credential.
func TestBasicAuthRejectionIsDelayed(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const delay = 50 * time.Millisecond

	t.Cleanup(SetCallerRejectionDelayForTest(delay))

	started := time.Now()

	assert.Equal(t, http.StatusUnauthorized, serveBasicAuthAttempt("/other", basicAuthTestConfig(), "1.2.3.6", "wrong"))
	assert.GreaterOrEqual(t, time.Since(started), delay)
}

// TestCallerRejectionDelayDefault pins the fixed production delay.
func TestCallerRejectionDelayDefault(t *testing.T) {
	assert.Equal(t, 300*time.Millisecond, callerRejectionDelay)
}

// TestAuthorizeBasicAuthResolvesTheRouteContextOfEveryPathShape pins that the route context of the Basic check
// never turns into a routing error: a path without a service segment keeps the Basic check, and only the exact
// GET of the auth route of the basic service passes without credentials, not another method, a deeper path nor a
// context that names it.
func TestAuthorizeBasicAuthResolvesTheRouteContextOfEveryPathShape(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Cleanup(SetCallerRejectionDelayForTest(time.Millisecond))

	cfg := basicAuthTestConfig()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	endpoint := "/api/v1/" + definitions.CatAuth + "/" + definitions.ServBasic
	labelAsEndpoint := func(c *gin.Context) {
		c.Set(definitions.CtxCategoryKey, definitions.CatAuth)
		c.Set(definitions.CtxServiceKey, definitions.ServBasic)
	}

	tests := []struct {
		label    gin.HandlerFunc
		name     string
		method   string
		path     string
		password string
		want     int
	}{
		{name: "category without service, right password", path: "/api/v1/lists-import", password: "password", want: http.StatusNoContent},
		{name: "category without service, wrong password", path: "/api/v1/lists-import", password: "wrong", want: http.StatusUnauthorized},
		{name: "category without service, no credential", path: "/api/v1/lists-import", want: http.StatusUnauthorized},
		{name: "category and service, wrong password", path: "/api/v1/cache/flush", password: "wrong", want: http.StatusUnauthorized},
		{name: "auth route of the basic service", path: endpoint, password: "wrong", want: http.StatusNoContent},
		{name: "deeper path below the auth route", path: endpoint + "/admin", password: "wrong", want: http.StatusUnauthorized},
		{name: "another method on the auth route", method: http.MethodPost, path: endpoint, password: "wrong", want: http.StatusUnauthorized},
		{name: "context naming the auth route", label: labelAsEndpoint, path: "/api/v1/cache/flush", password: "wrong", want: http.StatusUnauthorized},
		{name: "route outside the API keeps the check", path: "/other", password: "wrong", want: http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			router := gin.New()
			if tt.label != nil {
				router.Use(tt.label)
			}

			method := tt.method
			if method == "" {
				method = http.MethodGet
			}

			router.Handle(method, tt.path, func(c *gin.Context) {
				if AuthorizeBasicAuthWithDeps(c, cfg, logger) {
					c.Status(http.StatusNoContent)
				}
			})

			request := httptest.NewRequest(method, tt.path, nil)
			if tt.password != "" {
				request.SetBasicAuth("admin", tt.password)
			}

			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)

			assert.Equal(t, tt.want, response.Code)
		})
	}
}
