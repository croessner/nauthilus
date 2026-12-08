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

package v1

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/idp/idptest"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redismock/v9"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
)

// setupOIDCSessionsRouter builds the protected management route shape for OIDC sessions.
func setupOIDCSessionsRouter(d *deps.Deps, storage OIDCSessionStore, validator oidcbearer.TokenValidator, middlewares ...gin.HandlerFunc) *gin.Engine {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(middlewares...)

	apiGroup := r.Group("/api/v1")
	apiGroup.Use(oidcbearer.Middleware(validator, d.Cfg, d.Logger))

	api := NewOIDCSessionsAPI(d, storage)
	api.Register(apiGroup)

	return r
}

func TestOIDCSessionsAPI_ListSessionsRequiresBackchannelAuth(t *testing.T) {
	storage := &oidcSessionsStorageSpy{}
	router := setupOIDCSessionsRouter(newOIDCSessionsTestDeps(nil), storage, newOIDCSessionsTokenValidator(""))

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/oidc/sessions/user1", nil)

	router.ServeHTTP(response, request)

	assert.Equal(t, http.StatusUnauthorized, response.Code)
	assert.Equal(t, 0, storage.calls)
}

func TestOIDCSessionsAPI_ListSessionsSanitizesTokenKeys(t *testing.T) {
	const (
		userID           = "user1"
		sessionReference = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)

	storage, mock := newOIDCSessionsRedisStorage(t)
	d := newOIDCSessionsTestDeps(storage.redis)
	router := setupOIDCSessionsRouter(d, storage.TenantTokenStorages, newOIDCSessionsTokenValidator(
		definitions.ScopeAuthenticate,
		definitions.ScopeSecurity,
	))

	session := &idp.OIDCSession{
		ClientID:         "client-a",
		UserID:           userID,
		Username:         "alice",
		DisplayName:      "Alice Example",
		Scopes:           []string{"openid"},
		DynamicUserEpoch: idptest.SubjectEpochFloor,
	}

	sessionData, err := json.Marshal(session)
	if err != nil {
		t.Fatalf("marshal OIDC session: %v", err)
	}

	mock.ExpectSMembers(idptest.SubjectKey("test:", userID, "access_tokens")).SetVal([]string{sessionReference})
	mock.ExpectMGet(
		idptest.SubjectKey("test:", userID, "access_token:"+sessionReference),
		idptest.SubjectKey("test:", userID, "epoch"),
	).SetVal([]any{string(sessionData), nil})

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/oidc/sessions/"+userID, nil)
	request.Header.Set("Authorization", "Bearer management-token")

	router.ServeHTTP(response, request)

	assert.Equal(t, http.StatusOK, response.Code)
	assert.NotContains(t, response.Body.String(), sessionReference)
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestOIDCSessionsAPI_DeleteAllRequiresBackchannelAuth(t *testing.T) {
	storage := &oidcSessionsStorageSpy{}
	router := setupOIDCSessionsRouter(newOIDCSessionsTestDeps(nil), storage, newOIDCSessionsTokenValidator(""))

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/oidc/sessions/user1", nil)

	router.ServeHTTP(response, request)

	assert.Equal(t, http.StatusUnauthorized, response.Code)
	assert.Equal(t, 0, storage.calls)
}

func TestOIDCSessionsAPI_DeleteAllRejectsWrongScopeBeforeStorage(t *testing.T) {
	storage := &oidcSessionsStorageSpy{}
	router := setupOIDCSessionsRouter(newOIDCSessionsTestDeps(nil), storage, newOIDCSessionsTokenValidator(definitions.ScopeAuthenticate))

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/oidc/sessions/user1", nil)
	request.Header.Set("Authorization", "Bearer base-scope-token")

	router.ServeHTTP(response, request)

	assert.Equal(t, http.StatusForbidden, response.Code)
	assert.Equal(t, 0, storage.calls)
}

func TestOIDCSessionsAPI_DeleteSessionDoesNotCrossUserBoundary(t *testing.T) {
	const (
		pathUserID   = "alice-id"
		sessionToken = "opaque-session-reference"
	)

	storage, mock := newOIDCSessionsRedisStorage(t)
	d := newOIDCSessionsTestDeps(storage.redis)
	router := setupOIDCSessionsRouter(d, storage.TenantTokenStorages, newOIDCSessionsTokenValidator(
		definitions.ScopeAuthenticate,
		definitions.ScopeSecurity,
	))

	managementIDSum := sha256.Sum256([]byte("dynamic\x1f" + sessionToken))
	managementID := hex.EncodeToString(managementIDSum[:])

	mock.ExpectSMembers(idptest.SubjectKey("test:", pathUserID, "access_tokens")).SetVal(nil)

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/oidc/sessions/"+pathUserID+"/"+managementID, nil)
	request.Header.Set("Authorization", "Bearer management-token")

	router.ServeHTTP(response, request)

	assert.Equal(t, http.StatusNotFound, response.Code)
	assert.NoError(t, mock.ExpectationsWereMet())
}

type oidcSessionsRedisStorage struct {
	*idp.TenantTokenStorages
	redis rediscli.Client
}

type oidcSessionsStorageSpy struct {
	err      error
	sessions map[string]idp.TenantOIDCSession
	tenants  []string
	calls    int
}

// record counts a storage call and remembers its tenant selection.
func (s *oidcSessionsStorageSpy) record(tenant string) error {
	s.calls++
	s.tenants = append(s.tenants, tenant)

	return s.err
}

func (s *oidcSessionsStorageSpy) ListTenantUserSessions(_ context.Context, tenant string, _ string) (map[string]idp.TenantOIDCSession, error) {
	if err := s.record(tenant); err != nil {
		return nil, err
	}

	return s.sessions, nil
}

func (s *oidcSessionsStorageSpy) DeleteTenantUserSession(_ context.Context, tenant string, _ string, _ string) error {
	return s.record(tenant)
}

func (s *oidcSessionsStorageSpy) FlushTenantUserTokens(_ context.Context, tenant string, _ string) error {
	return s.record(tenant)
}

// TestOIDCSessionsAPI_RestrictsRequestsToTheNamedTenant passes the optional tenant query parameter to the storage of
// every route, answers an unknown tenant with 400 and labels each listed session with its tenant.
func TestOIDCSessionsAPI_RestrictsRequestsToTheNamedTenant(t *testing.T) {
	routes := []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: "/api/v1/oidc/sessions/user1"},
		{method: http.MethodDelete, path: "/api/v1/oidc/sessions/user1"},
		{method: http.MethodDelete, path: "/api/v1/oidc/sessions/user1/session-id"},
	}
	validator := newOIDCSessionsTokenValidator(definitions.ScopeAuthenticate, definitions.ScopeSecurity)

	for _, route := range routes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			storage := &oidcSessionsStorageSpy{}
			router := setupOIDCSessionsRouter(newOIDCSessionsTestDeps(nil), storage, validator)

			for _, query := range []string{"", "?tenant=acme"} {
				response := serveOIDCSessionsRequest(router, route.method, route.path+query)
				assert.Less(t, response.Code, http.StatusBadRequest, response.Body.String())
			}

			assert.Equal(t, []string{"", "acme"}, storage.tenants)

			storage.err = fmt.Errorf("%w %q", idp.ErrUnknownTokenTenant, "ghost")
			response := serveOIDCSessionsRequest(router, route.method, route.path+"?tenant=ghost")
			assert.Equal(t, http.StatusBadRequest, response.Code)
		})
	}

	storage := &oidcSessionsStorageSpy{sessions: map[string]idp.TenantOIDCSession{
		"session-id": {Tenant: "acme", Session: &idp.OIDCSession{ClientID: "client", UserID: "user1"}},
	}}
	response := serveOIDCSessionsRequest(setupOIDCSessionsRouter(newOIDCSessionsTestDeps(nil), storage, validator), http.MethodGet, "/api/v1/oidc/sessions/user1")
	assert.Contains(t, response.Body.String(), `"tenant":"acme"`)
}

// serveOIDCSessionsRequest sends one authenticated management request through router.
func serveOIDCSessionsRequest(router http.Handler, method string, target string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(method, target, nil)
	request.Header.Set("Authorization", "Bearer management-token")

	router.ServeHTTP(response, request)

	return response
}

// newOIDCSessionsRedisStorage creates a mocked Redis-backed token storage fixture of the default tenant.
func newOIDCSessionsRedisStorage(t testing.TB) (*oidcSessionsRedisStorage, redismock.ClientMock) {
	t.Helper()

	db, mock := redismock.NewClientMock()
	redisClient := rediscli.NewTestClient(db)
	cfg := &config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "test:"}}}

	return &oidcSessionsRedisStorage{
		TenantTokenStorages: idp.NewTenantTokenStorages(redisClient, cfg),
		redis:               redisClient,
	}, mock
}

// newOIDCSessionsTestDeps builds the handler dependencies needed by route tests.
func newOIDCSessionsTestDeps(redisClient rediscli.Client) *deps.Deps {
	return &deps.Deps{
		Logger: log.GetLogger(),
		Redis:  redisClient,
		Cfg:    &config.FileSettings{Server: &config.ServerSection{}},
	}
}

type oidcSessionsTokenValidator struct {
	scope string
}

// newOIDCSessionsTokenValidator returns static bearer-token claims for route tests.
func newOIDCSessionsTokenValidator(scopes ...string) *oidcSessionsTokenValidator {
	return &oidcSessionsTokenValidator{scope: joinOIDCSessionsScopes(scopes)}
}

// ValidateToken returns the configured static claims without parsing token material.
func (v *oidcSessionsTokenValidator) ValidateToken(context.Context, string) (jwt.MapClaims, error) {
	return jwt.MapClaims{
		"aud":                      definitions.AudienceBackchannelAPI,
		definitions.ClaimClientID:  "oidc-session-client",
		"scope":                    v.scope,
		"sub":                      "oidc-session-client",
		definitions.ClaimTokenType: definitions.TokenTypeAccessToken,
	}, nil
}

// joinOIDCSessionsScopes renders a deterministic OAuth scope claim for tests.
func joinOIDCSessionsScopes(scopes []string) string {
	result := ""

	for _, scope := range scopes {
		if result != "" {
			result += " "
		}

		result += scope
	}

	return result
}

// TestOIDCSessionsAPI_SeparatesReadFromWriteScope verifies that the security read scope only lists sessions, the
// security write scope only deletes them, and the wider security scope still does both.
func TestOIDCSessionsAPI_SeparatesReadFromWriteScope(t *testing.T) {
	tests := []struct {
		scope      string
		method     string
		wantStored bool
	}{
		{scope: definitions.ScopeSecurityRead, method: http.MethodGet, wantStored: true},
		{scope: definitions.ScopeSecurityRead, method: http.MethodDelete},
		{scope: definitions.ScopeSecurityWrite, method: http.MethodDelete, wantStored: true},
		{scope: definitions.ScopeSecurityWrite, method: http.MethodGet},
		{scope: definitions.ScopeSecurity, method: http.MethodGet, wantStored: true},
		{scope: definitions.ScopeSecurity, method: http.MethodDelete, wantStored: true},
	}

	for _, tt := range tests {
		t.Run(tt.method+" with "+tt.scope, func(t *testing.T) {
			storage := &oidcSessionsStorageSpy{}
			router := setupOIDCSessionsRouter(newOIDCSessionsTestDeps(nil), storage, newOIDCSessionsTokenValidator(tt.scope))

			response := httptest.NewRecorder()
			request := httptest.NewRequest(tt.method, "/api/v1/oidc/sessions/user1", nil)
			request.Header.Set("Authorization", "Bearer scoped-token")

			router.ServeHTTP(response, request)

			assert.Equal(t, !tt.wantStored, response.Code == http.StatusForbidden, response.Body.String())
			assert.Equal(t, tt.wantStored, storage.calls > 0)
		})
	}
}

// TestOIDCSessionsAPI_PinnedListenerUsesItsTenant is the reproducer for session management on a pinned listener: every
// route acts on the pinned tenant, whatever the tenant query parameter names or omits.
func TestOIDCSessionsAPI_PinnedListenerUsesItsTenant(t *testing.T) {
	routes := []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: "/api/v1/oidc/sessions/user1"},
		{method: http.MethodDelete, path: "/api/v1/oidc/sessions/user1"},
		{method: http.MethodDelete, path: "/api/v1/oidc/sessions/user1/session-id"},
	}
	validator := newOIDCSessionsTokenValidator(definitions.ScopeAuthenticate, definitions.ScopeSecurity)

	for _, route := range routes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			storage := &oidcSessionsStorageSpy{}
			router := setupOIDCSessionsRouter(newOIDCSessionsTestDeps(nil), storage, validator,
				tenancy.Middleware(tenancy.Scope{Listener: "mail-acme", Tenant: "acme", Pinned: true}))

			for _, query := range []string{"", "?tenant=default", "?tenant=ghost"} {
				response := serveOIDCSessionsRequest(router, route.method, route.path+query)
				assert.Less(t, response.Code, http.StatusBadRequest, response.Body.String())
			}

			assert.Equal(t, []string{"acme", "acme", "acme"}, storage.tenants)
		})
	}
}
