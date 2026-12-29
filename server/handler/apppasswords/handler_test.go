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

package apppasswords

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	handlerdeps "github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/openapi/requesttest"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redismock/v9"
	"github.com/golang-jwt/jwt/v5"
)

const (
	testPath     = "/api/v1/app-passwords"
	testListPath = testPath + "/list"
	testAccount  = "alice"
	testUnknown  = "0123456789abcdef0123456789abcdef"
)

// lookupApplication answers identity lookups with one fixed outcome.
type lookupApplication struct {
	outcome *core.AuthOutcome
	err     error
	lookups []core.AuthInput
}

// Authenticate rejects password checks, which the administration never needs.
func (a *lookupApplication) Authenticate(context.Context, core.AuthInput) (*core.AuthOutcome, error) {
	return nil, errors.New("unexpected authentication")
}

// LookupIdentity records the request and returns the configured outcome.
func (a *lookupApplication) LookupIdentity(_ context.Context, input core.AuthInput) (*core.AuthOutcome, error) {
	a.lookups = append(a.lookups, input)

	return a.outcome, a.err
}

// ListAccounts rejects enumeration.
func (a *lookupApplication) ListAccounts(context.Context, core.AuthInput) (*core.ListAccountsOutcome, error) {
	return nil, errors.New("unexpected account listing")
}

// staticValidator accepts every token with fixed claims.
type staticValidator struct {
	claims jwt.MapClaims
}

// ValidateToken returns the fixed claims.
func (v staticValidator) ValidateToken(context.Context, string) (jwt.MapClaims, error) {
	return v.claims, nil
}

// adminWorld serves the routes behind bearer authentication with the named in-memory backend.
type adminWorld struct {
	application *lookupApplication
	cfg         *config.FileSettings
	router      *gin.Engine
	scope       string
}

// newAdminWorld finds the account in the in-memory backend of the given name.
func newAdminWorld(t *testing.T, backendName string) *adminWorld {
	t.Helper()
	gin.SetMode(gin.TestMode)

	world := &adminWorld{
		scope: definitions.ScopeAdmin,
		application: &lookupApplication{outcome: &core.AuthOutcome{
			Decision: core.AuthDecisionOK, Account: testAccount, Protocol: definitions.ProtoIDP,
			Backend: definitions.BackendTest, BackendName: backendName,
		}},
		cfg: &config.FileSettings{
			Server: &config.ServerSection{
				Redis:    config.Redis{Prefix: "app-passwords:"},
				OIDCAuth: config.OIDCAuth{Enabled: true},
				AppPasswords: config.AppPasswordsSection{
					Enabled: true, MaxPerAccount: 1,
					Areas: []config.AppPasswordArea{{Name: "mail", Protocols: []string{definitions.ProtoIMAP}}},
				},
			},
			IDP: &config.IDPSection{},
		},
	}
	db, _ := redismock.NewClientMock()
	world.router = gin.New()

	group := world.router.Group("/api/v1", func(ctx *gin.Context) {
		ctx.Set(definitions.CtxGUIDKey, "app-passwords")
		ctx.Set(definitions.CtxServiceKey, definitions.ServIDP)
		ctx.Set(definitions.CtxDataExchangeKey, lualib.NewContext())

		validator := staticValidator{claims: jwt.MapClaims{
			"aud": definitions.AudienceBackchannelAPI, "scope": world.scope, "sub": "admin",
			definitions.ClaimClientID: "admin", definitions.ClaimTokenType: definitions.TokenTypeAccessToken,
		}}

		if oidcbearer.AuthorizeBackchannelToken(ctx, validator, world.cfg, slog.Default()) {
			ctx.Next()
		}
	})

	New(&handlerdeps.Deps{
		Cfg: world.cfg, Env: config.NewTestEnvironmentConfig(), Logger: slog.Default(),
		Redis: rediscli.NewTestClient(db), AuthApplication: world.application,
	}).Register(group)

	return world
}

// call sends one request, checks it against the OpenAPI contract and returns the decoded answer.
func (w *adminWorld) call(t *testing.T, method string, path string, body string, wantStatus int) map[string]any {
	t.Helper()

	request := requesttest.NewJSONRequest(method, path, body)
	request.Header.Set("Authorization", "Bearer token")

	recorder := httptest.NewRecorder()
	w.router.ServeHTTP(recorder, request)

	if recorder.Code != wantStatus {
		t.Fatalf("%s %s %s: status = %d, want %d; answer %s", method, path, body, recorder.Code, wantStatus, recorder.Body)
	}

	if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("%s %s: Cache-Control = %q", method, path, got)
	}

	answer := map[string]any{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}

	requesttest.AssertRecorderResponse(t, requesttest.NewManagementValidator(t), request, recorder, requesttest.ResponseValidation{
		ExpectedMediaType: "application/json",
	})

	return answer
}

// TestAppPasswordAdministration creates, lists and deletes in the backend that the lookup found.
func TestAppPasswordAdministration(t *testing.T) {
	world := newAdminWorld(t, "app-password-admin")
	created := world.call(t, http.MethodPost, testPath, `{"username":"alice","name":"Phone","areas":["mail"],"expires":"2099-01-01T00:00:00Z"}`, http.StatusCreated)

	password, _ := created["password"].(string)
	if !apppassword.HasForm(secret.New(password)) {
		t.Fatal("the answer contains no valid app password")
	}

	described := created["app_password"].(map[string]any)
	if described["expires"] != "2099-01-01T00:00:00Z" || described["name"] != "Phone" {
		t.Fatalf("app password = %v", described)
	}

	listed := world.call(t, http.MethodPost, testListPath, `{"username":"alice"}`, http.StatusOK)

	encoded, _ := json.Marshal(listed)
	if len(listed["app_passwords"].([]any)) != 1 || strings.Contains(string(encoded), "hash") || strings.Contains(string(encoded), password) {
		t.Fatalf("list = %s", encoded)
	}

	world.call(t, http.MethodPost, testPath, `{"username":"alice","name":"Tablet","areas":["mail"]}`, http.StatusConflict)
	world.call(t, http.MethodDelete, testPath, `{"username":"alice","id":"`+testUnknown+`"}`, http.StatusNotFound)

	deleted := world.call(t, http.MethodDelete, testPath, `{"username":"alice","id":"`+described["id"].(string)+`"}`, http.StatusOK)
	if deleted["deleted"] != float64(1) {
		t.Fatalf("deletion = %v", deleted)
	}

	if empty := world.call(t, http.MethodDelete, testPath, `{"username":"alice","all":true}`, http.StatusOK); empty["deleted"] != float64(0) {
		t.Fatalf("deletion of nothing = %v", empty)
	}
}

// TestAppPasswordRequestsAreChecked refuses unclear requests before any lookup.
func TestAppPasswordRequestsAreChecked(t *testing.T) {
	world := newAdminWorld(t, "app-password-requests")

	for _, test := range []struct{ method, path, body string }{
		{http.MethodPost, testListPath, `{}`},
		{http.MethodPost, testListPath, `{"username":"alice","backend":"ldap"}`},
		{http.MethodPost, testListPath, `{"username":"alice"}{}`},
		{http.MethodPost, testListPath, `not json`},
		{http.MethodPost, testListPath, `{"username":"` + strings.Repeat("a", maxBodyBytes) + `"}`},
		{http.MethodDelete, testPath, `{"username":"alice"}`},
		{http.MethodDelete, testPath, `{"username":"alice","id":"","all":false}`},
		{http.MethodDelete, testPath, `{"username":"alice","id":"unknown"}`},
		{http.MethodDelete, testPath, `{"username":"alice","id":"` + testUnknown + `","all":true}`},
	} {
		world.call(t, test.method, test.path, test.body, http.StatusBadRequest)
	}

	if len(world.application.lookups) != 0 {
		t.Fatalf("lookups = %d, want none", len(world.application.lookups))
	}

	for _, body := range []string{
		`{"username":"alice","name":"","areas":["mail"]}`,
		`{"username":"alice","name":"Phone","areas":["files"]}`,
		`{"username":"alice","name":"Phone","areas":["mail"],"expires":"2001-01-01T00:00:00Z"}`,
	} {
		world.call(t, http.MethodPost, testPath, body, http.StatusBadRequest)
	}
}

// TestAppPasswordLookupFailures separates an unknown account from a failure, whose cause stays in the log.
func TestAppPasswordLookupFailures(t *testing.T) {
	world := newAdminWorld(t, "app-password-failures")
	body := `{"username":"alice"}`

	world.application.outcome = &core.AuthOutcome{Decision: core.AuthDecisionFail}
	world.call(t, http.MethodPost, testListPath, body, http.StatusNotFound)

	world.application.err = errors.New("ldap at 192.0.2.1 is down")
	if answer := world.call(t, http.MethodPost, testListPath, body, http.StatusInternalServerError); answer["error"] != messageInternal {
		t.Fatalf("answer = %v", answer)
	}

	world = newAdminWorld(t, "app-password-disabled")
	world.cfg.Server.AppPasswords.Enabled = false
	world.call(t, http.MethodPost, testListPath, body, http.StatusConflict)
}

// TestAppPasswordScopes keeps reading and changing apart.
func TestAppPasswordScopes(t *testing.T) {
	world := newAdminWorld(t, "app-password-scopes")

	for _, test := range []struct {
		scope  string
		method string
		path   string
		want   int
	}{
		{definitions.ScopeAppPasswordRead, http.MethodPost, testListPath, http.StatusBadRequest},
		{definitions.ScopeAppPasswordRead, http.MethodPost, testPath, http.StatusForbidden},
		{definitions.ScopeAppPasswordRead, http.MethodDelete, testPath, http.StatusForbidden},
		{definitions.ScopeAppPasswordWrite, http.MethodPost, testListPath, http.StatusForbidden},
		{definitions.ScopeAppPasswordWrite, http.MethodPost, testPath, http.StatusBadRequest},
		{definitions.ScopeAppPasswordWrite, http.MethodDelete, testPath, http.StatusBadRequest},
		{definitions.ScopeAuthenticate, http.MethodPost, testListPath, http.StatusForbidden},
	} {
		world.scope = test.scope
		world.call(t, test.method, test.path, `{}`, test.want)
	}
}
