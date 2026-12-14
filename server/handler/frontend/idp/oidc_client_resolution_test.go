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
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	coreidp "github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/gin-gonic/gin"
)

// clientResolutionCase is one client ID with the answers of the two protocol entry points that resolve it.
type clientResolutionCase struct {
	expectStore     func(f *oidcIntrospectionTest)
	name            string
	clientID        string
	tokenStatus     int
	authorizeStatus int
	registration    bool
	found           bool
}

// clientResolutionCases lists what the token endpoint and the authorization endpoint answer for a client ID:
// an unknown client is the caller's mistake, a store that cannot answer is the server's.
func clientResolutionCases() []clientResolutionCase {
	const (
		registered = "dcr_registered-elsewhere"
		record     = `oidc:dcr:client:\{` + registered + `\}$`
	)

	return []clientResolutionCase{
		{name: "file client", clientID: "test-client", found: true},
		{name: "unknown client", clientID: "ghost", tokenStatus: http.StatusUnauthorized, authorizeStatus: http.StatusBadRequest},
		{
			name: "unknown client while registration is on", clientID: "ghost", registration: true,
			tokenStatus: http.StatusUnauthorized, authorizeStatus: http.StatusBadRequest,
		},
		{
			name: "registered ID while registration is off", clientID: registered,
			tokenStatus: http.StatusUnauthorized, authorizeStatus: http.StatusBadRequest,
		},
		{
			name: "unregistered dynamic client", clientID: registered, registration: true,
			expectStore:     func(f *oidcIntrospectionTest) { f.mock.Regexp().ExpectGet(record).RedisNil() },
			tokenStatus:     http.StatusUnauthorized,
			authorizeStatus: http.StatusBadRequest,
		},
		{
			name: "store failure", clientID: registered, registration: true,
			expectStore: func(f *oidcIntrospectionTest) {
				f.mock.Regexp().ExpectGet(record).SetErr(errors.New("connection refused"))
			},
			tokenStatus:     http.StatusServiceUnavailable,
			authorizeStatus: http.StatusServiceUnavailable,
		},
	}
}

// TestClientResolutionSeparatesUnknownClientsFromStoreFailures pins the answers of both entry points before and
// after client resolution moved behind the client registry.
func TestClientResolutionSeparatesUnknownClientsFromStoreFailures(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, test := range clientResolutionCases() {
		t.Run(test.name, func(t *testing.T) {
			f := newOIDCIntrospectionTest(t)
			f.handler.deps.Cfg.(*mockOIDCCfg).dynamicRegistration = test.registration

			tokenStatus, found := f.resolveAtTokenEndpoint(test)
			if found != test.found || (!found && tokenStatus != test.tokenStatus) {
				t.Fatalf("token endpoint: found = %v, status = %d; want found = %v, status = %d",
					found, tokenStatus, test.found, test.tokenStatus)
			}

			if test.found {
				return
			}

			if status := f.resolveAtAuthorizationEndpoint(test); status != test.authorizeStatus {
				t.Fatalf("authorization endpoint: status = %d, want %d", status, test.authorizeStatus)
			}

			if err := f.mock.ExpectationsWereMet(); err != nil {
				t.Fatalf("store expectations: %v", err)
			}
		})
	}
}

// resolveAtTokenEndpoint runs the client lookup of the token endpoint and returns its answer.
func (f *oidcIntrospectionTest) resolveAtTokenEndpoint(test clientResolutionCase) (int, bool) {
	if test.expectStore != nil {
		test.expectStore(f)
	}

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/oidc/token", nil)

	_, found := f.handler.findOIDCClient(ctx, test.clientID)

	return recorder.Code, found
}

// resolveAtAuthorizationEndpoint runs the request validation of the authorization endpoint for an unknown client.
func (f *oidcIntrospectionTest) resolveAtAuthorizationEndpoint(test clientResolutionCase) int {
	if test.expectStore != nil {
		test.expectStore(f)
	}

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/oidc/authorize", nil)

	f.handler.validateOIDCAuthorizeRequest(ctx, &oidcAuthorizeRequest{clientID: test.clientID})

	return recorder.Code
}

// failingOwner is a client resolver whose every answer is one error.
type failingOwner struct {
	err error
}

// Resolve returns the error of the owner.
func (o failingOwner) Resolve(context.Context, string) (*config.OIDCClient, error) {
	return nil, o.err
}

// TestClientResolutionTreatsEveryOwnerFailureAsTheServersFault covers what the registration prefix decided
// before: any owner that cannot answer yields 503, whatever the client ID looks like, and only a missing client
// is the caller's mistake.
func TestClientResolutionTreatsEveryOwnerFailureAsTheServersFault(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []clientResolutionCase{
		{
			name: "owner cannot answer", clientID: "managed-app",
			tokenStatus: http.StatusServiceUnavailable, authorizeStatus: http.StatusServiceUnavailable,
		},
		{
			name: "owner does not know the client", clientID: "managed-app",
			tokenStatus: http.StatusUnauthorized, authorizeStatus: http.StatusBadRequest,
		},
	}
	owners := []error{errors.New("store unavailable"), clientregistry.ErrNotFound}

	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newOIDCIntrospectionTest(t)
			f.handler.deps.ClientResolver = failingOwner{err: owners[index]}
			f.handler.idp = coreidp.NewNauthilusIDP(f.handler.deps)

			if status, found := f.resolveAtTokenEndpoint(test); found || status != test.tokenStatus {
				t.Fatalf("token endpoint: found = %v, status = %d; want status %d", found, status, test.tokenStatus)
			}

			if status := f.resolveAtAuthorizationEndpoint(test); status != test.authorizeStatus {
				t.Fatalf("authorization endpoint: status = %d, want %d", status, test.authorizeStatus)
			}
		})
	}
}
