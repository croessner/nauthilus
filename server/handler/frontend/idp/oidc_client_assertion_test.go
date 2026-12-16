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

package idp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	domainidp "github.com/croessner/nauthilus/v4/server/idp"
	"github.com/gin-gonic/gin"
)

// tokenRequest returns a request context for a form sent to the token endpoint, and what the handler answers.
func tokenRequest(form url.Values) (*gin.Context, *httptest.ResponseRecorder) {
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(form.Encode()))
	ctx.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	return ctx, recorder
}

// TestAssertionWithoutItsTypeIsRefused pins the answer to a client assertion that comes without its type: the
// request is refused as any other failed client authentication, and not left without an answer.
func TestAssertionWithoutItsTypeIsRefused(t *testing.T) {
	gin.SetMode(gin.TestMode)

	f := newManagedReaderFixture(t)
	handler := &OIDCHandler{deps: f.deps, idp: domainidp.NewNauthilusIDP(f.deps)}
	ctx, recorder := tokenRequest(url.Values{oidcParamClientID: {"portal"}, oidcParamClientAssertion: {"header.payload.signature"}})

	if _, ok := handler.authenticateOIDCTokenClient(ctx); ok {
		t.Fatal("an assertion without its type authenticated a client")
	}

	if recorder.Code != http.StatusUnauthorized || !strings.Contains(recorder.Body.String(), oidcErrorInvalidClient) {
		t.Fatalf("answer = %d %q, want 401 %s", recorder.Code, recorder.Body.String(), oidcErrorInvalidClient)
	}
}
