//go:build auth_basic_endpoint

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

package backchannel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	handlerdeps "github.com/croessner/nauthilus/v4/server/handler/deps"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

// errBasicEndpointProbe ends a probed sign-in after the request reached the authentication service.
var errBasicEndpointProbe = errors.New("basic endpoint probe")

// countingAuthApplication counts the sign-ins that reach the authentication service.
type countingAuthApplication struct {
	calls atomic.Int32
}

// Authenticate counts the call and ends it with the probe error.
func (a *countingAuthApplication) Authenticate(context.Context, core.AuthInput) (*core.AuthOutcome, error) {
	a.calls.Add(1)

	return nil, errBasicEndpointProbe
}

// LookupIdentity counts the call and ends it with the probe error.
func (a *countingAuthApplication) LookupIdentity(context.Context, core.AuthInput) (*core.AuthOutcome, error) {
	a.calls.Add(1)

	return nil, errBasicEndpointProbe
}

// ListAccounts counts the call and ends it with the probe error.
func (a *countingAuthApplication) ListAccounts(context.Context, core.AuthInput) (*core.ListAccountsOutcome, error) {
	a.calls.Add(1)

	return nil, errBasicEndpointProbe
}

// TestBackchannelBasicEndpointTakesTheCredentialOfTheUser pins on the real route tree that the user sign-in route
// /api/v1/auth/basic hands the Basic header of the user, which is no backchannel credential, to the authentication
// service, while a deeper path is held to the backchannel check.
func TestBackchannelBasicEndpointTakesTheCredentialOfTheUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Cleanup(mdauth.SetCallerRejectionDelayForTest(time.Millisecond))

	application := &countingAuthApplication{}
	router := gin.New()
	router.Use(gin.Recovery())

	err := Setup(router, &handlerdeps.Deps{
		Cfg:             routeScopeConfig(),
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		AuthApplication: application,
	})
	if err != nil {
		t.Fatalf("backchannel setup failed: %v", err)
	}

	endpoint := definitions.APIV1PathPrefix + "/" + definitions.CatAuth + "/" + definitions.ServBasic

	signIn := httptest.NewRequest(http.MethodGet, endpoint, nil)
	signIn.SetBasicAuth("mailbox-user", "mailbox-password")
	router.ServeHTTP(httptest.NewRecorder(), signIn)

	assert.Equal(t, int32(1), application.calls.Load(), "the sign-in must reach the authentication service")

	deeper := httptest.NewRequest(http.MethodGet, endpoint+"/admin", nil)
	deeper.SetBasicAuth("mailbox-user", "mailbox-password")

	response := httptest.NewRecorder()
	router.ServeHTTP(response, deeper)

	assert.NotEqual(t, http.StatusInternalServerError, response.Code)
	assert.Equal(t, int32(1), application.calls.Load(), "a deeper path must not reach the authentication service")
}
