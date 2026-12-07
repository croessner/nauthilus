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

package mfa_backchannel

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/openapi/requesttest"
	"github.com/gin-gonic/gin"
)

const (
	devicesContractListPath   = "/api/v1/mfa-backchannel/webauthn/devices/list"
	devicesContractDeletePath = "/api/v1/mfa-backchannel/webauthn/devices"
	devicesContractSecret     = "synthetic-device-secret"
)

func TestWebAuthnDeviceRequestsMatchOpenAPIContract(t *testing.T) {
	requesttest.AssertCases(t, requesttest.NewManagementValidator(t), []requesttest.Case{
		{
			Name:      "list accepts a username and backend selection",
			Request:   requesttest.NewJSONRequest(http.MethodPost, devicesContractListPath, `{"username":"alice","backend":"ldap","backend_name":"corp"}`),
			WantValid: true,
		},
		{
			Name:      "delete accepts one device",
			Request:   requesttest.NewJSONRequest(http.MethodDelete, devicesContractDeletePath, `{"username":"alice","device_id":"AQ"}`),
			WantValid: true,
		},
		{
			Name:      "delete accepts every device",
			Request:   requesttest.NewJSONRequest(http.MethodDelete, devicesContractDeletePath, `{"username":"alice","all":true}`),
			WantValid: true,
		},
		{
			Name:              "list rejects a missing username",
			Request:           requesttest.NewJSONRequest(http.MethodPost, devicesContractListPath, `{}`),
			WantErrorContains: "username",
		},
		{
			Name:      "delete accepts the backend type in any case",
			Request:   requesttest.NewJSONRequest(http.MethodDelete, devicesContractDeletePath, `{"username":"alice","all":true,"backend":"LDAP"}`),
			WantValid: true,
		},
		{
			Name: "list rejects unknown fields",
			Request: requesttest.NewJSONRequest(
				http.MethodPost, devicesContractListPath, `{"username":"alice","password":"`+devicesContractSecret+`"}`,
			),
			WantErrorContains:        "password",
			ForbiddenErrorSubstrings: []string{devicesContractSecret},
		},
	})
}

// deviceResponseContractCase serves one device management response for OpenAPI response validation.
type deviceResponseContractCase struct {
	name    string
	method  string
	path    string
	body    string
	respond func(ctx *gin.Context)
}

func TestWebAuthnDeviceResponsesMatchOpenAPIContract(t *testing.T) {
	validator := requesttest.NewManagementValidator(t)
	cases := []deviceResponseContractCase{
		{
			name: "device list", method: http.MethodPost, path: devicesContractListPath, body: `{"username":"alice"}`,
			respond: func(ctx *gin.Context) {
				writeWebAuthnDeviceList(ctx, devicesOf(newFakeCredentialStore()), "alice")
			},
		},
		{
			name: "deletion", method: http.MethodDelete, path: devicesContractDeletePath, body: `{"username":"alice","all":true}`,
			respond: func(ctx *gin.Context) {
				writeWebAuthnDeviceDeletion(ctx, devicesOf(newFakeCredentialStore()), webAuthnDeviceRequest{All: true})
			},
		},
		{
			name: "unknown device", method: http.MethodDelete, path: devicesContractDeletePath, body: `{"username":"alice","device_id":"Aw"}`,
			respond: func(ctx *gin.Context) {
				writeWebAuthnDeviceDeletion(ctx, devicesOf(newFakeCredentialStore()), webAuthnDeviceRequest{DeviceID: "Aw"})
			},
		},
		{
			name: "backend failure", method: http.MethodDelete, path: devicesContractDeletePath, body: `{"username":"alice","all":true}`,
			respond: func(ctx *gin.Context) {
				store := newFakeCredentialStore()
				store.deleteErr = errors.New("backend down")

				writeWebAuthnDeviceDeletion(ctx, devicesOf(store), webAuthnDeviceRequest{All: true})
			},
		},
		{
			name: "admission failure", method: http.MethodDelete, path: devicesContractDeletePath, body: `{"username":"alice","all":true}`,
			respond: respondWithDeviceAdmissionFailure,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := requesttest.NewJSONRequest(tc.method, tc.path, tc.body)
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = request

			tc.respond(ctx)

			requesttest.AssertRecorderResponse(t, validator, request, recorder, requesttest.ResponseValidation{
				ExpectedMediaType: "application/json",
			})
		})
	}
}

// respondWithDeviceAdmissionFailure serves a deletion whose admitted identity lives in another backend than the
// requested default Lua backend.
func respondWithDeviceAdmissionFailure(ctx *gin.Context) {
	handler := newRecordingMFABackchannelHandler(&recordingMFABackchannelApplication{outcome: &core.AuthOutcome{
		Decision: core.AuthDecisionOK, Account: "alice", Protocol: definitions.ProtoIDP,
		Backend: definitions.BackendLDAP, BackendName: definitions.DefaultBackendName,
	}})

	ctx.Set(definitions.CtxGUIDKey, "devices-contract")
	ctx.Set(definitions.CtxServiceKey, definitions.ServIDP)
	ctx.Set(definitions.CtxDataExchangeKey, lualib.NewContext())

	handler.DeleteWebAuthnDevices(ctx)
}
