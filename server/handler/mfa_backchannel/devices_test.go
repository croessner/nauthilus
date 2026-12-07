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
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/core"
	handlerdeps "github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
)

// fakeCredentialStore holds WebAuthn credentials in memory and records deletions.
type fakeCredentialStore struct {
	getErr      error
	deleteErr   error
	credentials []mfa.PersistentCredential
	deleted     [][]byte
}

// GetWebAuthnCredentials returns the stored credentials.
func (s *fakeCredentialStore) GetWebAuthnCredentials(*core.AuthState) ([]mfa.PersistentCredential, error) {
	return s.credentials, s.getErr
}

// DeleteWebAuthnCredential removes the credential with the same ID.
func (s *fakeCredentialStore) DeleteWebAuthnCredential(_ *core.AuthState, credential *mfa.PersistentCredential) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}

	s.deleted = append(s.deleted, credential.ID)

	return nil
}

// newFakeCredentialStore returns a store with two named credentials.
func newFakeCredentialStore() *fakeCredentialStore {
	return &fakeCredentialStore{credentials: []mfa.PersistentCredential{
		{Credential: webauthn.Credential{ID: []byte{0x01}}, Name: "laptop"},
		{Credential: webauthn.Credential{ID: []byte{0x02}}, Name: "phone"},
	}}
}

func TestWebAuthnDevicesListDescribesEveryCredential(t *testing.T) {
	devices := webAuthnDevices{store: newFakeCredentialStore()}

	listed, err := devices.list()
	if err != nil {
		t.Fatalf("list() error = %v", err)
	}

	if len(listed) != 2 || listed[0].ID != "AQ" || listed[0].Name != "laptop" || listed[1].ID != "Ag" {
		t.Fatalf("list() = %#v", listed)
	}
}

func TestWebAuthnDevicesDeleteOneMatchesTheCredentialID(t *testing.T) {
	store := newFakeCredentialStore()
	devices := webAuthnDevices{store: store}

	if err := devices.deleteOne("Ag"); err != nil {
		t.Fatalf("deleteOne(Ag) error = %v", err)
	}

	if len(store.deleted) != 1 || !bytes.Equal(store.deleted[0], []byte{0x02}) {
		t.Fatalf("deleted = %x, want only credential 02", store.deleted)
	}

	if err := devices.deleteOne("Aw"); !errors.Is(err, errWebAuthnDeviceNotFound) {
		t.Fatalf("deleteOne(unknown) error = %v, want errWebAuthnDeviceNotFound", err)
	}

	if err := devices.deleteOne("+/"); !errors.Is(err, mfa.ErrInvalidWebAuthnDeviceID) {
		t.Fatalf("deleteOne(invalid) error = %v, want ErrInvalidWebAuthnDeviceID", err)
	}
}

func TestWebAuthnDevicesDeleteAllRemovesEveryCredential(t *testing.T) {
	store := newFakeCredentialStore()
	devices := webAuthnDevices{store: store}

	deleted, err := devices.deleteAll()
	if err != nil || deleted != 2 || len(store.deleted) != 2 {
		t.Fatalf("deleteAll() = %d, %v; deleted %x", deleted, err, store.deleted)
	}

	store.deleteErr = errors.New("backend down")

	if deleted, err = devices.deleteAll(); err == nil || deleted != 0 {
		t.Fatalf("deleteAll() with failing backend = %d, %v; want an error", deleted, err)
	}
}

func TestWebAuthnDeviceRequestValidation(t *testing.T) {
	cases := []struct {
		name    string
		request webAuthnDeviceRequest
		list    bool
		wantErr bool
	}{
		{name: "list needs a username", list: true, wantErr: true},
		{name: "list", request: webAuthnDeviceRequest{Username: "alice"}, list: true},
		{name: "list refuses a device selection", request: webAuthnDeviceRequest{Username: "alice", All: true}, list: true, wantErr: true},
		{name: "delete needs a selection", request: webAuthnDeviceRequest{Username: "alice"}, wantErr: true},
		{name: "delete refuses both selections", request: webAuthnDeviceRequest{Username: "alice", DeviceID: "AQ", All: true}, wantErr: true},
		{name: "delete one", request: webAuthnDeviceRequest{Username: "alice", DeviceID: "AQ"}},
		{name: "delete all", request: webAuthnDeviceRequest{Username: "alice", All: true}},
		{name: "delete needs a username", request: webAuthnDeviceRequest{All: true}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			validate := validateWebAuthnDeviceDeletion
			if tc.list {
				validate = validateWebAuthnDeviceList
			}

			if got := validate(tc.request); (got != "") != tc.wantErr {
				t.Fatalf("validation message = %q, want error %t", got, tc.wantErr)
			}
		})
	}
}

func TestWebAuthnDeviceEndpointsRejectInvalidRequestsBeforeBackendAccess(t *testing.T) {
	handler := New(&handlerdeps.Deps{})
	cases := []struct {
		name    string
		serve   gin.HandlerFunc
		method  string
		body    string
		message string
	}{
		{name: "list without username", serve: handler.ListWebAuthnDevices, method: http.MethodPost, body: `{}`, message: mfaBackchannelUsernameRequired},
		{name: "list with invalid JSON", serve: handler.ListWebAuthnDevices, method: http.MethodPost, body: `{`, message: mfaBackchannelInvalidJSON},
		{name: "delete without selection", serve: handler.DeleteWebAuthnDevices, method: http.MethodDelete, body: `{"username":"alice"}`, message: mfaBackchannelDeviceSelectionRequired},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			response := performRequest(t, tc.serve, tc.method, "/api/v1/mfa-backchannel/webauthn/devices", tc.body)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", response.Code)
			}

			assertResponseField(t, response, mfaBackchannelResponseKeyError, tc.message)
		})
	}
}

func TestWriteWebAuthnDeviceDeletionMapsOutcomes(t *testing.T) {
	cases := []struct {
		name       string
		request    webAuthnDeviceRequest
		store      *fakeCredentialStore
		wantStatus int
	}{
		{name: "one device", request: webAuthnDeviceRequest{DeviceID: "AQ"}, store: newFakeCredentialStore(), wantStatus: http.StatusOK},
		{name: "unknown device", request: webAuthnDeviceRequest{DeviceID: "Aw"}, store: newFakeCredentialStore(), wantStatus: http.StatusNotFound},
		{name: "invalid device ID", request: webAuthnDeviceRequest{DeviceID: "+"}, store: newFakeCredentialStore(), wantStatus: http.StatusBadRequest},
		{name: "every device", request: webAuthnDeviceRequest{All: true}, store: newFakeCredentialStore(), wantStatus: http.StatusOK},
		{name: "backend failure", request: webAuthnDeviceRequest{All: true}, store: &fakeCredentialStore{getErr: errors.New("down")}, wantStatus: http.StatusInternalServerError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)

			writeWebAuthnDeviceDeletion(ctx, webAuthnDevices{store: tc.store}, tc.request)

			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", recorder.Code, tc.wantStatus, recorder.Body.String())
			}
		})
	}
}

func TestWriteWebAuthnDeviceListReturnsDevices(t *testing.T) {
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)

	writeWebAuthnDeviceList(ctx, webAuthnDevices{store: newFakeCredentialStore()}, "alice")

	var payload struct {
		Username string               `json:"username"`
		Devices  []mfa.WebAuthnDevice `json:"devices"`
	}

	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode list response: %v", err)
	}

	if recorder.Code != http.StatusOK || payload.Username != "alice" || len(payload.Devices) != 2 {
		t.Fatalf("list response = %d %s", recorder.Code, recorder.Body.String())
	}
}

// assertResponseField fails unless the JSON response carries want in field.
func assertResponseField(t *testing.T, response *httptest.ResponseRecorder, field string, want string) {
	t.Helper()

	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if payload[field] != want {
		t.Fatalf("response %s = %v, want %q", field, payload[field], want)
	}
}
