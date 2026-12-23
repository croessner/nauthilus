// Copyright (C) 2024 Christian Rößner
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

package lualib

import (
	"testing"

	lua "github.com/croessner/gopher-lua-jit"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

func TestSetStatusMessage(t *testing.T) {
	testCases := []struct {
		name          string
		initialStatus *string
		newStatus     string
	}{
		{
			name:          "NilInitialStatus",
			initialStatus: nil,
			newStatus:     "Testing status message",
		},
		{
			name:          "NonNilInitialStatus",
			initialStatus: new("Initial status message"),
			newStatus:     "New status message",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			L := lua.NewState()

			defer L.Close()

			L.Push(lua.LString(tc.newStatus))

			lFunc := SetStatusMessage(&tc.initialStatus)
			lFunc(L)

			if tc.initialStatus == nil || *tc.initialStatus != tc.newStatus {
				t.Errorf("expected status to be %s, got %s", tc.newStatus, *tc.initialStatus)
			}
		})
	}
}

func TestCommonRequestResetIDPFields(t *testing.T) {
	cr := &CommonRequest{
		GrantType:               "authorization_code",
		OIDCClientName:          "Test Client",
		OIDCClientSource:        "dcr",
		RedirectURI:             "https://example.com/callback",
		MFAMethod:               "totp",
		MFACompleted:            true,
		RequestedScopes:         []string{"openid", "profile"},
		UserGroups:              []string{"admins"},
		AllowedClientScopes:     []string{"openid", "email"},
		AllowedClientGrantTypes: []string{"authorization_code"},
	}

	cr.Reset()

	if cr.GrantType != "" {
		t.Errorf("expected GrantType to be empty, got %q", cr.GrantType)
	}

	if cr.OIDCClientName != "" {
		t.Errorf("expected OIDCClientName to be empty, got %q", cr.OIDCClientName)
	}

	if cr.OIDCClientSource != "" {
		t.Errorf("expected OIDCClientSource to be empty, got %q", cr.OIDCClientSource)
	}

	if cr.RedirectURI != "" {
		t.Errorf("expected RedirectURI to be empty, got %q", cr.RedirectURI)
	}

	if cr.MFAMethod != "" {
		t.Errorf("expected MFAMethod to be empty, got %q", cr.MFAMethod)
	}

	if cr.MFACompleted {
		t.Error("expected MFACompleted to be false")
	}

	if cr.RequestedScopes != nil {
		t.Errorf("expected RequestedScopes to be nil, got %v", cr.RequestedScopes)
	}

	if cr.UserGroups != nil {
		t.Errorf("expected UserGroups to be nil, got %v", cr.UserGroups)
	}

	if cr.AllowedClientScopes != nil {
		t.Errorf("expected AllowedClientScopes to be nil, got %v", cr.AllowedClientScopes)
	}

	if cr.AllowedClientGrantTypes != nil {
		t.Errorf("expected AllowedClientGrantTypes to be nil, got %v", cr.AllowedClientGrantTypes)
	}
}

func TestCommonRequestCloneForPostActionOwnsMutableInputs(t *testing.T) {
	statusMessage := "accepted"
	usedBackendAddr := "192.0.2.10"
	usedBackendPort := 389
	original := CommonRequest{
		BackendServers:          []*config.BackendServer{{Host: "backend.example.test"}},
		TOTPRecoveryCodes:       []string{"code-1"},
		RequestedScopes:         []string{"openid"},
		UserGroups:              []string{"users"},
		AllowedClientScopes:     []string{"profile"},
		AllowedClientGrantTypes: []string{"authorization_code"},
		Password:                []byte("secret"),
		StatusMessage:           &statusMessage,
		UsedBackendAddr:         &usedBackendAddr,
		UsedBackendPort:         &usedBackendPort,
	}

	clone := original.CloneForPostAction()
	original.BackendServers[0].Host = "mutated.example.test"
	original.TOTPRecoveryCodes[0] = "mutated"
	original.RequestedScopes[0] = "mutated"
	original.UserGroups[0] = "mutated"
	original.AllowedClientScopes[0] = "mutated"
	original.AllowedClientGrantTypes[0] = "mutated"
	original.Password[0] = 'X'
	statusMessage = "mutated"
	usedBackendAddr = "198.51.100.1"
	usedBackendPort = 636

	if clone.BackendServers[0].Host != "backend.example.test" {
		t.Fatalf("cloned request reused backend server pointer: %#v", clone.BackendServers)
	}

	if clone.TOTPRecoveryCodes[0] != "code-1" || clone.RequestedScopes[0] != "openid" || clone.UserGroups[0] != "users" {
		t.Fatalf("cloned request reused caller slices: %#v", clone)
	}

	if clone.AllowedClientScopes[0] != "profile" || clone.AllowedClientGrantTypes[0] != "authorization_code" {
		t.Fatalf("cloned request reused client configuration slices: %#v", clone)
	}

	if string(clone.Password) != "secret" || *clone.StatusMessage != "accepted" || *clone.UsedBackendAddr != "192.0.2.10" || *clone.UsedBackendPort != 389 {
		t.Fatalf("cloned request reused mutable values: %#v", clone)
	}
}

func TestCommonRequestSetupRequestIDPFields(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	request := L.NewTable()
	idpSetupRequestFixture().SetupRequest(L, nil, request)

	assertCommonRequestIDPStrings(t, request)
	assertCommonRequestMFACompleted(t, request)
	assertCommonRequestIDPSlices(t, request)
}

// idpSetupRequestFixture returns a request with all IDP-specific fields populated.
func idpSetupRequestFixture() *CommonRequest {
	return &CommonRequest{
		GrantType:               "authorization_code",
		OIDCClientName:          "My App",
		OIDCClientSource:        "managed",
		RedirectURI:             "https://app.example.com/cb",
		MFAMethod:               "webauthn",
		MFACompleted:            true,
		RequestedScopes:         []string{"openid", "profile", "email"},
		UserGroups:              []string{"developers", "admins"},
		AllowedClientScopes:     []string{"openid", "profile", "email", "groups"},
		AllowedClientGrantTypes: []string{"authorization_code", "refresh_token"},
	}
}

type luaStringExpectation struct {
	key      string
	expected string
}

// commonRequestIDPStringExpectations returns the expected scalar IDP Lua fields.
func commonRequestIDPStringExpectations() []luaStringExpectation {
	return []luaStringExpectation{
		{definitions.LuaRequestGrantType, "authorization_code"},
		{definitions.LuaRequestOIDCClientName, "My App"},
		{definitions.LuaRequestOIDCClientSource, "managed"},
		{definitions.LuaRequestRedirectURI, "https://app.example.com/cb"},
		{definitions.LuaRequestMFAMethod, "webauthn"},
	}
}

// assertCommonRequestIDPStrings verifies scalar IDP fields in the Lua request table.
func assertCommonRequestIDPStrings(t *testing.T, request *lua.LTable) {
	t.Helper()

	for _, st := range commonRequestIDPStringExpectations() {
		val := request.RawGetString(st.key)

		if val.String() != st.expected {
			t.Errorf("key %q: expected %q, got %q", st.key, st.expected, val.String())
		}
	}
}

// assertCommonRequestMFACompleted verifies the MFA completion flag in the Lua request table.
func assertCommonRequestMFACompleted(t *testing.T, request *lua.LTable) {
	t.Helper()

	mfaVal := request.RawGet(lua.LString(definitions.LuaRequestMFACompleted))
	if mfaVal != lua.LTrue {
		t.Errorf("expected MFACompleted to be true, got %v", mfaVal)
	}
}

type luaSliceExpectation struct {
	key      string
	expected []string
}

// commonRequestIDPSliceExpectations returns the expected table-backed IDP Lua fields.
func commonRequestIDPSliceExpectations() []luaSliceExpectation {
	return []luaSliceExpectation{
		{definitions.LuaRequestRequestedScopes, []string{"openid", "profile", "email"}},
		{definitions.LuaRequestUserGroups, []string{"developers", "admins"}},
		{definitions.LuaRequestAllowedClientScopes, []string{"openid", "profile", "email", "groups"}},
		{definitions.LuaRequestAllowedClientGrantTypes, []string{"authorization_code", "refresh_token"}},
	}
}

// assertCommonRequestIDPSlices verifies table-backed IDP fields in the Lua request table.
func assertCommonRequestIDPSlices(t *testing.T, request *lua.LTable) {
	t.Helper()

	for _, st := range commonRequestIDPSliceExpectations() {
		tbl, ok := request.RawGetString(st.key).(*lua.LTable)
		if !ok {
			t.Errorf("key %q: expected table, got %T", st.key, request.RawGetString(st.key))

			continue
		}

		idx := 0

		tbl.ForEach(func(_ lua.LValue, v lua.LValue) {
			if idx < len(st.expected) && v.String() != st.expected[idx] {
				t.Errorf("key %q[%d]: expected %q, got %q", st.key, idx, st.expected[idx], v.String())
			}

			idx++
		})

		if idx != len(st.expected) {
			t.Errorf("key %q: expected %d elements, got %d", st.key, len(st.expected), idx)
		}
	}
}

func TestCommonRequestSetupRequestIDPFieldsEmpty(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	cr := &CommonRequest{}

	request := L.NewTable()
	cr.SetupRequest(L, nil, request)

	// Empty string fields should be present but empty
	if val := request.RawGetString(definitions.LuaRequestGrantType); val.String() != "" {
		t.Errorf("expected empty GrantType, got %q", val.String())
	}

	// MFACompleted should be false
	mfaVal := request.RawGet(lua.LString(definitions.LuaRequestMFACompleted))
	if mfaVal != lua.LFalse {
		t.Errorf("expected MFACompleted to be false, got %v", mfaVal)
	}

	// Slice fields should be empty tables
	tbl, ok := request.RawGetString(definitions.LuaRequestRequestedScopes).(*lua.LTable)
	if !ok {
		t.Fatalf("expected table for RequestedScopes, got %T", request.RawGetString(definitions.LuaRequestRequestedScopes))
	}

	if tbl.Len() != 0 {
		t.Errorf("expected empty RequestedScopes table, got length %d", tbl.Len())
	}
}

func TestCommonRequestPoolIDPFields(t *testing.T) {
	cr := GetCommonRequest()
	cr.GrantType = "device_code"
	cr.MFACompleted = true
	cr.RequestedScopes = []string{"openid"}
	cr.AllowedClientGrantTypes = []string{"device_code"}

	PutCommonRequest(cr)

	// After returning to pool, fields should be reset
	cr2 := GetCommonRequest()

	if cr2.GrantType != "" {
		t.Errorf("expected GrantType to be empty after pool return, got %q", cr2.GrantType)
	}

	if cr2.MFACompleted {
		t.Error("expected MFACompleted to be false after pool return")
	}

	if cr2.RequestedScopes != nil {
		t.Errorf("expected RequestedScopes to be nil after pool return, got %v", cr2.RequestedScopes)
	}

	PutCommonRequest(cr2)
}

func TestCommonRequestSetupRequestEnvironmentRejected(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	cr := &CommonRequest{EnvironmentRejected: true}
	request := L.NewTable()

	cr.SetupRequest(L, nil, request)

	val := request.RawGet(lua.LString(definitions.LuaRequestEnvironmentRejected))
	if val != lua.LTrue {
		t.Fatalf("expected environment_rejected to be true, got %v", val)
	}
}

func TestCommonRequestResetEnvironmentRejected(t *testing.T) {
	cr := &CommonRequest{EnvironmentRejected: true}

	cr.Reset()

	if cr.EnvironmentRejected {
		t.Fatal("expected EnvironmentRejected to be false after reset")
	}
}

func TestCommonRequestSetupRequestStageExpectedFlags(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	cr := &CommonRequest{
		EnvironmentStageExpected: true,
		SubjectStageExpected:     false,
	}
	request := L.NewTable()

	cr.SetupRequest(L, nil, request)

	environmentVal := request.RawGet(lua.LString(definitions.LuaRequestEnvironmentStageExpected))
	if environmentVal != lua.LTrue {
		t.Fatalf("expected environment_stage_expected to be true, got %v", environmentVal)
	}

	subjectVal := request.RawGet(lua.LString(definitions.LuaRequestSubjectStageExpected))
	if subjectVal != lua.LFalse {
		t.Fatalf("expected subject_stage_expected to be false, got %v", subjectVal)
	}
}

func TestCommonRequestSetupRequestIncludesAuthLoginAttempt(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	cr := &CommonRequest{AuthLoginAttempt: 4}
	request := L.NewTable()

	cr.SetupRequest(L, nil, request)

	val := request.RawGetString(definitions.LuaRequestAuthLoginAttempt)
	if val != lua.LNumber(4) {
		t.Fatalf("expected auth_login_attempt to be 4, got %v", val)
	}
}

func TestCommonRequestResetAuthLoginAttempt(t *testing.T) {
	cr := &CommonRequest{AuthLoginAttempt: 4}

	cr.Reset()

	if cr.AuthLoginAttempt != 0 {
		t.Fatalf("expected AuthLoginAttempt to be 0 after reset, got %d", cr.AuthLoginAttempt)
	}
}

func TestCommonRequestResetStageExpectedFlags(t *testing.T) {
	cr := &CommonRequest{
		EnvironmentStageExpected: true,
		SubjectStageExpected:     true,
	}

	cr.Reset()

	if cr.EnvironmentStageExpected {
		t.Fatal("expected EnvironmentStageExpected to be false after reset")
	}

	if cr.SubjectStageExpected {
		t.Fatal("expected SubjectStageExpected to be false after reset")
	}
}

// requestTableRuntimeFields is the number of fields a runtime adds to a request table besides SetupRequest.
const requestTableRuntimeFields = 8

func TestRequestTableHasRoomForTheRequestFields(t *testing.T) {
	requests := map[string]*CommonRequest{
		"empty":     {},
		"populated": idpSetupRequestFixture(),
	}

	for name, commonRequest := range requests {
		t.Run(name, func(t *testing.T) {
			L := lua.NewState()
			defer L.Close()

			request := NewRequestTable(L)

			commonRequest.SetupRequest(L, nil, request)

			fields := 0

			request.ForEach(func(lua.LValue, lua.LValue) {
				fields++
			})

			if fields == 0 {
				t.Fatal("expected SetupRequest to write request fields")
			}

			if fields+requestTableRuntimeFields > requestTableCapacity {
				t.Fatalf("SetupRequest writes %d fields; raise requestTableCapacity (%d)", fields, requestTableCapacity)
			}
		})
	}
}
