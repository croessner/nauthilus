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

package core

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/priorityqueue"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
)

func TestLuaGetWebAuthnCredentials(t *testing.T) {
	lm, auth, cred := setupWebAuthnCredentialTest(t)
	credBytes := mustMarshalPersistentCredential(t, cred)

	go func() {
		req := priorityqueue.LuaQueue.Pop("test")
		if req != nil {
			assert.Equal(t, definitions.LuaCommandGetWebAuthnCredentials, req.Command)

			if req.LuaReplyChan != nil {
				req.LuaReplyChan <- &lualib.LuaBackendResult{
					WebAuthnCredentials: []string{credBytes},
				}
			}
		}
	}()

	credentials, err := lm.GetWebAuthnCredentials(auth)
	assert.NoError(t, err)
	assert.Len(t, credentials, 1)
	assert.True(t, bytes.Equal(cred.ID, credentials[0].ID))
	assert.Equal(t, cred.Name, credentials[0].Name)
}

// TestLuaGetWebAuthnCredentialsSkipsUndecodableRecords keeps one damaged record from failing the whole lookup. Only
// the last record decided the result before, so a damaged record at the end hid every passkey of the user.
func TestLuaGetWebAuthnCredentialsSkipsUndecodableRecords(t *testing.T) {
	lm, auth, cred := setupWebAuthnCredentialTest(t)
	credBytes := mustMarshalPersistentCredential(t, cred)

	tests := []struct {
		name    string
		records []string
	}{
		{name: "damaged record last", records: []string{credBytes, "not-json"}},
		{name: "damaged record first", records: []string{"not-json", credBytes}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			go func() {
				req := priorityqueue.LuaQueue.Pop("test")
				if req != nil && req.LuaReplyChan != nil {
					req.LuaReplyChan <- &lualib.LuaBackendResult{WebAuthnCredentials: test.records}
				}
			}()

			credentials, err := lm.GetWebAuthnCredentials(auth)
			assert.NoError(t, err)

			if assert.Len(t, credentials, 1) {
				assert.True(t, bytes.Equal(cred.ID, credentials[0].ID))
			}
		})
	}
}

// mustMarshalPersistentCredential serializes a persistent credential fixture.
func mustMarshalPersistentCredential(t *testing.T, cred *mfa.PersistentCredential) string {
	t.Helper()

	credBytes, err := json.Marshal(cred)
	assert.NoError(t, err)

	return string(credBytes)
}

// setupWebAuthnCredentialTest creates common test fixtures for Save/Delete WebAuthn credential tests.
func setupWebAuthnCredentialTest(t *testing.T) (*luaManagerImpl, *AuthState, *mfa.PersistentCredential) {
	t.Helper()

	mcfg := new(mockConfig)

	var verbosity config.Verbosity

	_ = verbosity.Set("debug")

	mcfg.On("GetServer").Return(&config.ServerSection{
		Timeouts: config.Timeouts{
			LuaBackend: 2 * time.Second,
		},
		Log: config.Log{
			Level: verbosity,
		},
	})

	deps := AuthDeps{Cfg: mcfg}
	lm := &luaManagerImpl{
		backendName: "test",
		deps:        deps,
	}

	cred := &mfa.PersistentCredential{
		Credential: webauthn.Credential{
			ID: []byte("test-id"),
		},
		Name: "Test Key",
	}

	auth := &AuthState{
		deps: deps,
		Request: AuthRequest{
			Username: "jdoe",
			Protocol: new(config.Protocol),
		},
		Runtime: AuthRuntime{
			GUID: "test-guid",
		},
	}
	auth.Request.Protocol.Set("oidc")

	priorityqueue.LuaQueue.AddBackendName("test")

	return lm, auth, cred
}

func TestLuaSaveDeleteWebAuthnCredential(t *testing.T) {
	tests := []struct {
		name      string
		command   definitions.LuaCommand
		operation func(lm *luaManagerImpl, auth *AuthState, cred *mfa.PersistentCredential) error
	}{
		{
			name:    "Save",
			command: definitions.LuaCommandSaveWebAuthnCredential,
			operation: func(lm *luaManagerImpl, auth *AuthState, cred *mfa.PersistentCredential) error {
				return lm.SaveWebAuthnCredential(auth, cred)
			},
		},
		{
			name:    "Delete",
			command: definitions.LuaCommandDeleteWebAuthnCredential,
			operation: func(lm *luaManagerImpl, auth *AuthState, cred *mfa.PersistentCredential) error {
				return lm.DeleteWebAuthnCredential(auth, cred)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lm, auth, cred := setupWebAuthnCredentialTest(t)

			go func() {
				req := priorityqueue.LuaQueue.Pop("test")
				if req != nil {
					assert.Equal(t, tt.command, req.Command)
					credential := luaVisibleRequestField(t, req, definitions.LuaRequestWebAuthnCredential)
					assert.NotEmpty(t, credential)

					var credPopped webauthn.Credential

					_ = json.Unmarshal([]byte(credential), &credPopped)
					assert.True(t, bytes.Equal(cred.ID, credPopped.ID))

					if req.LuaReplyChan != nil {
						req.LuaReplyChan <- &lualib.LuaBackendResult{Err: nil}
					}
				}
			}()

			err := tt.operation(lm, auth, cred)
			assert.NoError(t, err)
		})
	}
}

func TestLuaUpdateWebAuthnCredential(t *testing.T) {
	lm, auth, oldCred, newCred := setupWebAuthnCredentialUpdateTest(t)

	go func() {
		req := priorityqueue.LuaQueue.Pop("test")
		if req != nil {
			assert.Equal(t, definitions.LuaCommandUpdateWebAuthnCredential, req.Command)
			credential := luaVisibleRequestField(t, req, definitions.LuaRequestWebAuthnCredential)
			oldCredential := luaVisibleRequestField(t, req, definitions.LuaRequestWebAuthnOldCredential)

			assert.NotEmpty(t, credential)
			assert.NotEmpty(t, oldCredential)

			var (
				oldCredPopped webauthn.Credential
				newCredPopped webauthn.Credential
			)

			_ = json.Unmarshal([]byte(oldCredential), &oldCredPopped)
			_ = json.Unmarshal([]byte(credential), &newCredPopped)

			assert.True(t, bytes.Equal(oldCred.ID, oldCredPopped.ID))
			assert.True(t, bytes.Equal(newCred.ID, newCredPopped.ID))

			if req.LuaReplyChan != nil {
				req.LuaReplyChan <- &lualib.LuaBackendResult{Err: nil}
			}
		}
	}()

	err := lm.UpdateWebAuthnCredential(auth, oldCred, newCred)
	assert.NoError(t, err)
}

// setupWebAuthnCredentialUpdateTest creates fixtures for update credential tests.
func setupWebAuthnCredentialUpdateTest(t *testing.T) (*luaManagerImpl, *AuthState, *mfa.PersistentCredential, *mfa.PersistentCredential) {
	t.Helper()

	lm, auth, _ := setupWebAuthnCredentialTest(t)
	oldCred := &mfa.PersistentCredential{
		Credential: webauthn.Credential{
			ID: []byte("old-id"),
		},
		Name: "Old Key",
	}
	newCred := &mfa.PersistentCredential{
		Credential: webauthn.Credential{
			ID: []byte("new-id"),
		},
		Name: "New Key",
	}

	return lm, auth, oldCred, newCred
}

// TestLuaDeleteWebAuthnCredentialSendsTheStoredRecord is the reproducer for deleting a credential whose stored JSON
// differs from its re-encoding: a Lua backend that deletes by the exact stored value must receive that value.
func TestLuaDeleteWebAuthnCredentialSendsTheStoredRecord(t *testing.T) {
	lm, auth, cred := setupWebAuthnCredentialTest(t)
	stored := `{"id":"` + base64.StdEncoding.EncodeToString(cred.ID) + `","publicKey":"","legacyField":true}`

	if err := json.Unmarshal([]byte(stored), cred); err != nil {
		t.Fatalf("decode stored credential: %v", err)
	}

	sent := make(chan string, 1)

	go func() {
		req := priorityqueue.LuaQueue.Pop("test")
		if req == nil {
			sent <- ""

			return
		}

		sent <- luaVisibleRequestField(t, req, definitions.LuaRequestWebAuthnCredential)

		req.LuaReplyChan <- &lualib.LuaBackendResult{}
	}()

	if err := lm.DeleteWebAuthnCredential(auth, cred); err != nil {
		t.Fatalf("DeleteWebAuthnCredential() error = %v", err)
	}

	if got := <-sent; got != stored {
		t.Fatalf("delete sent %q, want the stored record %q", got, stored)
	}
}

// TestLuaMFACommonRequestsCarryTenant gives Lua WebAuthn and recovery-code commands the request tenant, like every
// other Lua backend command, so a backend shared by tenants can tell them apart.
func TestLuaMFACommonRequestsCarryTenant(t *testing.T) {
	lm, auth, _ := setupWebAuthnCredentialTest(t)
	auth.Request.Tenant = "acme"

	fills := map[string]func(*lualib.CommonRequest, *AuthState){
		"totp and webauthn": lm.fillLuaMFACommonRequest,
		"recovery":          lm.fillLuaRecoveryCommonRequest,
	}

	for name, fill := range fills {
		t.Run(name, func(t *testing.T) {
			commonRequest := &lualib.CommonRequest{}
			fill(commonRequest, auth)

			assert.Equal(t, "acme", commonRequest.Tenant)
			assert.Equal(t, "jdoe", commonRequest.Username)
			assert.Equal(t, "test-guid", commonRequest.Session)
		})
	}
}
