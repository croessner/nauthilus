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

package core

import (
	"context"
	"encoding/json"

	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/backend/priorityqueue"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/localcache"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"go.opentelemetry.io/otel/attribute"
)

// GetWebAuthnCredentials retrieves WebAuthn credentials for the user in the Lua backend.
func (lm *luaManagerImpl) GetWebAuthnCredentials(auth *AuthState) (credentials []mfa.PersistentCredential, err error) {
	tr := monittrace.New("nauthilus/lua_backend")

	lctx, lsp := tr.Start(auth.Ctx(), "lua.get_webauthn_credentials",
		attribute.String("backend_name", lm.backendName),
		attribute.String("username", auth.Request.Username),
	)
	defer lsp.End()

	var luaBackendResult *lualib.LuaBackendResult

	luaReplyChan := make(chan *lualib.LuaBackendResult)

	commonRequest := lualib.GetCommonRequest()
	defer lualib.PutCommonRequest(commonRequest)

	lm.populateWebAuthnCommonRequest(commonRequest, auth)

	dLua := lm.effectiveCfg().GetServer().GetTimeouts().GetLuaBackend()

	ctxLua, cancelLua := context.WithTimeout(lctx, dLua)
	defer cancelLua()

	luaRequest := &bktype.LuaRequest{
		Command:           definitions.LuaCommandGetWebAuthnCredentials,
		BackendName:       lm.backendName,
		Protocol:          auth.Request.Protocol,
		Context:           auth.Runtime.Context,
		Tolerate:          lm.deps.Tolerate,
		LuaReplyChan:      luaReplyChan,
		HTTPClientContext: ctxLua,
		CommonRequest:     commonRequest,
	}

	priorityqueue.LuaQueue.Push(luaRequest, webAuthnLuaPriority(auth, priorityqueue.PriorityLow))

	luaBackendResult = <-luaReplyChan

	if luaBackendResult.Err != nil {
		err = luaBackendResult.Err
		lsp.RecordError(err)

		return
	}

	for _, credStr := range luaBackendResult.WebAuthnCredentials {
		var cred mfa.PersistentCredential
		if err = json.Unmarshal([]byte(credStr), &cred); err == nil {
			credentials = append(credentials, cred)
		}
	}

	return
}

// populateWebAuthnCommonRequest fills common Lua request fields for WebAuthn calls.
func (lm *luaManagerImpl) populateWebAuthnCommonRequest(commonRequest *lualib.CommonRequest, auth *AuthState) {
	commonRequest.Debug = lm.effectiveCfg().GetServer().GetLog().GetLogLevel() == definitions.LogLevelDebug
	commonRequest.Username = auth.Request.Username
	commonRequest.Service = auth.Request.Service
	commonRequest.Session = auth.Runtime.GUID
	commonRequest.ExternalSessionID = auth.Request.ExternalSessionID
}

// webAuthnLuaPriority upgrades queue priority for authenticated users.
func webAuthnLuaPriority(auth *AuthState, defaultPriority int) int {
	if localcache.AuthCache.IsAuthenticated(auth.Request.Username) {
		return priorityqueue.PriorityHigh
	}

	return defaultPriority
}

// executeWebAuthnCredentialOp is the shared implementation for saving or deleting
// a single WebAuthn credential via the Lua backend. The span name, the Lua command and the credential encoding differ.
func (lm *luaManagerImpl) executeWebAuthnCredentialOp(
	auth *AuthState,
	credential *mfa.PersistentCredential,
	encode func(*mfa.PersistentCredential) ([]byte, error),
	spanName string,
	command definitions.LuaCommand,
) (err error) {
	tr := monittrace.New("nauthilus/lua_backend")

	lctx, lsp := tr.Start(auth.Ctx(), spanName,
		attribute.String("backend_name", lm.backendName),
		attribute.String("username", auth.Request.Username),
	)
	defer lsp.End()

	var (
		luaBackendResult *lualib.LuaBackendResult
		credBytes        []byte
	)

	if credBytes, err = encode(credential); err != nil {
		lsp.RecordError(err)

		return
	}

	luaReplyChan := make(chan *lualib.LuaBackendResult)

	commonRequest := lualib.GetCommonRequest()
	defer lualib.PutCommonRequest(commonRequest)

	lm.populateWebAuthnCommonRequest(commonRequest, auth)
	commonRequest.WebAuthnCredential = string(credBytes)

	dLua := lm.effectiveCfg().GetServer().GetTimeouts().GetLuaBackend()

	ctxLua, cancelLua := context.WithTimeout(lctx, dLua)
	defer cancelLua()

	luaRequest := &bktype.LuaRequest{
		Command:           command,
		BackendName:       lm.backendName,
		Protocol:          auth.Request.Protocol,
		Context:           auth.Runtime.Context,
		Tolerate:          lm.deps.Tolerate,
		LuaReplyChan:      luaReplyChan,
		HTTPClientContext: ctxLua,
		CommonRequest:     commonRequest,
	}

	priorityqueue.LuaQueue.Push(luaRequest, webAuthnLuaPriority(auth, priorityqueue.PriorityMedium))

	luaBackendResult = <-luaReplyChan

	if luaBackendResult.Err != nil {
		err = luaBackendResult.Err
		lsp.RecordError(err)

		return
	}

	return
}

// SaveWebAuthnCredential saves a WebAuthn credential for the user in the Lua backend.
func (lm *luaManagerImpl) SaveWebAuthnCredential(auth *AuthState, credential *mfa.PersistentCredential) error {
	return lm.executeWebAuthnCredentialOp(auth, credential, marshalWebAuthnCredential,
		"lua.save_webauthn_credential", definitions.LuaCommandSaveWebAuthnCredential)
}

// DeleteWebAuthnCredential removes a WebAuthn credential for the user in the Lua backend.
// The stored record is sent unchanged, so a backend that deletes by the exact stored value finds it.
func (lm *luaManagerImpl) DeleteWebAuthnCredential(auth *AuthState, credential *mfa.PersistentCredential) error {
	return lm.executeWebAuthnCredentialOp(auth, credential, rawOrMarshalWebAuthnCredential,
		"lua.delete_webauthn_credential", definitions.LuaCommandDeleteWebAuthnCredential)
}

// UpdateWebAuthnCredential updates an existing WebAuthn credential for the user in the Lua backend.
func (lm *luaManagerImpl) UpdateWebAuthnCredential(auth *AuthState, oldCredential *mfa.PersistentCredential, newCredential *mfa.PersistentCredential) (err error) {
	tr := monittrace.New("nauthilus/lua_backend")

	lctx, lsp := tr.Start(auth.Ctx(), "lua.update_webauthn_credential",
		attribute.String("backend_name", lm.backendName),
		attribute.String("username", auth.Request.Username),
	)
	defer lsp.End()

	newCredBytes, err := json.Marshal(newCredential)
	if err != nil {
		lsp.RecordError(err)
		return
	}

	oldCredBytes, err := rawOrMarshalWebAuthnCredential(oldCredential)
	if err != nil {
		lsp.RecordError(err)

		return
	}

	luaReplyChan := make(chan *lualib.LuaBackendResult)

	commonRequest := lualib.GetCommonRequest()
	defer lualib.PutCommonRequest(commonRequest)

	lm.populateWebAuthnCommonRequest(commonRequest, auth)
	commonRequest.WebAuthnCredential = string(newCredBytes)
	commonRequest.WebAuthnOldCredential = string(oldCredBytes)

	dLua := lm.effectiveCfg().GetServer().GetTimeouts().GetLuaBackend()

	ctxLua, cancelLua := context.WithTimeout(lctx, dLua)
	defer cancelLua()

	luaRequest := &bktype.LuaRequest{
		Command:           definitions.LuaCommandUpdateWebAuthnCredential,
		BackendName:       lm.backendName,
		Protocol:          auth.Request.Protocol,
		Context:           auth.Runtime.Context,
		Tolerate:          lm.deps.Tolerate,
		LuaReplyChan:      luaReplyChan,
		HTTPClientContext: ctxLua,
		CommonRequest:     commonRequest,
	}

	priorityqueue.LuaQueue.Push(luaRequest, webAuthnLuaPriority(auth, priorityqueue.PriorityMedium))

	luaBackendResult := <-luaReplyChan

	if luaBackendResult.Err != nil {
		err = luaBackendResult.Err
		lsp.RecordError(err)

		return
	}

	return
}

// rawOrMarshalWebAuthnCredential returns stored raw JSON or marshals a credential.
func rawOrMarshalWebAuthnCredential(credential *mfa.PersistentCredential) ([]byte, error) {
	if len(credential.RawJSON) > 0 {
		return []byte(credential.RawJSON), nil
	}

	return json.Marshal(credential)
}

// marshalWebAuthnCredential encodes a credential in the canonical stored form.
func marshalWebAuthnCredential(credential *mfa.PersistentCredential) ([]byte, error) {
	return json.Marshal(credential)
}
