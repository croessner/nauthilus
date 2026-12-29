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

package core

import (
	"context"
	stderrors "errors"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/backend/priorityqueue"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/lualib"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"

	"go.opentelemetry.io/otel/attribute"
)

var _ AppPasswordStore = (*luaManagerImpl)(nil)

// ListAppPasswords asks the script for the serialized records.
func (lm *luaManagerImpl) ListAppPasswords(auth *AuthState, subject AppPasswordSubject) ([]string, error) {
	result, err := lm.runAppPasswordCommand(auth, subject, definitions.LuaCommandGetAppPasswords, "")
	if err != nil {
		return nil, err
	}

	return result.AppPasswords, nil
}

// AddAppPassword hands one serialized record to the script.
func (lm *luaManagerImpl) AddAppPassword(auth *AuthState, subject AppPasswordSubject, record apppassword.Record) error {
	serialized, err := record.Encode()
	if err != nil {
		return err
	}

	_, err = lm.runAppPasswordCommand(auth, subject, definitions.LuaCommandAddAppPassword, serialized)

	return err
}

// DeleteAppPasswords reads the records and has the script delete the exact stored values.
func (lm *luaManagerImpl) DeleteAppPasswords(auth *AuthState, subject AppPasswordSubject, selection AppPasswordSelection) (int, error) {
	records, err := lm.ListAppPasswords(auth, subject)
	if err != nil {
		return 0, err
	}

	deleted := 0

	for _, serialized := range selection.Filter(records) {
		if _, err = lm.runAppPasswordCommand(auth, subject, definitions.LuaCommandDeleteAppPassword, serialized); err != nil {
			return deleted, err
		}

		deleted++
	}

	return deleted, nil
}

// runAppPasswordCommand runs one app password function of the script. The script sees the record, never a password.
func (lm *luaManagerImpl) runAppPasswordCommand(
	auth *AuthState,
	subject AppPasswordSubject,
	command definitions.LuaCommand,
	serialized string,
) (*lualib.LuaBackendResult, error) {
	tr := monittrace.New("nauthilus/lua_backend")

	ctx, span := tr.Start(auth.Ctx(), "lua.app_password",
		attribute.String("backend_name", lm.backendName),
		attribute.String("username", subject.Username),
	)
	defer span.End()

	commonRequest := lualib.GetCommonRequest()
	defer lualib.PutCommonRequest(commonRequest)

	lm.fillLuaCommonBase(commonRequest, auth)
	commonRequest.Username = subject.Username
	commonRequest.Account = subject.Account
	commonRequest.UniqueUserID = subject.UniqueUserID
	commonRequest.AppPassword = serialized
	commonRequest.AppPasswordLogin = subject.Login

	ctx, cancel := context.WithTimeout(ctx, lm.effectiveCfg().GetServer().GetTimeouts().GetLuaBackend())
	defer cancel()

	replies := make(chan *lualib.LuaBackendResult)

	priorityqueue.LuaQueue.Push(&bktype.LuaRequest{
		Command:           command,
		BackendName:       lm.backendName,
		Protocol:          auth.Request.Protocol,
		Context:           auth.Runtime.Context,
		Tolerate:          lm.deps.Tolerate,
		LuaReplyChan:      replies,
		HTTPClientContext: ctx,
		CommonRequest:     commonRequest,
	}, webAuthnLuaPriority(auth, priorityqueue.PriorityMedium))

	result := <-replies
	if stderrors.Is(result.Err, errors.ErrBackendLuaFunctionMissing) {
		return nil, ErrAppPasswordsUnsupported
	}

	if result.Err != nil {
		span.RecordError(result.Err)

		return nil, result.Err
	}

	return result, nil
}
