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

package pluginruntime

import (
	"context"
	stderrors "errors"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/pluginregistry"
)

var _ core.AppPasswordStore = (*BackendManager)(nil)

// ListAppPasswords retrieves records when the plugin implements AppPasswordBackend.
func (m *BackendManager) ListAppPasswords(auth *core.AuthState, subject core.AppPasswordSubject) ([]string, error) {
	ctx, snapshot, runtimeContext, err := m.requestContext(auth)
	if err != nil {
		return nil, err
	}

	result, err := invokeTypedComponent(ctx, m.runner, m.qualifiedName, pluginregistry.ComponentKindBackend, "ListAppPasswords",
		func(callCtx context.Context, backend pluginapi.AppPasswordBackend) (pluginapi.AppPasswordListResult, error) {
			return backend.ListAppPasswords(callCtx, pluginapi.AppPasswordListRequest{
				Snapshot: snapshot,
				Runtime:  runtimeContext,
				Account:  appPasswordAccountToPlugin(subject),
				Login:    subject.Login,
			})
		})
	if err != nil {
		return nil, m.mapAppPasswordError(err)
	}

	return result.Records, nil
}

// AddAppPassword stores one record when the plugin implements AppPasswordBackend.
func (m *BackendManager) AddAppPassword(auth *core.AuthState, subject core.AppPasswordSubject, record apppassword.Record) error {
	serialized, err := record.Encode()
	if err != nil {
		return err
	}

	ctx, snapshot, runtimeContext, err := m.requestContext(auth)
	if err != nil {
		return err
	}

	return m.mapAppPasswordError(invokeOptionalBackend(ctx, m.runner, m.qualifiedName, "AddAppPassword",
		func(callCtx context.Context, backend pluginapi.AppPasswordBackend) error {
			return backend.AddAppPassword(callCtx, pluginapi.AppPasswordAddRequest{
				Snapshot: snapshot,
				Runtime:  runtimeContext,
				Account:  appPasswordAccountToPlugin(subject),
				Record:   serialized,
			})
		}))
}

// DeleteAppPasswords reads the records and has the plugin delete the exact stored values.
func (m *BackendManager) DeleteAppPasswords(
	auth *core.AuthState,
	subject core.AppPasswordSubject,
	selection core.AppPasswordSelection,
) (int, error) {
	records, err := m.ListAppPasswords(auth, subject)
	if err != nil {
		return 0, err
	}

	selected := selection.Filter(records)
	if len(selected) == 0 {
		return 0, nil
	}

	ctx, snapshot, runtimeContext, err := m.requestContext(auth)
	if err != nil {
		return 0, err
	}

	err = invokeOptionalBackend(ctx, m.runner, m.qualifiedName, "DeleteAppPasswords",
		func(callCtx context.Context, backend pluginapi.AppPasswordBackend) error {
			return backend.DeleteAppPasswords(callCtx, pluginapi.AppPasswordDeleteRequest{
				Snapshot: snapshot,
				Runtime:  runtimeContext,
				Account:  appPasswordAccountToPlugin(subject),
				Records:  selected,
			})
		})
	if err != nil {
		return 0, m.mapAppPasswordError(err)
	}

	return len(selected), nil
}

// mapAppPasswordError reports a plugin without app passwords as such and hides all other plugin errors.
func (m *BackendManager) mapAppPasswordError(err error) error {
	if stderrors.Is(err, ErrComponentKindMismatch) {
		return core.ErrAppPasswordsUnsupported
	}

	return m.mapOptionalError(err)
}

// appPasswordAccountToPlugin converts the subject of an app password operation.
func appPasswordAccountToPlugin(subject core.AppPasswordSubject) pluginapi.AppPasswordAccount {
	return pluginapi.AppPasswordAccount{
		Username:     subject.Username,
		Account:      subject.Account,
		UniqueUserID: subject.UniqueUserID,
	}
}
