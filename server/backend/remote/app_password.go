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

package remote

import (
	"fmt"

	commonv1 "github.com/croessner/nauthilus/v4/api/common/v1"
	identityv1 "github.com/croessner/nauthilus/v4/api/identity/v1"
	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/grpcapi/identitymapper"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var _ core.AppPasswordStore = (*Manager)(nil)

// appPasswordCall carries the fields that every app password request shares.
type appPasswordCall struct {
	context      *identityv1.RequestContext
	backend      *commonv1.BackendRef
	username     string
	uniqueUserID string
}

// ListAppPasswords retrieves the records from the authority.
func (m *Manager) ListAppPasswords(auth *core.AuthState, subject core.AppPasswordSubject) ([]string, error) {
	call, err := m.prepareAppPasswordCall(auth, subject, config.RemoteBackendOperationAppPasswordRead)
	if err != nil {
		return nil, err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.ListAppPasswords(ctx, &identityv1.ListAppPasswordsRequest{
		Context: call.context, Username: call.username, Backend: call.backend, UniqueUserId: call.uniqueUserID,
	})
	if err = m.appPasswordError(response.GetStatus(), err); err != nil {
		return nil, err
	}

	return response.GetRecords(), nil
}

// AddAppPassword sends one finished record to the authority; the password itself stays on the edge.
func (m *Manager) AddAppPassword(auth *core.AuthState, subject core.AppPasswordSubject, record apppassword.Record) error {
	serialized, err := record.Encode()
	if err != nil {
		return err
	}

	call, err := m.prepareAppPasswordCall(auth, subject, config.RemoteBackendOperationAppPasswordWrite)
	if err != nil {
		return err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.AddAppPassword(ctx, &identityv1.AddAppPasswordRequest{
		Context: call.context, Username: call.username, Backend: call.backend, UniqueUserId: call.uniqueUserID, Record: serialized,
	})

	return m.appPasswordError(response.GetStatus(), err)
}

// DeleteAppPasswords has the authority delete the selected records.
func (m *Manager) DeleteAppPasswords(auth *core.AuthState, subject core.AppPasswordSubject, selection core.AppPasswordSelection) (int, error) {
	call, err := m.prepareAppPasswordCall(auth, subject, config.RemoteBackendOperationAppPasswordWrite)
	if err != nil {
		return 0, err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	request := &identityv1.DeleteAppPasswordsRequest{
		Context: call.context, Username: call.username, Backend: call.backend, UniqueUserId: call.uniqueUserID,
		Selection: &identityv1.DeleteAppPasswordsRequest_RecordId{RecordId: selection.ID},
	}
	if selection.All {
		request.Selection = &identityv1.DeleteAppPasswordsRequest_All{All: true}
	}

	response, err := m.client.DeleteAppPasswords(ctx, request)
	if err = m.appPasswordError(response.GetStatus(), err); err != nil {
		return 0, err
	}

	return int(response.GetDeleted()), nil
}

// prepareAppPasswordCall checks the allowed operations of the edge and collects the shared request fields.
func (m *Manager) prepareAppPasswordCall(auth *core.AuthState, subject core.AppPasswordSubject, operation string) (appPasswordCall, error) {
	if m == nil || m.cfg == nil || m.client == nil {
		return appPasswordCall{}, fmt.Errorf("%w: missing authority client", ErrRemoteAuthorityUnavailable)
	}

	if !m.cfg.AllowsOperation(operation) {
		return appPasswordCall{}, ErrRemoteOperationDenied
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return appPasswordCall{}, err
	}

	return appPasswordCall{
		context:      identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		backend:      ref,
		username:     auth.GetUsername(),
		uniqueUserID: subject.UniqueUserID,
	}, nil
}

// appPasswordError maps an answer of the authority. An authority without these operations does not support them.
func (m *Manager) appPasswordError(operationStatus *commonv1.OperationStatus, err error) error {
	if refusal := core.AppPasswordRefusalFromReason(status.Convert(err).Message()); refusal != nil {
		return refusal
	}

	switch status.Code(err) {
	case codes.OK:
		return operationStatusError(operationStatus)
	case codes.Unimplemented:
		return core.ErrAppPasswordsUnsupported
	case codes.NotFound:
		return core.ErrAppPasswordAccountUnknown
	default:
		return m.mapAuthorityError(err)
	}
}
