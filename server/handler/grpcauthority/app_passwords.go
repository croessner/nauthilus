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

package grpcauthority

import (
	"context"
	"errors"

	identityv1 "github.com/croessner/nauthilus/v4/api/identity/v1"
	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/core"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrAppPasswordIdentityMismatch reports that the edge means a different identity than the authority finds.
var ErrAppPasswordIdentityMismatch = errors.New("app password request names a different identity")

// ListAppPasswords returns the serialized records of the account.
func (h *Handler) ListAppPasswords(
	ctx context.Context,
	request *identityv1.ListAppPasswordsRequest,
) (*identityv1.ListAppPasswordsResponse, error) {
	input, err := h.backendInput(ctx, request.GetBackend(), request.GetUsername(), request.GetContext(), AuthorityOperationListAppPasswords)
	if err != nil {
		return nil, err
	}

	input.UniqueUserID = request.GetUniqueUserId()

	result, err := h.resolveIdentityService().ListAppPasswords(ctx, input)
	if err != nil {
		return nil, grpcErrorFromAppPasswordError(err)
	}

	return &identityv1.ListAppPasswordsResponse{
		Status:  operationStatus(result),
		Records: result.AppPasswordRecords,
		Backend: backendRefFromPayload(result.GetBackend(), request.GetBackend().GetOpaqueToken()),
	}, nil
}

// AddAppPassword stores one record. Repeating a request is harmless, so it needs no idempotency key.
func (h *Handler) AddAppPassword(
	ctx context.Context,
	request *identityv1.AddAppPasswordRequest,
) (*identityv1.AppPasswordWriteResponse, error) {
	input, err := h.backendInput(ctx, request.GetBackend(), request.GetUsername(), request.GetContext(), AuthorityOperationAddAppPassword)
	if err != nil {
		return nil, err
	}

	input.UniqueUserID = request.GetUniqueUserId()
	input.AppPasswordRecord = request.GetRecord()

	result, err := h.resolveIdentityService().AddAppPassword(ctx, input)
	if err != nil {
		return nil, grpcErrorFromAppPasswordError(err)
	}

	return &identityv1.AppPasswordWriteResponse{
		Status:  operationStatus(result),
		Backend: backendRefFromPayload(result.GetBackend(), request.GetBackend().GetOpaqueToken()),
	}, nil
}

// DeleteAppPasswords deletes one record or all records of the account.
func (h *Handler) DeleteAppPasswords(
	ctx context.Context,
	request *identityv1.DeleteAppPasswordsRequest,
) (*identityv1.AppPasswordWriteResponse, error) {
	selection := core.AppPasswordSelection{ID: request.GetRecordId(), All: request.GetAll()}
	if !selection.All && !apppassword.IsRecordID(selection.ID) {
		return nil, status.Error(codes.InvalidArgument, "app password selection is missing")
	}

	input, err := h.backendInput(ctx, request.GetBackend(), request.GetUsername(), request.GetContext(), AuthorityOperationDeleteAppPasswords)
	if err != nil {
		return nil, err
	}

	input.UniqueUserID = request.GetUniqueUserId()
	input.AppPasswords = selection

	result, err := h.resolveIdentityService().DeleteAppPasswords(ctx, input)
	if err != nil {
		return nil, grpcErrorFromAppPasswordError(err)
	}

	return &identityv1.AppPasswordWriteResponse{
		Status:  operationStatus(result),
		Deleted: result.DeletedAppPasswords,
		Backend: backendRefFromPayload(result.GetBackend(), request.GetBackend().GetOpaqueToken()),
	}, nil
}

// grpcErrorFromAppPasswordError gives the edge a code and, as the message, the fixed text of the refusal.
func grpcErrorFromAppPasswordError(err error) error {
	reason := err
	if refusal := core.AppPasswordRefusal(err); refusal != nil {
		reason = refusal
	}

	switch {
	case errors.Is(err, core.ErrAppPasswordsUnsupported), errors.Is(err, core.ErrAppPasswordsDisabled):
		return status.Error(codes.Unimplemented, reason.Error())
	case errors.Is(err, core.ErrAppPasswordAccountUnknown):
		return status.Error(codes.NotFound, reason.Error())
	case errors.Is(err, core.ErrAppPasswordAccountAmbiguous),
		errors.Is(err, core.ErrAppPasswordLimit),
		errors.Is(err, ErrAppPasswordIdentityMismatch):
		return status.Error(codes.FailedPrecondition, reason.Error())
	case errors.Is(err, apppassword.ErrInvalidRecord),
		errors.Is(err, core.ErrAppPasswordArea),
		errors.Is(err, core.ErrAppPasswordExpiry):
		return status.Error(codes.InvalidArgument, reason.Error())
	default:
		return grpcErrorFromAuthorityError(err)
	}
}

// ListAppPasswords reads the records from the backend that owns the account.
func (s *backendManagerIdentityService) ListAppPasswords(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationListAppPasswords

	manager, err := s.appPasswordManager(ctx, input)
	if err != nil {
		return nil, err
	}

	records, err := manager.SerializedRecords()
	if err != nil {
		return nil, err
	}

	return &AuthorityIdentityResult{Status: okOperationStatus(), Backend: input.Backend, AppPasswordRecords: records}, nil
}

// AddAppPassword checks the record against the configuration of the authority before it is stored.
func (s *backendManagerIdentityService) AddAppPassword(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationAddAppPassword

	record, err := apppassword.ParseRecord(input.AppPasswordRecord)
	if err != nil {
		return nil, err
	}

	manager, err := s.appPasswordManager(ctx, input)
	if err != nil {
		return nil, err
	}

	if err = manager.Store(record); err != nil {
		return nil, err
	}

	return &AuthorityIdentityResult{Status: okOperationStatus(), Backend: input.Backend}, nil
}

// DeleteAppPasswords deletes the selected records in the backend that owns the account.
func (s *backendManagerIdentityService) DeleteAppPasswords(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationDeleteAppPasswords

	manager, err := s.appPasswordManager(ctx, input)
	if err != nil {
		return nil, err
	}

	deleted, err := manager.Delete(input.AppPasswords)
	if err != nil {
		return nil, err
	}

	return &AuthorityIdentityResult{
		Status: okOperationStatus(), Backend: input.Backend, DeletedAppPasswords: uint32(deleted), //nolint:gosec // bounded by the records of one account
	}, nil
}

// appPasswordManager looks up the account and binds the change to the identity that the edge means.
func (s *backendManagerIdentityService) appPasswordManager(ctx context.Context, input AuthorityIdentityInput) (*core.AppPasswordManager, error) {
	auth, backend, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	subject, err := appPasswordSubject(input, auth.GetAccount(), auth.GetUniqueUserID())
	if err != nil {
		return nil, err
	}

	return core.NewAppPasswordManager(auth, backend, subject, core.AppPasswordActorEdge)
}

// appPasswordSubject names the account and refuses an identity other than the one the edge means. Only the ID that the
// edge sent may choose between several entries: the ID found here belongs to the first match, so without an ID of the
// edge an ambiguous name stays ambiguous and is refused.
func appPasswordSubject(input AuthorityIdentityInput, account string, foundUserID string) (core.AppPasswordSubject, error) {
	if input.UniqueUserID != "" && foundUserID != "" && input.UniqueUserID != foundUserID {
		return core.AppPasswordSubject{}, ErrAppPasswordIdentityMismatch
	}

	return core.AppPasswordSubject{Username: input.Username, Account: account, UniqueUserID: input.UniqueUserID}, nil
}

// ListAppPasswords reports the missing service.
func (missingAuthorityIdentityService) ListAppPasswords(context.Context, AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	return nil, errIdentityServiceMissing()
}

// AddAppPassword reports the missing service.
func (missingAuthorityIdentityService) AddAppPassword(context.Context, AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	return nil, errIdentityServiceMissing()
}

// DeleteAppPasswords reports the missing service.
func (missingAuthorityIdentityService) DeleteAppPasswords(context.Context, AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	return nil, errIdentityServiceMissing()
}

// errIdentityServiceMissing is the answer of an authority without an identity service.
func errIdentityServiceMissing() error {
	return status.Error(codes.Internal, "authority identity service is not configured")
}
