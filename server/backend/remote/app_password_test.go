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
	stderrors "errors"
	"slices"
	"testing"
	"time"

	identityv1 "github.com/croessner/nauthilus/v4/api/identity/v1"
	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// newAppPasswordRecord creates one synthetic record.
func newAppPasswordRecord(t *testing.T) (apppassword.Record, string) {
	t.Helper()

	password, err := apppassword.Generate()
	if err != nil {
		t.Fatal(err)
	}

	record, err := apppassword.NewRecord(password, apppassword.Draft{Name: "Phone", Areas: []string{"mail"}, Created: time.Now()})
	if err != nil {
		t.Fatal(err)
	}

	serialized, err := record.Encode()
	if err != nil {
		t.Fatal(err)
	}

	return record, serialized
}

// newAppPasswordManager builds a remote backend with the given allowed operations.
func newAppPasswordManager(client *fakeAuthorityClient, operations ...string) *Manager {
	return NewManagerForTest(remoteTestBackendName, remoteTestAuthorityName, remoteBackendConfig(operations...), client)
}

// TestManagerAppPasswordsUseAuthority checks what each operation sends to the authority.
func TestManagerAppPasswordsUseAuthority(t *testing.T) {
	record, serialized := newAppPasswordRecord(t)
	client := &fakeAuthorityClient{appPasswordRecords: []string{serialized}}
	manager := newAppPasswordManager(client, config.RemoteBackendOperationAppPasswordRead, config.RemoteBackendOperationAppPasswordWrite)
	auth := newRemoteAuthStateWithRef(t)
	subject := core.AppPasswordSubject{Username: auth.GetUsername(), UniqueUserID: "unique-1"}

	records, err := manager.ListAppPasswords(auth, subject)
	if err != nil || !slices.Equal(records, []string{serialized}) {
		t.Fatalf("ListAppPasswords() = %v, %v", records, err)
	}

	if request := client.appPasswordRequest.(*identityv1.ListAppPasswordsRequest); request.GetUniqueUserId() != "unique-1" ||
		request.GetUsername() != auth.GetUsername() || request.GetBackend().GetOpaqueToken() != remoteTestBackendRefToken {
		t.Fatalf("list request = %v", request)
	}

	if err = manager.AddAppPassword(auth, subject, record); err != nil {
		t.Fatal(err)
	}

	if request := client.appPasswordRequest.(*identityv1.AddAppPasswordRequest); request.GetRecord() != serialized {
		t.Fatalf("add request = %v", request)
	}
}

// TestManagerDeletesAppPasswordsOnAuthority keeps one record and all records apart.
func TestManagerDeletesAppPasswordsOnAuthority(t *testing.T) {
	record, _ := newAppPasswordRecord(t)
	client := &fakeAuthorityClient{}
	manager := newAppPasswordManager(client, config.RemoteBackendOperationAppPasswordWrite)
	auth := newRemoteAuthStateWithRef(t)

	for _, selection := range []core.AppPasswordSelection{{ID: record.ID}, {All: true}} {
		deleted, err := manager.DeleteAppPasswords(auth, core.AppPasswordSubject{}, selection)
		if err != nil || deleted != 2 {
			t.Fatalf("DeleteAppPasswords(%+v) = %d, %v", selection, deleted, err)
		}

		request := client.appPasswordRequest.(*identityv1.DeleteAppPasswordsRequest)
		if request.GetRecordId() != selection.ID || request.GetAll() != selection.All {
			t.Fatalf("delete request = %v, want %+v", request, selection)
		}
	}
}

// TestManagerAppPasswordErrors covers a missing permission of the edge and the answers of the authority.
func TestManagerAppPasswordErrors(t *testing.T) {
	record, _ := newAppPasswordRecord(t)
	auth := newRemoteAuthStateWithRef(t)
	readOnly := newAppPasswordManager(&fakeAuthorityClient{}, config.RemoteBackendOperationAppPasswordRead)

	if err := readOnly.AddAppPassword(auth, core.AppPasswordSubject{}, record); !stderrors.Is(err, ErrRemoteOperationDenied) {
		t.Fatalf("add without permission: %v", err)
	}

	for code, want := range map[codes.Code]error{
		codes.Unimplemented:      core.ErrAppPasswordsUnsupported,
		codes.NotFound:           core.ErrAppPasswordAccountUnknown,
		codes.PermissionDenied:   ErrRemoteOperationDenied,
		codes.FailedPrecondition: ErrRemoteAuthorityRejected,
		codes.Unavailable:        ErrRemoteAuthorityUnavailable,
	} {
		manager := newAppPasswordManager(&fakeAuthorityClient{err: status.Error(code, "answer")}, config.RemoteBackendOperationAppPasswordRead)

		if _, err := manager.ListAppPasswords(auth, core.AppPasswordSubject{}); !stderrors.Is(err, want) {
			t.Fatalf("code %v: error = %v, want %v", code, err, want)
		}
	}
}

// TestManagerKeepsAppPasswordRefusals gives the caller of an edge the same reasons as a caller of the authority.
func TestManagerKeepsAppPasswordRefusals(t *testing.T) {
	record, _ := newAppPasswordRecord(t)
	auth := newRemoteAuthStateWithRef(t)

	for _, want := range []error{
		core.ErrAppPasswordAccountAmbiguous, core.ErrAppPasswordLimit, core.ErrAppPasswordArea, core.ErrAppPasswordExpiry,
		core.ErrAppPasswordsDisabled,
	} {
		client := &fakeAuthorityClient{err: status.Error(codes.FailedPrecondition, want.Error())}
		manager := newAppPasswordManager(client, config.RemoteBackendOperationAppPasswordWrite)

		if err := manager.AddAppPassword(auth, core.AppPasswordSubject{}, record); !stderrors.Is(err, want) {
			t.Fatalf("error = %v, want %v", err, want)
		}
	}
}
