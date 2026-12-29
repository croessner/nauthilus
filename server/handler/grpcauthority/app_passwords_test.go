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
	"fmt"
	"testing"
	"time"

	identityv1 "github.com/croessner/nauthilus/v4/api/identity/v1"
	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// authorityAppPasswordAdmissionCases returns every app password capability admission case.
func authorityAppPasswordAdmissionCases() []authorityMFAAdmissionCase {
	return []authorityMFAAdmissionCase{
		{name: "list app passwords", operation: AuthorityOperationListAppPasswords, fullMethod: identityv1.IdentityBackendService_ListAppPasswords_FullMethodName, invoke: func(service AuthorityIdentityService, ctx context.Context, input AuthorityIdentityInput) error {
			_, err := service.ListAppPasswords(ctx, input)

			return err
		}},
		{name: "add app password", operation: AuthorityOperationAddAppPassword, fullMethod: identityv1.IdentityBackendService_AddAppPassword_FullMethodName, invoke: func(service AuthorityIdentityService, ctx context.Context, input AuthorityIdentityInput) error {
			_, input.AppPasswordRecord, _ = authorityAppPasswordRecord("mail", time.Time{})
			_, err := service.AddAppPassword(ctx, input)

			return err
		}},
		{name: "delete app passwords", operation: AuthorityOperationDeleteAppPasswords, fullMethod: identityv1.IdentityBackendService_DeleteAppPasswords_FullMethodName, invoke: func(service AuthorityIdentityService, ctx context.Context, input AuthorityIdentityInput) error {
			_, err := service.DeleteAppPasswords(ctx, input)

			return err
		}},
	}
}

// authorityAppPasswordRecord creates one synthetic record.
func authorityAppPasswordRecord(area string, expires time.Time) (apppassword.Record, string, error) {
	password, err := apppassword.Generate()
	if err != nil {
		return apppassword.Record{}, "", err
	}

	record, err := apppassword.NewRecord(password, apppassword.Draft{Name: "Phone", Areas: []string{area}, Created: time.Now(), Expires: expires})
	if err != nil {
		return apppassword.Record{}, "", err
	}

	serialized, err := record.Encode()

	return record, serialized, err
}

// TestBackendManagerIdentityServiceAppPasswords stores and deletes over the authority and checks its own limits.
func TestBackendManagerIdentityServiceAppPasswords(t *testing.T) {
	deps := authorityMFATestAuthDeps()
	deps.Cfg.GetServer().AppPasswords = config.AppPasswordsSection{
		Enabled: true, MaxPerAccount: 1, MaxLifetime: time.Hour,
		Areas: []config.AppPasswordArea{{Name: "mail", Protocols: []string{definitions.ProtoIMAP}}},
	}
	input := authorityMFATestInput("authority-app-passwords", "app-password@example.test")
	seedAuthorityMFATestUser(t, deps, input.Backend.Name, input.Username, "", nil)
	service := newAuthorityMFATestService(deps, input)

	add := func(area string, lifetime time.Duration) error {
		_, serialized, err := authorityAppPasswordRecord(area, time.Now().Add(lifetime))
		if err != nil {
			t.Fatal(err)
		}

		input.AppPasswordRecord = serialized
		_, err = service.AddAppPassword(t.Context(), input)

		return err
	}

	for step, want := range []struct {
		err      error
		area     string
		lifetime time.Duration
	}{
		{area: "unknown", lifetime: time.Minute, err: core.ErrAppPasswordArea},
		{area: "mail", lifetime: 2 * time.Hour, err: core.ErrAppPasswordExpiry},
		{area: "mail", lifetime: -time.Minute, err: core.ErrAppPasswordExpiry},
		{area: "mail", lifetime: time.Minute},
		{area: "mail", lifetime: time.Minute, err: core.ErrAppPasswordLimit},
	} {
		if err := add(want.area, want.lifetime); !errors.Is(err, want.err) {
			t.Fatalf("step %d: error = %v, want %v", step, err, want.err)
		}
	}

	listed, err := service.ListAppPasswords(t.Context(), input)
	if err != nil || len(listed.AppPasswordRecords) != 1 {
		t.Fatalf("list = %v, %v", listed, err)
	}

	// A repeated request succeeds even at the limit, because nothing changes.
	input.AppPasswordRecord = listed.AppPasswordRecords[0]
	if _, err = service.AddAppPassword(t.Context(), input); err != nil {
		t.Fatalf("repeated add: %v", err)
	}

	input.AppPasswords = core.AppPasswordSelection{All: true}

	deleted, err := service.DeleteAppPasswords(t.Context(), input)
	if err != nil || deleted.DeletedAppPasswords != 1 {
		t.Fatalf("delete = %v, %v", deleted, err)
	}
}

// TestAppPasswordSubjectKeepsTheIDOfTheEdge lets only an ID that the edge sent choose between several entries.
func TestAppPasswordSubjectKeepsTheIDOfTheEdge(t *testing.T) {
	for _, test := range []struct {
		err             error
		sent, found, id string
	}{
		{sent: "", found: "first-match", id: ""},
		{sent: "owner", found: "owner", id: "owner"},
		{sent: "owner", found: "", id: "owner"},
		{sent: "owner", found: "stranger", err: ErrAppPasswordIdentityMismatch},
	} {
		subject, err := appPasswordSubject(AuthorityIdentityInput{Username: "name", UniqueUserID: test.sent}, "account", test.found)
		if !errors.Is(err, test.err) || subject.UniqueUserID != test.id {
			t.Fatalf("sent %q, found %q: subject = %+v, %v", test.sent, test.found, subject, err)
		}
	}
}

// TestAppPasswordErrorCodes keeps the answers apart that an edge treats differently.
func TestAppPasswordErrorCodes(t *testing.T) {
	for err, want := range map[error]codes.Code{
		core.ErrAppPasswordsDisabled:         codes.Unimplemented,
		core.ErrAppPasswordsUnsupported:      codes.Unimplemented,
		core.ErrAppPasswordAccountUnknown:    codes.NotFound,
		core.ErrAppPasswordAccountAmbiguous:  codes.FailedPrecondition,
		core.ErrAppPasswordLimit:             codes.FailedPrecondition,
		ErrAppPasswordIdentityMismatch:       codes.FailedPrecondition,
		core.ErrAppPasswordArea:              codes.InvalidArgument,
		apppassword.ErrInvalidRecord:         codes.InvalidArgument,
		status.Error(codes.Unavailable, "x"): codes.Unavailable,
	} {
		if got := status.Code(grpcErrorFromAppPasswordError(err)); got != want {
			t.Fatalf("%v: code = %v, want %v", err, got, want)
		}
	}
}

// TestAppPasswordErrorNamesTheRefusal sends the fixed text that an edge translates back, without further details.
func TestAppPasswordErrorNamesTheRefusal(t *testing.T) {
	err := grpcErrorFromAppPasswordError(fmt.Errorf("%w: none chosen", core.ErrAppPasswordArea))

	if refusal := core.AppPasswordRefusalFromReason(status.Convert(err).Message()); !errors.Is(refusal, core.ErrAppPasswordArea) {
		t.Fatalf("error = %v, want the refusal", err)
	}
}

// TestDeleteAppPasswordsNeedsSelection keeps an empty request from deleting anything.
func TestDeleteAppPasswordsNeedsSelection(t *testing.T) {
	_, err := (&Handler{}).DeleteAppPasswords(t.Context(), &identityv1.DeleteAppPasswordsRequest{})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("error = %v, want an invalid argument", err)
	}
}
