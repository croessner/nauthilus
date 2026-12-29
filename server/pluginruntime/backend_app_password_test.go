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
	"slices"
	"testing"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/core"
	servererrors "github.com/croessner/nauthilus/v4/server/errors"
)

// appPasswordPluginBackend stores records in memory and refuses logins of a locked account.
type appPasswordPluginBackend struct {
	fakePluginBackend
	err     error
	records []string
	account pluginapi.AppPasswordAccount
	locked  bool
}

// ListAppPasswords honors the login duty of the contract.
func (b *appPasswordPluginBackend) ListAppPasswords(_ context.Context, request pluginapi.AppPasswordListRequest) (pluginapi.AppPasswordListResult, error) {
	b.account = request.Account
	if b.locked && request.Login {
		return pluginapi.AppPasswordListResult{}, b.err
	}

	return pluginapi.AppPasswordListResult{Records: slices.Clone(b.records)}, b.err
}

// AddAppPassword appends the record.
func (b *appPasswordPluginBackend) AddAppPassword(_ context.Context, request pluginapi.AppPasswordAddRequest) error {
	b.records = append(b.records, request.Record)

	return b.err
}

// DeleteAppPasswords removes the exact records.
func (b *appPasswordPluginBackend) DeleteAppPasswords(_ context.Context, request pluginapi.AppPasswordDeleteRequest) error {
	b.records = slices.DeleteFunc(b.records, func(record string) bool { return slices.Contains(request.Records, record) })

	return b.err
}

// newPluginAppPasswordRecord creates one synthetic record.
func newPluginAppPasswordRecord(t *testing.T) apppassword.Record {
	t.Helper()

	password, err := apppassword.Generate()
	if err != nil {
		t.Fatal(err)
	}

	record, err := apppassword.NewRecord(password, apppassword.Draft{Name: "Phone", Areas: []string{"mail"}, Created: time.Now()})
	if err != nil {
		t.Fatal(err)
	}

	return record
}

// TestBackendManagerAppPasswords stores, lists and deletes records through the plugin boundary.
func TestBackendManagerAppPasswords(t *testing.T) {
	record := newPluginAppPasswordRecord(t)
	backend := &appPasswordPluginBackend{records: []string{"record of a later version"}, locked: true}
	manager, auth := newTypedMFABackendManager(t, backend)
	subject := core.AppPasswordSubject{Username: "owner@example.test", Account: "owner", UniqueUserID: "unique-1"}

	if err := manager.AddAppPassword(auth, subject, record); err != nil {
		t.Fatal(err)
	}

	records, err := manager.ListAppPasswords(auth, subject)
	if err != nil || len(records) != 2 || backend.account != (pluginapi.AppPasswordAccount{Username: "owner@example.test", Account: "owner", UniqueUserID: "unique-1"}) {
		t.Fatalf("list = %v, %v for %v", records, err, backend.account)
	}

	login := subject
	login.Login = true

	if records, err = manager.ListAppPasswords(auth, login); err != nil || len(records) != 0 {
		t.Fatalf("list for a login of a locked account = %v, %v", records, err)
	}

	for step, selection := range []core.AppPasswordSelection{{ID: record.ID}, {All: true}} {
		deleted, deleteErr := manager.DeleteAppPasswords(auth, subject, selection)
		if deleteErr != nil || deleted != 1 || len(backend.records) != 1-step {
			t.Fatalf("delete %v = %d, %v; left %v", selection, deleted, deleteErr, backend.records)
		}
	}

	backend.err = stderrors.New("private plugin detail")

	if _, err = manager.ListAppPasswords(auth, subject); !stderrors.Is(err, servererrors.ErrBackendTemporaryFailure) {
		t.Fatalf("plugin failure = %v, want a temporary failure", err)
	}
}

// TestBackendManagerWithoutAppPasswords reports a plugin that does not implement the optional interface.
func TestBackendManagerWithoutAppPasswords(t *testing.T) {
	manager := newBackendTestManager(t, backendTestModuleName, &fakePluginBackend{}, false)

	if _, err := manager.ListAppPasswords(newBackendTestAuth(t), core.AppPasswordSubject{}); !stderrors.Is(err, core.ErrAppPasswordsUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
}
