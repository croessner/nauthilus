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

package managedresource_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/managedstore"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

const (
	noteTenant = "default"
	noteID     = "first"
	noteFileID = "file-note"
)

// note is the record of a kind without a credential, as the lifecycle sees managed SAML service providers.
type note struct {
	managedresource.Lifecycle

	Text string `json:"text,omitempty"`
}

// noteNames are the names of the kind of notes.
var noteNames = managedresource.Names{
	Kind: "test/notes", Noun: "note", Trace: "notes", Metric: "managed_note", Item: "note", Items: "notes",
	IDField: "id", AuditField: "id", CountField: "notes", DocumentList: "notes", SchemaVersion: 1,
}

// noteSpec is the spec of notes.
type noteSpec struct{}

func (noteSpec) Names() managedresource.Names                        { return noteNames }
func (noteSpec) Lifecycle(resource *note) *managedresource.Lifecycle { return &resource.Lifecycle }
func (noteSpec) Clone(resource *note) note                           { return *resource }
func (noteSpec) Settings(resource *note) note                        { return *resource }
func (noteSpec) HasCredential(*note) bool                            { return true }
func (noteSpec) Credential(_, _ *note) managedresource.CredentialChange {
	return managedresource.CredentialSet
}
func (noteSpec) TooLarge() managedresource.FieldError {
	return managedresource.FieldError{Field: "text"}
}
func (noteSpec) DocumentField(field string) string { return field }
func (noteSpec) Name(resource *note) string        { return resource.Text }

// Describes compares the text alone.
func (noteSpec) Describes(wanted, stored *note) bool { return wanted.Text == stored.Text }

// Restore takes the text of a version.
func (noteSpec) Restore(version, _ *note) (note, string, error) {
	return note{Text: version.Text}, "", nil
}

// noteRules are the rules of the tenant of notes: a note has a text, and the file holds one note.
type noteRules struct{}

func (noteRules) Tenant() string             { return noteTenant }
func (noteRules) GracePeriod() time.Duration { return 15 * time.Minute }
func (noteRules) FileOwned(id string) bool   { return id == noteFileID }
func (noteRules) FileIDs() []string          { return []string{noteFileID} }
func (noteRules) Build(_ string, resource *note) string {
	return resource.Text
}

// Check requires a text.
func (noteRules) Check(_ string, resource *note) []managedresource.FieldError {
	if resource.Text == "" {
		return []managedresource.FieldError{{Field: "text", Detail: "is missing"}}
	}

	return nil
}

// noteFixture is a service of notes over a store in memory.
type noteFixture struct {
	service *managedresource.Service[note, string]
	store   *managedresourcetest.Store
	clock   *managedresourcetest.Clock
}

// newNoteFixture starts the kind of notes for the default tenant.
func newNoteFixture(t *testing.T) *noteFixture {
	t.Helper()

	rules := map[string]managedresource.Rules[note, string]{noteTenant: noteRules{}}
	store := managedresourcetest.NewStore(t, managedresource.NewKind[note, string](noteSpec{}, rules))
	clock := managedresourcetest.NewClock()
	service := managedresource.NewService[note, string](noteSpec{}, rules, store, slog.New(slog.DiscardHandler), managedresource.WithClock(clock.Now))

	return &noteFixture{service: service, store: store, clock: clock}
}

// write returns a write of a note of the default tenant at any revision.
func noteWrite(id string) managedresource.Write {
	return managedresource.Write{Tenant: noteTenant, ID: id, Actor: "test", Revision: managedstore.AnyRevision}
}

// create stores a note through the lifecycle.
func (f *noteFixture) create(t *testing.T, resource note) (managedresource.Result[note], error) {
	t.Helper()

	return f.service.Run(context.Background(), managedresource.OperationCreate, noteWrite(noteID),
		func(write managedresource.Write, rules managedresource.Rules[note, string], repository managedstore.Repository) (managedresource.Result[note], error) {
			return f.service.CreateRecord(context.Background(), rules, repository, write, &resource)
		})
}

// change alters the note through the lifecycle with a successor that claims a generated credential.
func (f *noteFixture) change(t *testing.T, text string) (managedresource.Result[note], error) {
	t.Helper()

	return f.service.Run(context.Background(), managedresource.OperationReplace, noteWrite(noteID),
		func(write managedresource.Write, rules managedresource.Rules[note, string], repository managedstore.Repository) (managedresource.Result[note], error) {
			return f.service.ChangeRecord(context.Background(), rules, repository, write, func(*note) (note, string, error) {
				return note{Text: text, Lifecycle: managedresource.Lifecycle{DeletedAt: time.Unix(1, 0)}}, "generated", nil
			})
		})
}

// problemKind returns the kind of the problem an operation ended with, or "" for none.
func problemKind(t *testing.T, err error) managedresource.ProblemKind {
	t.Helper()

	var failed *managedresource.Problem
	if err != nil && !errors.As(err, &failed) {
		t.Fatalf("error is no problem: %v", err)
	}

	if failed == nil {
		return ""
	}

	return failed.Kind
}

// TestTheLifecycleIsTheServicesOwn hands in records with a deletion time. A create and a change store live
// records all the same: what a caller sends never turns a write into a tombstone.
func TestTheLifecycleIsTheServicesOwn(t *testing.T) {
	f := newNoteFixture(t)

	created, err := f.create(t, note{Text: "hello", Lifecycle: managedresource.Lifecycle{DeletedAt: time.Unix(1, 0)}})
	if err != nil || !created.View.Resource.CreatedAt.Equal(f.clock.Now()) || created.View.Resource.IsTombstone() {
		t.Fatalf("create = %+v, %v", created, err)
	}

	f.store.Await(t)

	changed, err := f.change(t, "again")
	if err != nil || changed.View.Resource.IsTombstone() || !changed.View.Resource.CreatedAt.Equal(f.clock.Now()) {
		t.Fatalf("change = %+v, %v", changed, err)
	}

	f.store.Await(t)

	if text, live := f.service.TenantSource(noteTenant).Live(noteID); !live || text != "again" {
		t.Fatalf("the note after the writes = %q, %t; want it live", text, live)
	}
}

// TestAKindWithoutACredentialKeepsNone pins that a kind without a credential reports none, returns no
// generated one and writes histories without a credential marker, whatever its spec says, and that a planted
// entry with a marker is no version of it.
func TestAKindWithoutACredentialKeepsNone(t *testing.T) {
	f := newNoteFixture(t)

	created, err := f.create(t, note{Text: "hello"})
	if err != nil || created.View.HasCredential {
		t.Fatalf("create = %+v, %v", created, err)
	}

	f.store.Await(t)

	changed, err := f.change(t, "again")
	if err != nil || changed.Generated != "" || changed.View.HasCredential {
		t.Fatalf("change = %+v, %v", changed, err)
	}

	key := noteNames.Key(noteTenant, noteID)
	f.store.Memory.PutOutOfBand(managedstore.HistoryLocation(key, 1000),
		[]byte(`{"schema_version":1,"operation":"replace","secret":"set","time":"2026-12-15T12:00:00Z","resource":{"text":"planted"}}`))

	history, err := f.service.History(context.Background(), noteTenant, noteID)
	if err != nil || len(history) != 2 {
		t.Fatalf("history = %+v, %v", history, err)
	}

	for _, entry := range history {
		if entry.Credential != "" || entry.Resource == nil || entry.Resource.Text == "planted" {
			t.Fatalf("history entry = %+v; want one the service wrote, without a credential marker", entry)
		}
	}
}

// TestAWriteOfATenantWithoutTheKindIsNoWrite pins that a write to a tenant without the kind is refused before
// it counts: the counter of writes stays empty.
func TestAWriteOfATenantWithoutTheKindIsNoWrite(t *testing.T) {
	f := newNoteFixture(t)

	write := noteWrite(noteID)
	write.Tenant = "elsewhere"

	_, err := f.service.Run(context.Background(), managedresource.OperationDelete, write,
		func(managedresource.Write, managedresource.Rules[note, string], managedstore.Repository) (managedresource.Result[note], error) {
			t.Fatal("the write ran for a tenant without the kind")

			return managedresource.Result[note]{}, nil
		})
	if problemKind(t, err) != managedresource.ProblemDisabled {
		t.Fatalf("write to a tenant without the kind: %v", err)
	}

	err = f.service.RefuseOversized(managedresource.ImportOptions{Tenant: "elsewhere"}, managedresource.MaxImportEntries+1)
	if problemKind(t, err) != managedresource.ProblemDisabled {
		t.Fatalf("oversized import of a tenant without the kind: %v", err)
	}

	if count := testutil.CollectAndCount(f.service.Collector(), noteNames.Metric+"_writes_total"); count != 0 {
		t.Fatalf("refused writes counted: %d series", count)
	}
}

// TestARecordOfANewerSchemaIsLeftAlone writes a record of a schema this instance does not understand. A change
// refuses to write over it, a create finds it in the way, and a delete leaves a tombstone, because the record
// was a resource for a newer instance.
func TestARecordOfANewerSchemaIsLeftAlone(t *testing.T) {
	f := newNoteFixture(t)
	key := noteNames.Key(noteTenant, noteID)

	value, _ := json.Marshal(managedstore.Envelope{SchemaVersion: 2, Resource: json.RawMessage(`{"text":"from the future","created_at":"2026-12-15T12:00:00Z"}`)})
	if _, err := f.store.Memory.Create(context.Background(), key, value); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	_, err := f.change(t, "older")

	var failed *managedresource.Problem
	if !errors.As(err, &failed) || failed.Kind != managedresource.ProblemInvalid || !strings.Contains(failed.Fields[0].Detail, "schema") {
		t.Fatalf("change over a newer record: %v", err)
	}

	if _, err = f.create(t, note{Text: "older"}); problemKind(t, err) != managedresource.ProblemExists {
		t.Fatalf("create over a newer record: %v", err)
	}

	_, err = f.service.Run(context.Background(), managedresource.OperationDelete, noteWrite(noteID),
		func(write managedresource.Write, rules managedresource.Rules[note, string], repository managedstore.Repository) (managedresource.Result[note], error) {
			return f.service.RemoveRecord(context.Background(), rules, repository, write)
		})
	if err != nil {
		t.Fatalf("delete of a newer record: %v", err)
	}

	record, err := f.store.Memory.Get(context.Background(), key)
	if err != nil || !strings.Contains(string(record.Value), "deleted_at") {
		t.Fatalf("the newer record after its delete = %s, %v; want a tombstone", record.Value, err)
	}
}
