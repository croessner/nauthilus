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

package storetest

import (
	"errors"
	"fmt"
	"testing"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// historyTests returns the part of the contract about the versions a store keeps of a record.
func historyTests() map[string]func(t *testing.T, store Store) {
	return map[string]func(t *testing.T, store Store){
		"history follows the writes":                testHistoryFollowsWrites,
		"history keeps the newest versions":         testHistoryKeepsNewest,
		"history is neither listed nor watched":     testHistoryOutsideRecords,
		"a delete ends the history":                 testHistoryEndsWithDelete,
		"a new history drops the old one":           testHistoryStartsAnew,
		"a refused write leaves the history":        testHistoryOfRefusedWrite,
		"history needs the revision it replaces":    testHistoryNeedsRevision,
		"value and history share the bound":         testHistorySharesBound,
		"history of a key that names no record":     testHistoryOfInvalidKey,
		"history of one key is its own":             testHistoryPerKey,
		"a write without history keeps the history": testWriteWithoutHistory,
		"a create drops a history left behind":      testCreateDropsLeftHistory,
	}
}

// testCreateDropsLeftHistory verifies that a record created under a key whose history outlived its record, as
// a removal past the repository leaves it, starts with a history of its own, also when its write carries no
// entry.
func testCreateDropsLeftHistory(t *testing.T, store Store) {
	for _, entry := range [][]byte{nil, []byte("new")} {
		key := Key(identifierOne + string(entry))
		store.PutOutOfBand(t, managedstore.HistoryLocation(key, 3), []byte("left"))

		if versions, err := store.Repository.History(t.Context(), key); err != nil || len(versions) != 1 {
			t.Fatalf("History() of the history left behind = %+v, %v", versions, err)
		}

		var options []managedstore.WriteOption
		if entry != nil {
			options = append(options, managedstore.WithHistory(entry))
		}

		created, err := store.Repository.Create(t.Context(), key, []byte(valueFirst), options...)
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}

		var want []managedstore.Version
		if entry != nil {
			want = []managedstore.Version{{Value: entry, Revision: created.Revision}}
		}

		expectHistory(t, store, key, want)
	}
}

// testHistoryFollowsWrites verifies that every write with an entry adds it, read oldest first, each with the
// revision of the version it describes.
func testHistoryFollowsWrites(t *testing.T, store Store) {
	ctx := t.Context()

	created, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueFirst), managedstore.WithHistory([]byte("h1")))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	replaced, err := store.Repository.Replace(ctx, Key(identifierOne), []byte(valueSecond), created.Revision,
		managedstore.WithHistory([]byte("h2")))
	if err != nil {
		t.Fatalf("Replace() error = %v", err)
	}

	expectHistory(t, store, Key(identifierOne), []managedstore.Version{
		{Value: []byte("h1"), Revision: created.Revision}, {Value: []byte("h2"), Revision: replaced.Revision},
	})
}

// testHistoryKeepsNewest verifies that a record keeps HistoryVersions entries and drops the oldest.
func testHistoryKeepsNewest(t *testing.T, store Store) {
	ctx := t.Context()

	record, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueFirst), managedstore.WithHistory([]byte("h0")))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	want := []managedstore.Version{{Value: []byte("h0"), Revision: record.Revision}}

	for index := 1; index < managedstore.HistoryVersions+3; index++ {
		entry := fmt.Appendf(nil, "h%d", index)

		record, err = store.Repository.Replace(ctx, Key(identifierOne), entry, record.Revision, managedstore.WithHistory(entry))
		if err != nil {
			t.Fatalf("Replace(%d) error = %v", index, err)
		}

		want = append(want, managedstore.Version{Value: entry, Revision: record.Revision})
	}

	expectHistory(t, store, Key(identifierOne), want[len(want)-managedstore.HistoryVersions:])
}

// testHistoryOutsideRecords verifies that entries are no records: a list and a watch show the record alone.
func testHistoryOutsideRecords(t *testing.T, store Store) {
	ctx := t.Context()

	before, err := store.Repository.List(ctx)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	created, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueFirst), managedstore.WithHistory([]byte("h1")))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	listing, err := store.Repository.List(ctx)
	if err != nil || len(listing.Records) != 1 || listing.Records[0].Key != Key(identifierOne) {
		t.Fatalf("List() = %+v, %v, want the record alone", listing, err)
	}

	events := collect(t, store.Repository.Watch(ctx, before.Revision), 1)
	if events[0].Key != Key(identifierOne) || events[0].Revision != created.Revision {
		t.Fatalf("watch = %+v, want the record alone", events)
	}
}

// testHistoryEndsWithDelete verifies that a delete removes the history with the record, and that a new record
// under the key starts its own.
func testHistoryEndsWithDelete(t *testing.T, store Store) {
	ctx := t.Context()

	created, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueFirst), managedstore.WithHistory([]byte("old")))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if _, err = store.Repository.Delete(ctx, Key(identifierOne), created.Revision); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	expectHistory(t, store, Key(identifierOne), nil)

	again, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueSecond), managedstore.WithHistory([]byte("new")))
	if err != nil {
		t.Fatalf("second Create() error = %v", err)
	}

	expectHistory(t, store, Key(identifierOne), []managedstore.Version{{Value: []byte("new"), Revision: again.Revision}})
}

// testHistoryStartsAnew verifies that a replace with a new history keeps its own entry alone.
func testHistoryStartsAnew(t *testing.T, store Store) {
	ctx := t.Context()

	created, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueFirst), managedstore.WithHistory([]byte("old")))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	replaced, err := store.Repository.Replace(ctx, Key(identifierOne), []byte(valueSecond), created.Revision,
		managedstore.WithNewHistory([]byte("new")))
	if err != nil {
		t.Fatalf("Replace() error = %v", err)
	}

	expectHistory(t, store, Key(identifierOne), []managedstore.Version{{Value: []byte("new"), Revision: replaced.Revision}})
}

// testHistoryOfRefusedWrite verifies that a write the store refuses adds no entry.
func testHistoryOfRefusedWrite(t *testing.T, store Store) {
	ctx := t.Context()

	created, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueFirst), managedstore.WithHistory([]byte("h1")))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if _, err = store.Repository.Replace(ctx, Key(identifierOne), []byte("stale"), created.Revision+100,
		managedstore.WithHistory([]byte("stale"))); !errors.Is(err, managedstore.ErrRevisionMismatch) {
		t.Fatalf("Replace(stale) error = %v, want ErrRevisionMismatch", err)
	}

	if _, err = store.Repository.Create(ctx, Key(identifierOne), []byte("again"), managedstore.WithHistory([]byte("again"))); !errors.Is(err, managedstore.ErrExists) {
		t.Fatalf("second Create() error = %v, want ErrExists", err)
	}

	expectHistory(t, store, Key(identifierOne), []managedstore.Version{{Value: []byte("h1"), Revision: created.Revision}})
}

// testHistoryNeedsRevision verifies that an entry is written only by a replace that names the revision it
// replaces, because the entry is named by it.
func testHistoryNeedsRevision(t *testing.T, store Store) {
	mustCreate(t, store, Key(identifierOne), valueFirst)

	_, err := store.Repository.Replace(t.Context(), Key(identifierOne), []byte(valueSecond), managedstore.AnyRevision,
		managedstore.WithHistory([]byte("h")))
	if !errors.Is(err, managedstore.ErrHistoryNeedsRevision) {
		t.Fatalf("Replace(any revision, history) error = %v, want ErrHistoryNeedsRevision", err)
	}
}

// testHistorySharesBound verifies that a value and its entry together stay within MaxValueBytes.
func testHistorySharesBound(t *testing.T, store Store) {
	largest := make([]byte, managedstore.MaxValueBytes)

	if _, err := store.Repository.Create(t.Context(), Key(identifierOne), largest, managedstore.WithHistory([]byte("h"))); !errors.Is(err, managedstore.ErrValueTooLarge) {
		t.Fatalf("Create(largest value with history) error = %v, want ErrValueTooLarge", err)
	}
}

// testHistoryOfInvalidKey verifies that the history of a key that can name no record is refused, and that of a
// key without a record is empty.
func testHistoryOfInvalidKey(t *testing.T, store Store) {
	if _, err := store.Repository.History(t.Context(), Key("with/slash")); !errors.Is(err, managedstore.ErrInvalidKey) {
		t.Fatalf("History(invalid key) error = %v, want ErrInvalidKey", err)
	}

	expectHistory(t, store, Key("absent"), nil)
}

// testHistoryPerKey verifies that the history of a key holds nothing of a key whose identifier begins like it,
// nor of a key whose kind continues below its identifier, and that a delete removes its own history alone.
func testHistoryPerKey(t *testing.T, store Store) {
	ctx := t.Context()
	nested := managedstore.Key{Tenant: testTenant, Kind: testKind + "/a", ID: "b"}

	short, err := store.Repository.Create(ctx, Key("a"), []byte(valueFirst), managedstore.WithHistory([]byte("short")))
	if err != nil {
		t.Fatalf("Create(a) error = %v", err)
	}

	for key, entry := range map[managedstore.Key]string{Key("ab"): "begins alike", nested: "nested"} {
		if _, err = store.Repository.Create(ctx, key, []byte(valueSecond), managedstore.WithHistory([]byte(entry))); err != nil {
			t.Fatalf("Create(%s) error = %v", key, err)
		}
	}

	expectHistory(t, store, Key("a"), []managedstore.Version{{Value: []byte("short"), Revision: short.Revision}})

	if _, err = store.Repository.Delete(ctx, Key("a"), short.Revision); err != nil {
		t.Fatalf("Delete(a) error = %v", err)
	}

	if versions, err := store.Repository.History(ctx, nested); err != nil || len(versions) != 1 {
		t.Fatalf("History(%s) after the delete of a = %+v, %v, want its own entry", nested, versions, err)
	}
}

// testWriteWithoutHistory verifies that a write without an entry leaves the entries as they are.
func testWriteWithoutHistory(t *testing.T, store Store) {
	ctx := t.Context()

	created, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueFirst), managedstore.WithHistory([]byte("h1")))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if _, err = store.Repository.Replace(ctx, Key(identifierOne), []byte(valueSecond), managedstore.AnyRevision); err != nil {
		t.Fatalf("Replace() error = %v", err)
	}

	expectHistory(t, store, Key(identifierOne), []managedstore.Version{{Value: []byte("h1"), Revision: created.Revision}})
}

// expectHistory reads the history of a key and compares it with the versions wanted, oldest first.
func expectHistory(t *testing.T, store Store, key managedstore.Key, want []managedstore.Version) {
	t.Helper()

	versions, err := store.Repository.History(t.Context(), key)
	if err != nil {
		t.Fatalf("History(%s) error = %v", key, err)
	}

	if len(versions) != len(want) {
		t.Fatalf("History(%s) = %d versions, want %d: %+v", key, len(versions), len(want), versions)
	}

	for index := range want {
		if string(versions[index].Value) != string(want[index].Value) || versions[index].Revision != want[index].Revision {
			t.Fatalf("History(%s)[%d] = %q at %d, want %q at %d", key, index,
				versions[index].Value, versions[index].Revision, want[index].Value, want[index].Revision)
		}
	}
}
