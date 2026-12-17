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

// Package storetest holds the contract every repository of managed resources has to keep. The in-memory
// repository and the repository over the real store run the same tests.
package storetest

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// waitTimeout bounds how long a test waits for a watch to deliver.
	waitTimeout = 10 * time.Second

	testTenant = "default"
	testKind   = "test/items"

	identifierOne = "one"
	identifierTwo = "two"

	valueFirst  = "first"
	valueSecond = "second"
)

// Store is what the contract needs from a repository under test beyond the repository itself.
type Store struct {
	Repository managedstore.Repository

	// PutOutOfBand writes a value to a location below the root without the repository.
	PutOutOfBand func(t *testing.T, location string, value []byte)

	// Compact makes the store forget its history up to the current revision.
	Compact func(t *testing.T)
}

// Key returns a key of the test tenant for an identifier.
func Key(identifier string) managedstore.Key {
	return managedstore.Key{Tenant: testTenant, Kind: testKind, ID: identifier}
}

// RunContract runs the repository contract against a fresh store per subtest.
func RunContract(t *testing.T, open func(t *testing.T) Store) {
	t.Helper()

	tests := map[string]func(t *testing.T, store Store){
		"create, get and list":              testCreateGetList,
		"create refuses an existing record": testCreateExisting,
		"replace is conditional":            testReplace,
		"delete is conditional":             testDelete,
		"writes are validated":              testWriteValidation,
		"a list is read at one revision":    testListRevision,
		"a watch delivers changes in order": testWatchOrder,
		"a watch reports foreign locations": testWatchForeignLocation,
		"a watch from a compacted revision": testWatchCompacted,
		"a watch from the oldest revision":  testWatchAtCompactedRevision,
		"a watch ends with its context":     testWatchContext,
		"a caller that gave up":             testCanceledCaller,
		"the largest value":                 testLargestValue,
		"tenants do not reach into another": testTenantPrefixes,
	}

	for name, test := range historyTests() {
		tests[name] = test
	}

	for name, test := range linkedTests() {
		tests[name] = test
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) { test(t, open(t)) })
	}
}

// testCreateGetList verifies that a created record is read back with its revision.
func testCreateGetList(t *testing.T, store Store) {
	ctx := t.Context()

	created := mustCreate(t, store, Key(identifierOne), valueFirst)
	if created.Revision <= 0 || created.Key != Key(identifierOne) || created.Location != Key(identifierOne).Location() {
		t.Fatalf("Create() = %+v, want the record with its key, location and revision", created)
	}

	read, err := store.Repository.Get(ctx, Key(identifierOne))
	if err != nil || string(read.Value) != valueFirst || read.Revision != created.Revision {
		t.Fatalf("Get() = %+v, %v, want the created record", read, err)
	}

	if _, err = store.Repository.Get(ctx, Key("absent")); !errors.Is(err, managedstore.ErrNotFound) {
		t.Fatalf("Get(absent) error = %v, want ErrNotFound", err)
	}

	if _, err = store.Repository.Get(ctx, Key("with/slash")); !errors.Is(err, managedstore.ErrInvalidKey) {
		t.Fatalf("Get(invalid key) error = %v, want ErrInvalidKey", err)
	}

	mustCreate(t, store, Key(identifierTwo), valueSecond)

	listing, err := store.Repository.List(ctx)
	if err != nil || len(listing.Records) != 2 {
		t.Fatalf("List() = %+v, %v, want two records", listing, err)
	}
}

// testCreateExisting verifies that a second create of one key is refused and changes nothing.
func testCreateExisting(t *testing.T, store Store) {
	created := mustCreate(t, store, Key(identifierOne), valueFirst)

	if _, err := store.Repository.Create(t.Context(), Key(identifierOne), []byte("again")); !errors.Is(err, managedstore.ErrExists) {
		t.Fatalf("second Create() error = %v, want ErrExists", err)
	}

	read, err := store.Repository.Get(t.Context(), Key(identifierOne))
	if err != nil || string(read.Value) != valueFirst || read.Revision != created.Revision {
		t.Fatalf("Get() after a refused create = %+v, %v, want the first record untouched", read, err)
	}
}

// testReplace verifies the conditions of a replace: the record exists and carries the named revision.
func testReplace(t *testing.T, store Store) {
	ctx := t.Context()

	if _, err := store.Repository.Replace(ctx, Key(identifierOne), []byte("x"), managedstore.AnyRevision); !errors.Is(err, managedstore.ErrNotFound) {
		t.Fatalf("Replace(absent) error = %v, want ErrNotFound", err)
	}

	created := mustCreate(t, store, Key(identifierOne), valueFirst)

	replaced, err := store.Repository.Replace(ctx, Key(identifierOne), []byte(valueSecond), created.Revision)
	if err != nil || replaced.Revision <= created.Revision || string(replaced.Value) != valueSecond {
		t.Fatalf("Replace() = %+v, %v, want a newer revision", replaced, err)
	}

	if _, err = store.Repository.Replace(ctx, Key(identifierOne), []byte("stale"), created.Revision); !errors.Is(err, managedstore.ErrRevisionMismatch) {
		t.Fatalf("Replace(stale revision) error = %v, want ErrRevisionMismatch", err)
	}

	if _, err = store.Repository.Replace(ctx, Key(identifierOne), []byte("third"), managedstore.AnyRevision); err != nil {
		t.Fatalf("Replace(any revision) error = %v", err)
	}
}

// testDelete verifies the conditions of a delete and that it returns a newer store revision.
func testDelete(t *testing.T, store Store) {
	ctx := t.Context()

	if _, err := store.Repository.Delete(ctx, Key(identifierOne), managedstore.AnyRevision); !errors.Is(err, managedstore.ErrNotFound) {
		t.Fatalf("Delete(absent) error = %v, want ErrNotFound", err)
	}

	created := mustCreate(t, store, Key(identifierOne), valueFirst)

	replaced, err := store.Repository.Replace(ctx, Key(identifierOne), []byte(valueSecond), created.Revision)
	if err != nil {
		t.Fatalf("Replace() error = %v", err)
	}

	if _, err = store.Repository.Delete(ctx, Key(identifierOne), created.Revision); !errors.Is(err, managedstore.ErrRevisionMismatch) {
		t.Fatalf("Delete(stale revision) error = %v, want ErrRevisionMismatch", err)
	}

	revision, err := store.Repository.Delete(ctx, Key(identifierOne), replaced.Revision)
	if err != nil || revision <= replaced.Revision {
		t.Fatalf("Delete() = %d, %v, want a revision after %d", revision, err, replaced.Revision)
	}

	if _, err = store.Repository.Get(ctx, Key(identifierOne)); !errors.Is(err, managedstore.ErrNotFound) {
		t.Fatalf("Get() after the delete error = %v, want ErrNotFound", err)
	}
}

// testWriteValidation verifies that no repository stores an invalid key or an oversized value.
func testWriteValidation(t *testing.T, store Store) {
	ctx := t.Context()
	invalid := managedstore.Key{Tenant: testTenant, Kind: testKind, ID: "with/slash"}

	if _, err := store.Repository.Create(ctx, invalid, []byte("x")); !errors.Is(err, managedstore.ErrInvalidKey) {
		t.Fatalf("Create(invalid key) error = %v, want ErrInvalidKey", err)
	}

	large := make([]byte, managedstore.MaxValueBytes+1)
	if _, err := store.Repository.Create(ctx, Key("large"), large); !errors.Is(err, managedstore.ErrValueTooLarge) {
		t.Fatalf("Create(oversized value) error = %v, want ErrValueTooLarge", err)
	}

	mustCreate(t, store, Key(identifierOne), valueFirst)

	if _, err := store.Repository.Replace(ctx, Key(identifierOne), large, managedstore.AnyRevision); !errors.Is(err, managedstore.ErrValueTooLarge) {
		t.Fatalf("Replace(oversized value) error = %v, want ErrValueTooLarge", err)
	}
}

// testListRevision verifies that the revision of a list is a valid start for a watch: nothing is delivered
// twice and nothing is lost.
func testListRevision(t *testing.T, store Store) {
	mustCreate(t, store, Key(identifierOne), valueFirst)

	listing, err := store.Repository.List(t.Context())
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	later := mustCreate(t, store, Key(identifierTwo), valueSecond)
	if later.Revision <= listing.Revision {
		t.Fatalf("a write after the list has revision %d, list revision %d", later.Revision, listing.Revision)
	}

	events := collect(t, store.Repository.Watch(t.Context(), listing.Revision), 1)
	if events[0].Key != Key(identifierTwo) || events[0].Revision != later.Revision {
		t.Fatalf("first event after the list = %+v, want the later write only", events[0])
	}
}

// testWatchOrder verifies that a watch delivers puts and deletes in the order of their revisions.
func testWatchOrder(t *testing.T, store Store) {
	ctx := t.Context()

	listing, err := store.Repository.List(ctx)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	batches := store.Repository.Watch(ctx, listing.Revision)
	created := mustCreate(t, store, Key(identifierOne), valueFirst)

	replaced, err := store.Repository.Replace(ctx, Key(identifierOne), []byte(valueSecond), created.Revision)
	if err != nil {
		t.Fatalf("Replace() error = %v", err)
	}

	deleted, err := store.Repository.Delete(ctx, Key(identifierOne), replaced.Revision)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	events := collect(t, batches, 3)
	want := []struct {
		value    string
		revision int64
		deleted  bool
	}{{valueFirst, created.Revision, false}, {valueSecond, replaced.Revision, false}, {"", deleted, true}}

	for position, expected := range want {
		event := events[position]
		if event.Key != Key(identifierOne) || string(event.Value) != expected.value || event.Revision != expected.revision || event.Deleted != expected.deleted {
			t.Fatalf("event %d = %+v, want value %q revision %d deleted %v", position, event, expected.value, expected.revision, expected.deleted)
		}
	}
}

// testWatchForeignLocation verifies that a location that is no record key is reported, not hidden.
func testWatchForeignLocation(t *testing.T, store Store) {
	ctx := t.Context()

	listing, err := store.Repository.List(ctx)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	const location = managedstore.TenantsSegment + testTenant + "/stray"

	batches := store.Repository.Watch(ctx, listing.Revision)

	store.PutOutOfBand(t, location, []byte("x"))

	events := collect(t, batches, 1)
	if events[0].Location != location || events[0].KeyError == "" || events[0].Key != (managedstore.Key{}) {
		t.Fatalf("event = %+v, want the foreign location with a key error", events[0])
	}

	listing, err = store.Repository.List(ctx)
	if err != nil || len(listing.Records) != 1 || listing.Records[0].KeyError == "" {
		t.Fatalf("List() = %+v, %v, want the foreign location with a key error", listing, err)
	}
}

// testWatchCompacted verifies that a watch from a forgotten revision ends with ErrCompacted.
func testWatchCompacted(t *testing.T, store Store) {
	listing, err := store.Repository.List(t.Context())
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	mustCreate(t, store, Key(identifierOne), valueFirst)
	mustCreate(t, store, Key(identifierTwo), valueSecond)
	store.Compact(t)

	select {
	case batch, open := <-store.Repository.Watch(t.Context(), listing.Revision):
		if !open || !errors.Is(batch.Err, managedstore.ErrCompacted) {
			t.Fatalf("watch from a compacted revision = %+v (open %v), want ErrCompacted", batch, open)
		}
	case <-time.After(waitTimeout):
		t.Fatal("watch from a compacted revision delivered nothing")
	}
}

// testWatchAtCompactedRevision verifies the edge of compaction: a watch from the oldest revision the store
// still keeps works, so that a reader whose full read is at that revision loses nothing.
func testWatchAtCompactedRevision(t *testing.T, store Store) {
	mustCreate(t, store, Key(identifierOne), valueFirst)
	store.Compact(t)

	listing, err := store.Repository.List(t.Context())
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	batches := store.Repository.Watch(t.Context(), listing.Revision)
	later := mustCreate(t, store, Key(identifierTwo), valueSecond)

	events := collect(t, batches, 1)
	if events[0].Key != Key(identifierTwo) || events[0].Revision != later.Revision {
		t.Fatalf("event after a watch from the compacted revision = %+v, want the later write", events[0])
	}
}

// testWatchContext verifies that a watch closes its channel, without an error, when its context ends.
func testWatchContext(t *testing.T, store Store) {
	listing, err := store.Repository.List(t.Context())
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	batches := store.Repository.Watch(ctx, listing.Revision)

	cancel()

	deadline := time.After(waitTimeout)

	for {
		select {
		case batch, open := <-batches:
			if !open {
				return
			}

			if batch.Err != nil {
				t.Fatalf("watch ended with %v, want it to close with its context", batch.Err)
			}
		case <-deadline:
			t.Fatal("watch stayed open after its context ended")
		}
	}
}

// testCanceledCaller verifies that a caller that gave up gets its own reason back and writes nothing.
func testCanceledCaller(t *testing.T, store Store) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueFirst)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Create(canceled) error = %v, want context.Canceled", err)
	}

	if _, err := store.Repository.List(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("List(canceled) error = %v, want context.Canceled", err)
	}

	if _, err := store.Repository.Get(t.Context(), Key(identifierOne)); !errors.Is(err, managedstore.ErrNotFound) {
		t.Fatalf("Get() after a canceled create error = %v, want ErrNotFound", err)
	}
}

// testLargestValue verifies that a value of exactly the limit is stored and read back whole.
func testLargestValue(t *testing.T, store Store) {
	largest := bytes.Repeat([]byte("v"), managedstore.MaxValueBytes)

	created, err := store.Repository.Create(t.Context(), Key(identifierOne), largest)
	if err != nil {
		t.Fatalf("Create(largest value) error = %v", err)
	}

	read, err := store.Repository.Get(t.Context(), Key(identifierOne))
	if err != nil || !bytes.Equal(read.Value, largest) || read.Revision != created.Revision {
		t.Fatalf("Get(largest value) = %d bytes at revision %d, %v", len(read.Value), read.Revision, err)
	}
}

// testTenantPrefixes verifies that a tenant whose name begins another tenant's name shares nothing with it.
func testTenantPrefixes(t *testing.T, store Store) {
	short := managedstore.Key{Tenant: "a", Kind: testKind, ID: identifierOne}
	long := managedstore.Key{Tenant: "ab", Kind: testKind, ID: identifierOne}

	mustCreate(t, store, short, "short")
	mustCreate(t, store, long, "long")

	for key, want := range map[managedstore.Key]string{short: "short", long: "long"} {
		read, err := store.Repository.Get(t.Context(), key)
		if err != nil || string(read.Value) != want || read.Key != key {
			t.Fatalf("Get(%s) = %+v, %v, want %q", key, read, err, want)
		}
	}
}

// mustCreate stores a record or fails the test.
func mustCreate(t *testing.T, store Store, key managedstore.Key, value string) managedstore.Record {
	t.Helper()

	record, err := store.Repository.Create(t.Context(), key, []byte(value))
	if err != nil {
		t.Fatalf("Create(%s) error = %v", key, err)
	}

	return record
}

// collect reads events from a watch until it has the wanted number, skipping progress notifications. Every
// batch must carry the revision the reader's applied revision is built on: that of its last event, and never
// an older one than the batch before.
func collect(t *testing.T, batches <-chan managedstore.Batch, count int) []managedstore.Event {
	t.Helper()

	var (
		events   []managedstore.Event
		revision int64
	)

	deadline := time.After(waitTimeout)

	for len(events) < count {
		select {
		case batch, open := <-batches:
			if !open || batch.Err != nil {
				t.Fatalf("watch ended early: open %v, error %v, events so far %d", open, batch.Err, len(events))
			}

			if count := len(batch.Events); count > 0 && batch.Revision != batch.Events[count-1].Revision {
				t.Fatalf("batch revision %d differs from that of its last event, %d", batch.Revision, batch.Events[count-1].Revision)
			}

			if batch.Revision < revision {
				t.Fatalf("batch revision %d follows %d", batch.Revision, revision)
			}

			revision = batch.Revision
			events = append(events, batch.Events...)
		case <-deadline:
			t.Fatalf("watch delivered %d of %d events", len(events), count)
		}
	}

	return events
}
