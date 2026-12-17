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
	"testing"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	identifierClaimOne = "claim-one"
	identifierClaimTwo = "claim-two"
	valueClaim         = "owned"
)

// linkedTests returns the part of the contract about the linked records a write changes or holds.
func linkedTests() map[string]func(t *testing.T, store Store) {
	return map[string]func(t *testing.T, store Store){
		"a write stores its linked records with it":     testLinkedStoredTogether,
		"a linked record that exists refuses a create":  testLinkedRefusesCreate,
		"a replace moves its linked records":            testLinkedMoved,
		"a held linked record has to stay unchanged":    testLinkedHeld,
		"a record that exists wins over linked records": testLinkedExistsFirst,
		"linked records are validated":                  testLinkedValidation,
		"a replace of any revision names a moved link":  testLinkedChangedAtAnyRevision,
	}
}

// claimKey returns the key of a linked record in the test tenant.
func claimKey(identifier string) managedstore.Key {
	return managedstore.Key{Tenant: testTenant, Kind: testKind + "-claims", ID: identifier}
}

// testLinkedStoredTogether verifies that a create stores its linked record at the revision of its record.
func testLinkedStoredTogether(t *testing.T, store Store) {
	created, err := store.Repository.Create(t.Context(), Key(identifierOne), []byte(valueFirst), managedstore.WithLinked(
		managedstore.Linked{Key: claimKey(identifierClaimOne), Value: []byte(valueClaim)}))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	claim := mustGet(t, store, claimKey(identifierClaimOne))
	if claim.Revision != created.Revision || string(claim.Value) != valueClaim {
		t.Fatalf("linked record = %+v, want the value at revision %d", claim, created.Revision)
	}
}

// testLinkedRefusesCreate verifies that a create whose linked record has to be absent and is not changes
// nothing and answers ErrLinkedChanged.
func testLinkedRefusesCreate(t *testing.T, store Store) {
	held := mustCreate(t, store, claimKey(identifierClaimOne), valueClaim)

	_, err := store.Repository.Create(t.Context(), Key(identifierOne), []byte(valueFirst), managedstore.WithLinked(
		managedstore.Linked{Key: claimKey(identifierClaimOne), Value: []byte("other")}))
	if !errors.Is(err, managedstore.ErrLinkedChanged) {
		t.Fatalf("Create() error = %v, want ErrLinkedChanged", err)
	}

	if _, err = store.Repository.Get(t.Context(), Key(identifierOne)); !errors.Is(err, managedstore.ErrNotFound) {
		t.Fatalf("Get() of the refused record error = %v, want ErrNotFound", err)
	}

	if claim := mustGet(t, store, claimKey(identifierClaimOne)); claim.Revision != held.Revision || string(claim.Value) != valueClaim {
		t.Fatalf("linked record = %+v, want it unchanged", claim)
	}
}

// testLinkedMoved verifies that a replace removes one linked record and stores another in its transaction.
func testLinkedMoved(t *testing.T, store Store) {
	ctx := t.Context()

	created, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueFirst), managedstore.WithLinked(
		managedstore.Linked{Key: claimKey(identifierClaimOne), Value: []byte(valueClaim)}))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	replaced, err := store.Repository.Replace(ctx, Key(identifierOne), []byte(valueSecond), created.Revision, managedstore.WithLinked(
		managedstore.Linked{Key: claimKey(identifierClaimOne), Revision: created.Revision, Action: managedstore.LinkedRemove},
		managedstore.Linked{Key: claimKey(identifierClaimTwo), Value: []byte(valueClaim)}))
	if err != nil {
		t.Fatalf("Replace() error = %v", err)
	}

	if _, err = store.Repository.Get(ctx, claimKey(identifierClaimOne)); !errors.Is(err, managedstore.ErrNotFound) {
		t.Fatalf("Get() of the removed linked record error = %v, want ErrNotFound", err)
	}

	if claim := mustGet(t, store, claimKey(identifierClaimTwo)); claim.Revision != replaced.Revision {
		t.Fatalf("stored linked record = %+v, want revision %d", claim, replaced.Revision)
	}
}

// testLinkedChangedAtAnyRevision verifies that a replace that names no revision answers ErrLinkedChanged, not
// a revision mismatch, when only its linked record moved.
func testLinkedChangedAtAnyRevision(t *testing.T, store Store) {
	mustCreate(t, store, Key(identifierOne), valueFirst)
	mustCreate(t, store, claimKey(identifierClaimOne), valueClaim)

	_, err := store.Repository.Replace(t.Context(), Key(identifierOne), []byte(valueSecond), managedstore.AnyRevision,
		managedstore.WithLinked(managedstore.Linked{Key: claimKey(identifierClaimOne), Value: []byte("other")}))
	if !errors.Is(err, managedstore.ErrLinkedChanged) {
		t.Fatalf("Replace() error = %v, want ErrLinkedChanged", err)
	}

	if record := mustGet(t, store, Key(identifierOne)); string(record.Value) != valueFirst {
		t.Fatalf("record = %q, want it unchanged", record.Value)
	}
}

// testLinkedHeld verifies that a held linked record joins the condition of a write without being written, and
// that a write refused for it leaves its record unchanged.
func testLinkedHeld(t *testing.T, store Store) {
	ctx := t.Context()
	record := mustCreate(t, store, Key(identifierOne), valueFirst)
	other := mustCreate(t, store, Key(identifierTwo), valueFirst)

	held := managedstore.WithLinked(managedstore.Linked{Key: Key(identifierTwo), Revision: other.Revision, Action: managedstore.LinkedHold})

	replaced, err := store.Repository.Replace(ctx, Key(identifierOne), []byte(valueSecond), record.Revision, held)
	if err != nil {
		t.Fatalf("Replace() with a held record error = %v", err)
	}

	if unchanged := mustGet(t, store, Key(identifierTwo)); unchanged.Revision != other.Revision {
		t.Fatalf("held record = %+v, want it unchanged at revision %d", unchanged, other.Revision)
	}

	if _, err = store.Repository.Replace(ctx, Key(identifierTwo), []byte(valueSecond), other.Revision); err != nil {
		t.Fatalf("Replace() of the held record error = %v", err)
	}

	_, err = store.Repository.Replace(ctx, Key(identifierOne), []byte(valueFirst), replaced.Revision, held)
	if !errors.Is(err, managedstore.ErrLinkedChanged) {
		t.Fatalf("Replace() after the held record changed error = %v, want ErrLinkedChanged", err)
	}

	if current := mustGet(t, store, Key(identifierOne)); current.Revision != replaced.Revision {
		t.Fatalf("record = %+v, want it unchanged at revision %d", current, replaced.Revision)
	}
}

// testLinkedExistsFirst verifies that a create meets an existing record before its linked records, and a
// replace a changed record before them.
func testLinkedExistsFirst(t *testing.T, store Store) {
	ctx := t.Context()
	record := mustCreate(t, store, Key(identifierOne), valueFirst)
	mustCreate(t, store, claimKey(identifierClaimOne), valueClaim)

	changed := managedstore.WithLinked(managedstore.Linked{Key: claimKey(identifierClaimOne), Value: []byte("other")})

	if _, err := store.Repository.Create(ctx, Key(identifierOne), []byte(valueSecond), changed); !errors.Is(err, managedstore.ErrExists) {
		t.Fatalf("Create() of an existing record error = %v, want ErrExists", err)
	}

	if _, err := store.Repository.Replace(ctx, Key(identifierOne), []byte(valueSecond), record.Revision+100, changed); !errors.Is(err, managedstore.ErrRevisionMismatch) {
		t.Fatalf("Replace() at another revision error = %v, want ErrRevisionMismatch", err)
	}
}

// testLinkedValidation verifies that a write refuses linked records that are no valid companions of its record.
func testLinkedValidation(t *testing.T, store Store) {
	for name, linked := range map[string][]managedstore.Linked{
		"the record itself": {{Key: Key(identifierOne), Value: []byte(valueClaim)}},
		"a key named twice": {{Key: claimKey(identifierClaimOne)}, {Key: claimKey(identifierClaimOne)}},
		"an absent removal": {{Key: claimKey(identifierClaimOne), Action: managedstore.LinkedRemove}},
	} {
		_, err := store.Repository.Create(t.Context(), Key(identifierOne), []byte(valueFirst), managedstore.WithLinked(linked...))
		if !errors.Is(err, managedstore.ErrInvalidLinked) {
			t.Errorf("%s: Create() error = %v, want ErrInvalidLinked", name, err)
		}
	}

	_, err := store.Repository.Create(t.Context(), Key(identifierOne), []byte(valueFirst), managedstore.WithLinked(
		managedstore.Linked{Key: managedstore.Key{Tenant: testTenant, Kind: testKind, ID: "not valid"}}))
	if !errors.Is(err, managedstore.ErrInvalidKey) {
		t.Errorf("Create() with an invalid linked key error = %v, want ErrInvalidKey", err)
	}
}

// mustGet reads a record that has to exist.
func mustGet(t *testing.T, store Store, key managedstore.Key) managedstore.Record {
	t.Helper()

	record, err := store.Repository.Get(t.Context(), key)
	if err != nil {
		t.Fatalf("Get(%s) error = %v", key, err)
	}

	return record
}
