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

package managedstore_test

import (
	"errors"
	"testing"

	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/managedstore/storetest"
)

// TestMemoryRepositoryKeepsTheContract runs the repository contract against the in-memory repository, so that
// tests built on it see what the real store would do.
func TestMemoryRepositoryKeepsTheContract(t *testing.T) {
	storetest.RunContract(t, func(*testing.T) storetest.Store {
		repository := managedstore.NewMemoryRepository()

		return storetest.Store{
			Repository:   repository,
			PutOutOfBand: func(_ *testing.T, location string, value []byte) { repository.PutOutOfBand(location, value) },
			Compact:      func(*testing.T) { repository.Compact() },
		}
	})
}

// TestMemoryRepositoryOutage verifies that every operation answers ErrUnavailable during an outage and that a
// running watch ends.
func TestMemoryRepositoryOutage(t *testing.T) {
	repository := managedstore.NewMemoryRepository()
	ctx := t.Context()
	key := storetest.Key("one")

	if _, err := repository.Create(ctx, key, []byte("x")); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	batches := repository.Watch(ctx, repository.Revision())

	repository.SetUnavailable(true)

	if batch := <-batches; !errors.Is(batch.Err, managedstore.ErrUnavailable) {
		t.Fatalf("watch during an outage = %+v, want ErrUnavailable", batch)
	}

	_, getErr := repository.Get(ctx, key)
	_, listErr := repository.List(ctx)
	_, createErr := repository.Create(ctx, storetest.Key("two"), []byte("x"))
	_, replaceErr := repository.Replace(ctx, key, []byte("y"), managedstore.AnyRevision)
	_, deleteErr := repository.Delete(ctx, key, managedstore.AnyRevision)

	for operation, err := range map[string]error{"Get": getErr, "List": listErr, "Create": createErr, "Replace": replaceErr, "Delete": deleteErr} {
		if !errors.Is(err, managedstore.ErrUnavailable) {
			t.Fatalf("%s during an outage error = %v, want ErrUnavailable", operation, err)
		}
	}

	repository.SetUnavailable(false)

	if read, err := repository.Get(ctx, key); err != nil || string(read.Value) != "x" {
		t.Fatalf("Get() after the outage = %+v, %v, want the untouched record", read, err)
	}
}

// TestMemoryRepositoryDeletesAHistoryEntryOutOfBand verifies that an entry planted in a history can be taken
// away again past the repository, as from a store a tool edits.
func TestMemoryRepositoryDeletesAHistoryEntryOutOfBand(t *testing.T) {
	repository := managedstore.NewMemoryRepository()
	key := storetest.Key("planted")
	location := managedstore.HistoryLocation(key, 7)

	if _, err := repository.Create(t.Context(), key, []byte("v"), managedstore.WithHistory([]byte("h"))); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	planted := repository.PutOutOfBand(location, []byte("planted"))

	if removed := repository.DeleteOutOfBand(location); removed <= planted {
		t.Fatalf("DeleteOutOfBand() = revision %d, want one after %d", removed, planted)
	}

	versions, err := repository.History(t.Context(), key)
	if err != nil || len(versions) != 1 || string(versions[0].Value) != "h" {
		t.Fatalf("History() after the delete = %+v, %v, want the entry of the create alone", versions, err)
	}
}
