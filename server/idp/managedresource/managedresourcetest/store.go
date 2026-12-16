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

// Package managedresourcetest runs managed resource kinds over a store in memory with the copy an instance keeps
// of it, so that tests of every kind exercise the real index and synchronizer.
package managedresourcetest

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// Store is a managed resource store in memory with the copy an instance keeps of it.
type Store struct {
	Memory       *managedstore.MemoryRepository
	synchronizer *managedstore.Synchronizer
}

var _ managedresource.Store = (*Store)(nil)

// NewStore returns a store in memory whose copy knows the given kinds and follows the store until the test
// ends. It returns once the copy has read the store for the first time.
func NewStore(t testing.TB, kinds ...managedstore.Kind) *Store {
	t.Helper()

	known, err := managedstore.NewKinds(kinds...)
	if err != nil {
		t.Fatalf("kinds: %v", err)
	}

	store := &Store{Memory: managedstore.NewMemoryRepository()}
	store.synchronizer = managedstore.NewSynchronizer(store.Memory, known, managedstore.SynchronizerOptions{
		Logger: slog.New(slog.DiscardHandler), ResyncInterval: -1, RetryFloor: time.Millisecond, RetryCeiling: 5 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		store.synchronizer.Run(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	if err = store.synchronizer.WaitSynchronized(ctx); err != nil {
		t.Fatalf("first read: %v", err)
	}

	return store
}

// Index returns the copy of the store.
func (s *Store) Index() *managedstore.Index {
	return s.synchronizer.Index()
}

// Repository returns the store.
func (s *Store) Repository() managedstore.Repository {
	return s.Memory
}

// Status returns the state of the copy.
func (s *Store) Status() (managedstore.Status, bool) {
	return s.synchronizer.Status(), true
}

// Await waits until the copy shows everything the store holds now.
func (s *Store) Await(t testing.TB) {
	t.Helper()

	revision := s.Memory.Revision()
	deadline := time.Now().Add(5 * time.Second)

	for s.synchronizer.Status().AppliedRevision < revision {
		if time.Now().After(deadline) {
			t.Fatalf("the copy of the store did not reach revision %d", revision)
		}

		s.Memory.Progress()
		time.Sleep(time.Millisecond)
	}
}

// Clock is a clock a test moves by hand.
type Clock struct {
	now time.Time
	mu  sync.Mutex
}

// NewClock returns a clock that shows a fixed time of day.
func NewClock() *Clock {
	return &Clock{now: time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)}
}

// Now returns the time the clock shows.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

// Advance moves the clock forward.
func (c *Clock) Advance(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.now = c.now.Add(by)
}
