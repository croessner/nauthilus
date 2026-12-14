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

package managedstore

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"
)

// MemoryRepository is a repository that lives in the process. It follows the contract of the real store
// closely enough for unit tests: one revision counter for all records, ordered watches, compaction and
// outages. Its extra methods stand for what happens to a store from outside.
type MemoryRepository struct {
	records     map[string]Record
	changed     chan struct{}
	log         []Event
	revision    int64
	compacted   int64
	progress    int64
	mu          sync.Mutex
	unavailable bool
}

// NewMemoryRepository returns an empty repository at revision one, like a new store.
func NewMemoryRepository() *MemoryRepository {
	return &MemoryRepository{records: map[string]Record{}, changed: make(chan struct{}), revision: 1}
}

// Get returns the record under a key.
func (r *MemoryRepository) Get(ctx context.Context, key Key) (Record, error) {
	if err := key.Validate(); err != nil {
		return Record{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.refused(ctx); err != nil {
		return Record{}, err
	}

	record, found := r.records[key.Location()]
	if !found {
		return Record{}, ErrNotFound
	}

	return cloneRecord(record), nil
}

// List returns every record at the current revision, ordered by location.
func (r *MemoryRepository) List(ctx context.Context) (Listing, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.refused(ctx); err != nil {
		return Listing{}, err
	}

	listing := Listing{Revision: r.revision, Records: make([]Record, 0, len(r.records))}
	for _, record := range r.records {
		listing.Records = append(listing.Records, cloneRecord(record))
	}

	slices.SortFunc(listing.Records, func(a, b Record) int { return strings.Compare(a.Location, b.Location) })

	return listing, nil
}

// Create stores a new record.
func (r *MemoryRepository) Create(ctx context.Context, key Key, value []byte) (Record, error) {
	if err := CheckWrite(key, value); err != nil {
		return Record{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.refused(ctx); err != nil {
		return Record{}, err
	}

	if _, exists := r.records[key.Location()]; exists {
		return Record{}, ErrExists
	}

	return r.store(key.Location(), value), nil
}

// Replace stores a new value for an existing record.
func (r *MemoryRepository) Replace(ctx context.Context, key Key, value []byte, revision int64) (Record, error) {
	if err := CheckWrite(key, value); err != nil {
		return Record{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.checkExisting(ctx, key, revision); err != nil {
		return Record{}, err
	}

	return r.store(key.Location(), value), nil
}

// Delete removes a record and returns the revision of the removal.
func (r *MemoryRepository) Delete(ctx context.Context, key Key, revision int64) (int64, error) {
	if err := key.Validate(); err != nil {
		return 0, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.checkExisting(ctx, key, revision); err != nil {
		return 0, err
	}

	return r.drop(key.Location()), nil
}

// Watch delivers the changes after a revision until the context ends, the repository becomes unavailable or
// the revision turns out to be compacted.
func (r *MemoryRepository) Watch(ctx context.Context, afterRevision int64) <-chan Batch {
	batches := make(chan Batch)

	go func() {
		defer close(batches)

		delivered := afterRevision

		for {
			batch, wait := r.next(delivered)
			if wait != nil {
				select {
				case <-ctx.Done():
					return
				case <-wait:
					continue
				}
			}

			select {
			case <-ctx.Done():
				return
			case batches <- batch:
			}

			if batch.Err != nil {
				return
			}

			delivered = batch.Revision
		}
	}()

	return batches
}

// PutOutOfBand writes a value to any location below the root, as a tool that bypasses the repository would,
// and returns the revision of the write.
func (r *MemoryRepository) PutOutOfBand(location string, value []byte) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.store(location, value).Revision
}

// DeleteOutOfBand removes whatever a location holds and returns the revision of the removal.
func (r *MemoryRepository) DeleteOutOfBand(location string) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.drop(location)
}

// SetUnavailable turns an outage of the store on or off. An outage ends every running watch.
func (r *MemoryRepository) SetUnavailable(unavailable bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.unavailable = unavailable
	r.wake()
}

// Compact forgets the history up to the current revision: a watch that starts before it is refused.
func (r *MemoryRepository) Compact() {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.compacted = r.revision
	r.log = nil
	r.wake()
}

// Progress makes every watch report the current revision, as the store does while nothing changes. A revision
// that passed without a change of a record stands for a write elsewhere in the store.
func (r *MemoryRepository) Progress() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.revision++
	r.progress = r.revision
	r.wake()

	return r.revision
}

// Revision returns the current revision of the store.
func (r *MemoryRepository) Revision() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.revision
}

// next returns the batch a watch has to deliver after a revision, or the channel to wait on when there is
// nothing to deliver yet.
func (r *MemoryRepository) next(delivered int64) (Batch, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.unavailable {
		return Batch{Err: ErrUnavailable}, nil
	}

	if delivered < r.compacted {
		return Batch{Err: ErrCompacted}, nil
	}

	var events []Event

	for _, event := range r.log {
		if event.Revision > delivered {
			events = append(events, Event{Record: cloneRecord(event.Record), Deleted: event.Deleted})
		}
	}

	if len(events) > 0 {
		return Batch{Events: events, Revision: events[len(events)-1].Revision}, nil
	}

	if r.progress > delivered {
		return Batch{Revision: r.progress}, nil
	}

	return Batch{}, r.changed
}

// refused answers a request that the repository does not serve: the caller gave up, or the store is away. The
// caller holds the lock.
func (r *MemoryRepository) refused(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}

	if r.unavailable {
		return ErrUnavailable
	}

	return nil
}

// checkExisting verifies that the store answers and holds the record at the revision the caller named. The
// caller holds the lock.
func (r *MemoryRepository) checkExisting(ctx context.Context, key Key, revision int64) error {
	if err := r.refused(ctx); err != nil {
		return err
	}

	record, found := r.records[key.Location()]
	if !found {
		return ErrNotFound
	}

	if revision != AnyRevision && record.Revision != revision {
		return ErrRevisionMismatch
	}

	return nil
}

// store writes a value to a location at the next revision. The caller holds the lock.
func (r *MemoryRepository) store(location string, value []byte) Record {
	r.revision++

	record := NewRecord(location, value, r.revision)
	r.records[location] = record
	r.log = append(r.log, Event{Record: record})
	r.wake()

	return cloneRecord(record)
}

// drop removes a location at the next revision; a location that holds nothing changes nothing. The caller
// holds the lock.
func (r *MemoryRepository) drop(location string) int64 {
	if _, found := r.records[location]; !found {
		return r.revision
	}

	r.revision++

	delete(r.records, location)

	r.log = append(r.log, Event{Record: NewRecord(location, nil, r.revision), Deleted: true})
	r.wake()

	return r.revision
}

// wake releases every watch that waits for a change. The caller holds the lock.
func (r *MemoryRepository) wake() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// cloneRecord returns a record that shares no memory with the stored one.
func cloneRecord(record Record) Record {
	record.Value = bytes.Clone(record.Value)

	return record
}
