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
	history     map[string][]memoryEntry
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
	return &MemoryRepository{
		records: map[string]Record{}, history: map[string][]memoryEntry{}, changed: make(chan struct{}), revision: 1,
	}
}

// memoryEntry is one history entry with its location.
type memoryEntry struct {
	location string
	version  Version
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

// Create stores a new record with a history of its own.
func (r *MemoryRepository) Create(ctx context.Context, key Key, value []byte, options ...WriteOption) (Record, error) {
	resolved := ResolveWriteOptions(options)
	resolved.NewHistory = true

	if err := CheckWrite(key, value, resolved, true); err != nil {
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

	if err := r.checkLinked(resolved.Linked); err != nil {
		return Record{}, err
	}

	delete(r.history, HistoryPrefix(key))

	return r.storeWithLinked(key, value, resolved, 0), nil
}

// Replace stores a new value for an existing record.
func (r *MemoryRepository) Replace(ctx context.Context, key Key, value []byte, revision int64, options ...WriteOption) (Record, error) {
	resolved := ResolveWriteOptions(options)

	if err := CheckWrite(key, value, resolved, revision != AnyRevision); err != nil {
		return Record{}, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.checkExisting(ctx, key, revision); err != nil {
		return Record{}, err
	}

	if err := r.checkLinked(resolved.Linked); err != nil {
		return Record{}, err
	}

	return r.storeWithLinked(key, value, resolved, revision), nil
}

// History returns the history entries of a record, oldest first.
func (r *MemoryRepository) History(ctx context.Context, key Key) ([]Version, error) {
	if err := key.Validate(); err != nil {
		return nil, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.refused(ctx); err != nil {
		return nil, err
	}

	entries := r.history[HistoryPrefix(key)]
	versions := make([]Version, 0, len(entries))

	for _, entry := range entries {
		versions = append(versions, Version{Value: bytes.Clone(entry.version.Value), Revision: entry.version.Revision})
	}

	return versions, nil
}

// checkLinked verifies that every linked record of a write is at the revision the writer read, or absent where
// the writer read none. The caller holds the lock.
func (r *MemoryRepository) checkLinked(linked []Linked) error {
	for _, other := range linked {
		record, found := r.records[other.Key.Location()]

		if found != (other.Revision != 0) || (found && record.Revision != other.Revision) {
			return ErrLinkedChanged
		}
	}

	return nil
}

// storeWithLinked writes a record, the history entry of the write and its linked records at one revision, as one
// transaction of the real store does. The caller holds the lock.
func (r *MemoryRepository) storeWithLinked(key Key, value []byte, options WriteOptions, replaces int64) Record {
	record := r.storeWithHistory(key, value, options, replaces)

	for _, other := range options.Linked {
		location := other.Key.Location()

		switch other.Action {
		case LinkedPut:
			stored := NewRecord(location, other.Value, record.Revision)
			r.records[location] = stored
			r.log = append(r.log, Event{Record: stored})
		case LinkedRemove:
			delete(r.records, location)
			r.log = append(r.log, Event{Record: NewRecord(location, nil, record.Revision), Deleted: true})
		case LinkedHold:
		}
	}

	return record
}

// storeWithHistory writes a record and the history entry of the write at one revision. The caller holds the
// lock.
func (r *MemoryRepository) storeWithHistory(key Key, value []byte, options WriteOptions, replaces int64) Record {
	record := r.store(key.Location(), value)
	prefix := HistoryPrefix(key)
	entries := r.history[prefix]

	locations := make([]string, 0, len(entries))
	for _, entry := range entries {
		locations = append(locations, entry.location)
	}

	location, dropped := HistoryChanges(key, options, replaces, locations)
	if location == "" {
		return record
	}

	entries = slices.DeleteFunc(entries, func(entry memoryEntry) bool { return slices.Contains(dropped, entry.location) })
	r.history[prefix] = putEntry(entries, memoryEntry{location: location, version: Version{Value: bytes.Clone(options.History), Revision: record.Revision}})

	return record
}

// Delete removes a record with its history and returns the revision of the removal.
func (r *MemoryRepository) Delete(ctx context.Context, key Key, revision int64) (int64, error) {
	if err := key.Validate(); err != nil {
		return 0, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.checkExisting(ctx, key, revision); err != nil {
		return 0, err
	}

	delete(r.history, HistoryPrefix(key))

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
// and returns the revision of the write. A location below HistorySegment becomes a history entry.
func (r *MemoryRepository) PutOutOfBand(location string, value []byte) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()

	prefix, isHistory := historyPrefixOf(location)
	if !isHistory {
		return r.store(location, value).Revision
	}

	r.revision++
	r.history[prefix] = putEntry(r.history[prefix], memoryEntry{location: location, version: Version{Value: bytes.Clone(value), Revision: r.revision}})
	r.wake()

	return r.revision
}

// historyPrefixOf returns the history prefix of a location below HistorySegment, and false for any other.
func historyPrefixOf(location string) (string, bool) {
	mark := locationSeparator + historyEntryMark
	if !strings.HasPrefix(location, HistorySegment) || !strings.Contains(location, mark) {
		return "", false
	}

	return location[:strings.LastIndex(location, mark)+len(mark)], true
}

// putEntry returns the entries of a history with one entry put in place of any at its location, in the order
// of their locations.
func putEntry(entries []memoryEntry, entry memoryEntry) []memoryEntry {
	entries = slices.DeleteFunc(entries, func(other memoryEntry) bool { return other.location == entry.location })
	entries = append(entries, entry)
	slices.SortFunc(entries, func(a, b memoryEntry) int { return strings.Compare(a.location, b.location) })

	return entries
}

// DeleteOutOfBand removes whatever a location holds, a record or a history entry, and returns the revision of
// the removal.
func (r *MemoryRepository) DeleteOutOfBand(location string) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()

	prefix, isHistory := historyPrefixOf(location)
	if !isHistory {
		return r.drop(location)
	}

	entries := r.history[prefix]
	kept := slices.DeleteFunc(slices.Clone(entries), func(entry memoryEntry) bool { return entry.location == location })

	if len(kept) == len(entries) {
		return r.revision
	}

	r.revision++
	r.history[prefix] = kept
	r.wake()

	return r.revision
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
