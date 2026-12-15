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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// Entry is one valid record of the index: its key, the store revision of its last change and the value its
// kind decoded. The value is shared with every reader and must not be changed.
type Entry struct {
	Resource any
	Key      Key
	Revision int64
}

// Index holds every valid record of the store in memory. Readers never wait for the store. Only the
// synchronizer writes to it.
type Index struct {
	entries map[Key]Entry
	mu      sync.RWMutex
	version atomic.Uint64
}

// newIndex returns an empty index.
func newIndex() *Index {
	return &Index{entries: map[Key]Entry{}}
}

// Lookup returns the entry under a key.
func (i *Index) Lookup(key Key) (Entry, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()

	entry, found := i.entries[key]

	return entry, found
}

// List returns the entries of one kind of one tenant, ordered by identifier.
func (i *Index) List(tenant, kind string) []Entry {
	i.mu.RLock()

	var entries []Entry

	for key, entry := range i.entries {
		if key.Tenant == tenant && key.Kind == kind {
			entries = append(entries, entry)
		}
	}

	i.mu.RUnlock()

	slices.SortFunc(entries, func(a, b Entry) int { return strings.Compare(a.Key.ID, b.Key.ID) })

	return entries
}

// Version returns a number that changes with every change of the index. A reader that derives a view from the
// entries keeps the version it read first and builds the view again once the number differs.
func (i *Index) Version() uint64 {
	return i.version.Load()
}

// Len returns the number of entries.
func (i *Index) Len() int {
	i.mu.RLock()
	defer i.mu.RUnlock()

	return len(i.entries)
}

// replace swaps the whole content in one step.
func (i *Index) replace(entries map[Key]Entry) {
	i.mu.Lock()
	defer i.mu.Unlock()

	i.entries = entries
	i.version.Add(1)
}

// put stores one entry.
func (i *Index) put(entry Entry) {
	i.mu.Lock()
	defer i.mu.Unlock()

	i.entries[entry.Key] = entry
	i.version.Add(1)
}

// remove drops the entry under a key.
func (i *Index) remove(key Key) {
	i.mu.Lock()
	defer i.mu.Unlock()

	delete(i.entries, key)
	i.version.Add(1)
}

// revisions returns the revision of every entry, for the comparison with a full read.
func (i *Index) revisions() map[Key]int64 {
	i.mu.RLock()
	defer i.mu.RUnlock()

	revisions := make(map[Key]int64, len(i.entries))
	for key, entry := range i.entries {
		revisions[key] = entry.Revision
	}

	return revisions
}
