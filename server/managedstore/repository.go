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
	"errors"
	"fmt"
	"slices"
	"time"
)

// MaxValueBytes bounds the stored value of one record together with the history entry its write carries. etcd
// refuses a request above 1.5 MiB by default; the bound leaves room for the keys and the transaction around the
// values.
const MaxValueBytes = 1 << 20

// HistoryVersions is how many history entries a store keeps of one record. A write that adds one more drops the
// oldest in the same transaction.
const HistoryVersions = 20

const (
	// DefaultDialTimeout bounds one attempt to connect to the store.
	DefaultDialTimeout = 5 * time.Second

	// DefaultRequestTimeout bounds one read or write of the store.
	DefaultRequestTimeout = 5 * time.Second
)

var (
	// ErrNotFound reports that the store holds no record under a key.
	ErrNotFound = errors.New("managed resource not found")

	// ErrExists reports that a record to create is already there.
	ErrExists = errors.New("managed resource exists")

	// ErrRevisionMismatch reports that a record changed since the revision the caller named.
	ErrRevisionMismatch = errors.New("managed resource revision mismatch")

	// ErrValueTooLarge reports a value above MaxValueBytes.
	ErrValueTooLarge = errors.New("managed resource value too large")

	// ErrUnavailable reports that the store could not answer: unreachable, without quorum, or refusing writes.
	ErrUnavailable = errors.New("managed resource store unavailable")

	// ErrCompacted ends a watch whose start revision the store no longer keeps. The reader starts over with a
	// full read.
	ErrCompacted = errors.New("managed resource store revision compacted")

	// ErrStalled ends a watch that delivered nothing, not even progress, for longer than the store may stay
	// silent. The reader starts over with a full read, which tells whether the store still answers.
	ErrStalled = errors.New("managed resource watch went silent")

	// ErrHistoryNeedsRevision refuses a replace that carries a history entry but names no revision: an entry is
	// named by the revision its write replaced.
	ErrHistoryNeedsRevision = errors.New("managed resource history entry needs the revision it replaces")

	// ErrLinkedChanged reports a write whose record was as the caller expected while a linked record was not at
	// the revision the caller read. The caller reads the linked records again and decides anew.
	ErrLinkedChanged = errors.New("managed resource linked record changed")

	// ErrInvalidLinked refuses a write whose linked records are no valid companions of its record: the record
	// itself, a key named twice, or a removal of a record that has to be absent.
	ErrInvalidLinked = errors.New("invalid linked managed resource")
)

// AnyRevision lets Replace and Delete act on a record whatever its revision is.
const AnyRevision int64 = 0

// Record is one stored record as a repository read it. Location is where the store keeps it and is always set.
// Key is the record key; it is the zero key and KeyError names the reason when the location is no record key,
// which can only come from a write that bypassed the repository.
type Record struct {
	Value    []byte
	Location string
	KeyError string
	Key      Key
	Revision int64
}

// Listing is every record below the tenants prefix as of one store revision.
type Listing struct {
	Records  []Record
	Revision int64
}

// Event is one change of a record: its new state, or its removal when Deleted is set. Revision is the store
// revision of the change.
type Event struct {
	Record

	Deleted bool
}

// Batch is one answer of a watch. With events, Revision is the revision of the last of them. Without events it
// is a progress notification: every change up to Revision has been delivered. Err ends the watch; it matches
// ErrCompacted or ErrStalled when the reader has to start over, and ErrUnavailable when the store went away.
type Batch struct {
	Err      error
	Events   []Event
	Revision int64
}

// Version is one history entry of a record: what the writer recorded about the version it stored, and the
// revision of that version.
type Version struct {
	Value    []byte
	Revision int64
}

// WriteOptions is what a write carries besides the record.
type WriteOptions struct {
	// History is the entry the write adds to the history of the record, in the transaction of the record.
	History []byte

	// Linked are the other records the write changes or holds in the transaction of the record.
	Linked []Linked

	// NewHistory makes the entry the first one: the write drops every older entry.
	NewHistory bool
}

// LinkedAction is what a write does to a linked record.
type LinkedAction uint8

const (
	// LinkedPut stores the value of the linked record.
	LinkedPut LinkedAction = iota

	// LinkedRemove removes the linked record.
	LinkedRemove

	// LinkedHold leaves the linked record as it is; the write only requires it to be unchanged.
	LinkedHold
)

// Linked is another record that a write changes, or only holds, in the transaction of its record. The write
// succeeds only while the linked record is at Revision, the revision the writer read; Revision 0 requires it
// to be absent. A write whose linked records changed answers ErrLinkedChanged and changes nothing. Linked
// records serve records that belong to another one, such as a claim on a name that has to stay unique.
type Linked struct {
	Value    []byte
	Key      Key
	Revision int64
	Action   LinkedAction
}

// Matches reports whether a linked record is as the writer read it: absent for Revision 0, at Revision
// otherwise. found and revision describe the record as the store holds it now.
func (l Linked) Matches(found bool, revision int64) bool {
	if !found {
		return l.Revision == 0
	}

	return l.Revision == revision
}

// WithLinked makes a write change or hold other records in the transaction of its record.
func WithLinked(linked ...Linked) WriteOption {
	return func(options *WriteOptions) {
		options.Linked = append(options.Linked, linked...)
	}
}

// WriteOption sets one of the WriteOptions.
type WriteOption func(*WriteOptions)

// WithHistory adds an entry to the history of the record a write stores.
func WithHistory(entry []byte) WriteOption {
	return func(options *WriteOptions) {
		options.History = entry
	}
}

// WithNewHistory starts the history of the record a write stores with an entry, as a record that takes the place
// of another one does.
func WithNewHistory(entry []byte) WriteOption {
	return func(options *WriteOptions) {
		options.History, options.NewHistory = entry, true
	}
}

// ResolveWriteOptions returns the options a write was given. Every store uses it.
func ResolveWriteOptions(options []WriteOption) WriteOptions {
	var resolved WriteOptions

	for _, option := range options {
		option(&resolved)
	}

	return resolved
}

// Repository reads and writes the records of the store without exposing what the store is. Every method
// answers ErrUnavailable, or an error that matches it, when the store cannot answer, and the error of the
// context when the caller gave up. After either of them a write may or may not have happened: the answer was
// lost, not necessarily the write. A caller that needs to know reads the record again.
type Repository interface {
	// Get returns the record under a key, or ErrNotFound. An invalid key answers ErrInvalidKey.
	Get(ctx context.Context, key Key) (Record, error)

	// List returns every record, all read at one revision. It answers ErrCompacted when the store forgot that
	// revision while the read was under way.
	List(ctx context.Context) (Listing, error)

	// Create stores a new record and returns it with its revision, or ErrExists. The record starts a history of
	// its own: entries left under the key are dropped, and the entry of the write, if any, is the first one.
	Create(ctx context.Context, key Key, value []byte, options ...WriteOption) (Record, error)

	// Replace stores a new value for an existing record and returns it with its new revision. It answers
	// ErrNotFound when there is none, and ErrRevisionMismatch when revision is not AnyRevision and the record
	// has another one. A history entry needs a named revision.
	Replace(ctx context.Context, key Key, value []byte, revision int64, options ...WriteOption) (Record, error)

	// Delete removes a record and its history under the same conditions as Replace and returns the store
	// revision of the removal.
	Delete(ctx context.Context, key Key, revision int64) (int64, error)

	// History returns the history entries of a record, oldest first; a key without any has an empty history.
	// An invalid key answers ErrInvalidKey.
	History(ctx context.Context, key Key) ([]Version, error)

	// Watch delivers the changes after a revision in their order until the context ends or a batch carries an
	// error; then the channel is closed. A watch from the oldest revision the store still keeps works; one from
	// before it ends with ErrCompacted.
	Watch(ctx context.Context, afterRevision int64) <-chan Batch
}

// NewRecord returns the record a store reports for a location, a value and a revision: with its key, or with
// the reason why the location is no record key. Every store uses it, so that all of them judge a location
// alike.
func NewRecord(location string, value []byte, revision int64) Record {
	record := Record{Value: bytes.Clone(value), Location: location, Revision: revision}

	key, err := ParseLocation(location)
	if err != nil {
		record.KeyError = err.Error()

		return record
	}

	record.Key = key

	return record
}

// CheckWrite reports whether a repository may store a value under a key with the options of the write. named
// tells whether the write knows the revision it replaces, as a create and a replace at a named revision do.
// Every store uses it, so that all of them refuse the same writes.
func CheckWrite(key Key, value []byte, options WriteOptions, named bool) error {
	if err := key.Validate(); err != nil {
		return err
	}

	if len(value)+len(options.History) > MaxValueBytes {
		return ErrValueTooLarge
	}

	if options.History != nil && !named {
		return ErrHistoryNeedsRevision
	}

	return checkLinked(key, options.Linked)
}

// checkLinked reports whether the linked records of a write are valid companions of its record: valid keys
// other than the record's own, each named once, within the value bound, and no removal of a record that has to
// be absent.
func checkLinked(key Key, linked []Linked) error {
	seen := make(map[Key]struct{}, len(linked))

	for _, other := range linked {
		if err := other.Key.Validate(); err != nil {
			return err
		}

		if _, twice := seen[other.Key]; twice || other.Key == key {
			return fmt.Errorf("%w: %s", ErrInvalidLinked, other.Key)
		}

		seen[other.Key] = struct{}{}

		switch {
		case len(other.Value) > MaxValueBytes:
			return ErrValueTooLarge
		case other.Action == LinkedRemove && other.Revision == 0:
			return fmt.Errorf("%w: removal of an absent record %s", ErrInvalidLinked, other.Key)
		case other.Action > LinkedHold:
			return fmt.Errorf("%w: unknown action for %s", ErrInvalidLinked, other.Key)
		}
	}

	return nil
}

// HistoryPrefix returns where a store keeps the history of a record, relative to the root of the store:
// "history/", the location of the record and a segment that starts with historyEntryMark. No tenant, kind or
// identifier starts with it, so neither a record whose identifier begins like this one nor a record of a kind
// that continues below this identifier reaches into the history.
func HistoryPrefix(key Key) string {
	return HistorySegment + key.Location() + locationSeparator + historyEntryMark
}

// HistoryLocation returns where a store keeps the entry of the write that replaced a revision of a record; a
// create replaces revision zero. The number is padded, so that the entries of a record sort by it.
func HistoryLocation(key Key, replaces int64) string {
	return HistoryPrefix(key) + fmt.Sprintf("%020d", replaces)
}

// HistoryChanges returns where a write puts its entry and which of the stored entries it drops, from the
// locations of the stored entries in their order. It drops all of them for a new history, and otherwise the
// oldest beyond HistoryVersions. A write without an entry changes nothing. Every store uses it.
func HistoryChanges(key Key, options WriteOptions, replaces int64, stored []string) (string, []string) {
	if options.History == nil {
		return "", nil
	}

	location := HistoryLocation(key, replaces)
	kept := slices.DeleteFunc(slices.Clone(stored), func(other string) bool { return other == location })

	if options.NewHistory {
		return location, kept
	}

	return location, kept[:max(0, len(kept)-(HistoryVersions-1))]
}
