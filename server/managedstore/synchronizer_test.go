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
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	validItem   = `{"schema_version":1,"resource":{"name":"One"}}`
	renamedItem = `{"schema_version":1,"resource":{"name":"Renamed"}}`

	eventualTimeout = 10 * time.Second
)

// itemKey returns a key of the test kind.
func itemKey(identifier string) Key {
	return Key{Tenant: "default", Kind: itemKind{}.Path(), ID: identifier}
}

// startSynchronizer runs a synchronizer over a repository until the test ends.
func startSynchronizer(t *testing.T, repository Repository, options SynchronizerOptions) *Synchronizer {
	t.Helper()

	kinds, err := NewKinds(itemKind{})
	if err != nil {
		t.Fatalf("NewKinds() error = %v", err)
	}

	if options.RetryFloor == 0 {
		options.RetryFloor = 2 * time.Millisecond
		options.RetryCeiling = 10 * time.Millisecond
	}

	if options.ResyncInterval == 0 {
		options.ResyncInterval = -1
	}

	synchronizer := NewSynchronizer(repository, kinds, options)
	done := make(chan struct{})

	ctx, cancel := context.WithCancel(context.Background())

	go func() {
		defer close(done)

		synchronizer.Run(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	return synchronizer
}

// synchronized starts a synchronizer and waits for its first full read.
func synchronized(t *testing.T, repository Repository, options SynchronizerOptions) *Synchronizer {
	t.Helper()

	synchronizer := startSynchronizer(t, repository, options)

	ctx, cancel := context.WithTimeout(t.Context(), eventualTimeout)
	defer cancel()

	if err := synchronizer.WaitSynchronized(ctx); err != nil {
		t.Fatalf("WaitSynchronized() error = %v", err)
	}

	return synchronizer
}

// eventually waits until a condition holds.
func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()

	deadline := time.Now().Add(eventualTimeout)

	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}

		time.Sleep(time.Millisecond)
	}
}

// mustStore creates a record in a repository.
func mustStore(t *testing.T, repository Repository, key Key, value string) Record {
	t.Helper()

	record, err := repository.Create(t.Context(), key, []byte(value))
	if err != nil {
		t.Fatalf("Create(%s) error = %v", key, err)
	}

	return record
}

// nameOf returns the name of the item the index holds under a key.
func nameOf(index *Index, key Key) string {
	entry, found := index.Lookup(key)
	if !found {
		return ""
	}

	return entry.Resource.(item).Name
}

// TestSynchronizerBuildsTheIndexFromAFullRead verifies the first synchronization: the index holds the valid
// records and the status reports the revision of the read.
func TestSynchronizerBuildsTheIndexFromAFullRead(t *testing.T) {
	repository := NewMemoryRepository()
	stored := mustStore(t, repository, itemKey("one"), validItem)
	mustStore(t, repository, Key{Tenant: "acme", Kind: itemKind{}.Path(), ID: "one"}, renamedItem)

	synchronizer := synchronized(t, repository, SynchronizerOptions{})
	index := synchronizer.Index()

	entry, found := index.Lookup(itemKey("one"))
	if !found || entry.Revision != stored.Revision || entry.Resource.(item).Name != "One" {
		t.Fatalf("Lookup() = %+v, %v, want the stored item at revision %d", entry, found, stored.Revision)
	}

	if listed := index.List("acme", itemKind{}.Path()); len(listed) != 1 || listed[0].Resource.(item).Name != "Renamed" {
		t.Fatalf("List(acme) = %+v, want the item of that tenant only", listed)
	}

	status := synchronizer.Status()
	want := Status{
		LastContact: status.LastContact, Skipped: []Skipped{}, AppliedRevision: repository.Revision(), Records: 2,
		FullReads: 1, Synchronized: true, Connected: true,
	}

	if !reflect.DeepEqual(status, want) || status.LastContact.IsZero() {
		t.Fatalf("Status() = %+v, want %+v with a contact time", status, want)
	}
}

// TestSynchronizerFollowsChanges verifies that the watch keeps the index current and that the applied revision
// reaches the revision a write returned, which is what a caller waits for.
func TestSynchronizerFollowsChanges(t *testing.T) {
	repository := NewMemoryRepository()
	synchronizer := synchronized(t, repository, SynchronizerOptions{})
	index := synchronizer.Index()
	key := itemKey("one")

	created := mustStore(t, repository, key, validItem)
	eventually(t, "the created record is in the index", func() bool { return nameOf(index, key) == "One" })

	replaced, err := repository.Replace(t.Context(), key, []byte(renamedItem), created.Revision)
	if err != nil {
		t.Fatalf("Replace() error = %v", err)
	}

	eventually(t, "the replaced record is applied", func() bool {
		return synchronizer.Status().AppliedRevision >= replaced.Revision
	})

	if entry, _ := index.Lookup(key); entry.Revision != replaced.Revision || nameOf(index, key) != "Renamed" {
		t.Fatalf("Lookup() after the applied revision = %+v, want the replaced record", entry)
	}

	deleted, err := repository.Delete(t.Context(), key, AnyRevision)
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}

	eventually(t, "the delete is applied", func() bool { return synchronizer.Status().AppliedRevision >= deleted })

	if _, found := index.Lookup(key); found || synchronizer.Status().FullReads != 1 {
		t.Fatalf("the deleted record is still in the index, or the watch was not enough: %+v", synchronizer.Status())
	}
}

// TestInvalidRecordsLeaveTheIndexOnEveryPath pins the one rule for invalid records: a record that fails
// validation is not in the index and is reported, whether the instance sees it through the watch or through a
// full read, and also when an earlier state of the record was valid.
func TestInvalidRecordsLeaveTheIndexOnEveryPath(t *testing.T) {
	tests := []struct {
		name   string
		value  string
		reason string
	}{
		{name: "malformed", value: `{`, reason: "malformed record"},
		{name: "newer schema version", value: `{"schema_version":9,"resource":{"name":"One"}}`, reason: "schema version 9"},
		{name: "rejected by the kind", value: `{"schema_version":1,"resource":{}}`, reason: "name is required"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := NewMemoryRepository()
			key := itemKey("one")
			mustStore(t, repository, key, validItem)

			watching := synchronized(t, repository, SynchronizerOptions{})
			broken := repository.PutOutOfBand(key.Location(), []byte(test.value))

			eventually(t, "the watching instance applied the invalid record", func() bool {
				return watching.Status().AppliedRevision >= broken
			})

			reading := synchronized(t, repository, SynchronizerOptions{})

			for path, synchronizer := range map[string]*Synchronizer{"watch": watching, "full read": reading} {
				if _, found := synchronizer.Index().Lookup(key); found {
					t.Fatalf("%s: the invalid record is in the index", path)
				}

				skipped := synchronizer.Status().Skipped
				if len(skipped) != 1 || skipped[0].Location != key.Location() || skipped[0].Revision != broken ||
					!strings.Contains(skipped[0].Reason, test.reason) {
					t.Fatalf("%s: Skipped = %+v, want the record at revision %d with reason %q", path, skipped, broken, test.reason)
				}
			}

			if watching.Status().Skipped[0] != reading.Status().Skipped[0] {
				t.Fatalf("the two paths report differently: %+v and %+v", watching.Status().Skipped, reading.Status().Skipped)
			}

			repaired := repository.PutOutOfBand(key.Location(), []byte(renamedItem))

			for path, synchronizer := range map[string]*Synchronizer{"watch": watching, "second watch": reading} {
				eventually(t, path+": the repaired record is applied", func() bool {
					return synchronizer.Status().AppliedRevision >= repaired
				})

				if nameOf(synchronizer.Index(), key) != "Renamed" || len(synchronizer.Status().Skipped) != 0 {
					t.Fatalf("%s: the repaired record is not back: %+v", path, synchronizer.Status())
				}
			}
		})
	}
}

// TestForeignLocationsAreReportedAndForgotten verifies that a location that is no record key is reported while
// it exists and forgotten when it is gone.
func TestForeignLocationsAreReportedAndForgotten(t *testing.T) {
	repository := NewMemoryRepository()
	synchronizer := synchronized(t, repository, SynchronizerOptions{})

	const stray = TenantsSegment + "default/stray"

	written := repository.PutOutOfBand(stray, []byte("x"))
	unknown := repository.PutOutOfBand(TenantsSegment+"default/other/kind/one", []byte(validItem))

	eventually(t, "both locations are applied", func() bool { return synchronizer.Status().AppliedRevision >= unknown })

	skipped := synchronizer.Status().Skipped
	if len(skipped) != 2 || skipped[1].Location != stray || skipped[1].Revision != written || skipped[0].Reason != reasonUnknownKind {
		t.Fatalf("Skipped = %+v, want the stray location and the record of an unknown kind", skipped)
	}

	removed := repository.DeleteOutOfBand(stray)

	eventually(t, "the removal is applied", func() bool { return synchronizer.Status().AppliedRevision >= removed })

	if skipped = synchronizer.Status().Skipped; len(skipped) != 1 || skipped[0].Reason != reasonUnknownKind {
		t.Fatalf("Skipped after the removal = %+v, want only the record of an unknown kind", skipped)
	}
}

// TestStartWaitsForTheStore verifies the start gate: without the store there is no first synchronization, and
// it completes once the store answers.
func TestStartWaitsForTheStore(t *testing.T) {
	repository := NewMemoryRepository()
	mustStore(t, repository, itemKey("one"), validItem)
	repository.SetUnavailable(true)

	synchronizer := startSynchronizer(t, repository, SynchronizerOptions{})

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	if err := synchronizer.WaitSynchronized(ctx); err == nil {
		t.Fatal("WaitSynchronized() returned without the store")
	}

	eventually(t, "a read was tried", func() bool { return synchronizer.Status().Failures > 0 })

	if status := synchronizer.Status(); status.Synchronized || status.Connected || status.LastError == "" || status.Records != 0 {
		t.Fatalf("Status() without the store = %+v, want an unsynchronized copy with the failure", status)
	}

	repository.SetUnavailable(false)

	ctx, cancel = context.WithTimeout(t.Context(), eventualTimeout)
	defer cancel()

	if err := synchronizer.WaitSynchronized(ctx); err != nil || nameOf(synchronizer.Index(), itemKey("one")) != "One" {
		t.Fatalf("WaitSynchronized() after the store returned error = %v, index %+v", err, synchronizer.Status())
	}
}

// TestOutageKeepsTheLastIndex verifies the fail-static behaviour: during an outage the instance keeps
// answering from its last index, reports the outage, and converges after the store returns.
func TestOutageKeepsTheLastIndex(t *testing.T) {
	repository := NewMemoryRepository()
	kept := itemKey("kept")
	mustStore(t, repository, kept, validItem)

	synchronizer := synchronized(t, repository, SynchronizerOptions{})
	before := synchronizer.Status()

	repository.SetUnavailable(true)
	eventually(t, "the outage is reported", func() bool { return !synchronizer.Status().Connected })

	during := synchronizer.Status()
	if nameOf(synchronizer.Index(), kept) != "One" || !during.Synchronized || during.LastError == "" ||
		during.AppliedRevision != before.AppliedRevision || !during.LastContact.Equal(before.LastContact) {
		t.Fatalf("Status() during the outage = %+v, want the last index and the last contact of %+v", during, before)
	}

	removed := repository.DeleteOutOfBand(kept.Location())
	added := itemKey("added")
	repository.PutOutOfBand(added.Location(), []byte(renamedItem))
	repository.SetUnavailable(false)

	eventually(t, "the instance converges", func() bool {
		status := synchronizer.Status()

		return status.Connected && status.AppliedRevision > removed
	})

	if _, found := synchronizer.Index().Lookup(kept); found || nameOf(synchronizer.Index(), added) != "Renamed" {
		t.Fatalf("index after the outage = %+v, want the state of the store", synchronizer.Status())
	}

	assertRecoveredFromOutage(t, synchronizer.Status())
}

// assertRecoveredFromOutage verifies the status of a copy that lost the store and found it again.
func assertRecoveredFromOutage(t *testing.T, status Status) {
	t.Helper()

	if status.LastError != "" || status.FullReads < 2 || status.Divergences != 0 || status.Failures == 0 {
		t.Fatalf("Status() after the outage = %+v, want a clean reconnected copy that counted the outage", status)
	}
}

// compactingRepository compacts the store right before the first watch starts, so that the watch begins at a
// revision the store no longer keeps.
type compactingRepository struct {
	*MemoryRepository

	missed  Key
	watches atomic.Int32
}

// Watch writes a record and compacts the store before the first watch.
func (r *compactingRepository) Watch(ctx context.Context, afterRevision int64) <-chan Batch {
	if r.watches.Add(1) == 1 {
		r.PutOutOfBand(r.missed.Location(), []byte(validItem))
		r.Compact()
	}

	return r.MemoryRepository.Watch(ctx, afterRevision)
}

// TestCompactionMakesTheInstanceReadAgain verifies that a watch behind compaction is no failure: the instance
// reads everything again and misses nothing.
func TestCompactionMakesTheInstanceReadAgain(t *testing.T) {
	repository := &compactingRepository{MemoryRepository: NewMemoryRepository(), missed: itemKey("missed")}
	synchronizer := synchronized(t, repository, SynchronizerOptions{})

	eventually(t, "the missed record is in the index", func() bool {
		return nameOf(synchronizer.Index(), repository.missed) == "One"
	})

	if status := synchronizer.Status(); status.FullReads != 2 || status.Failures != 0 || !status.Connected {
		t.Fatalf("Status() = %+v, want a second full read and no failure", status)
	}
}

// TestProgressAdvancesTheAppliedRevision verifies that the applied revision and the contact time move while
// no record changes, so that an idle instance does not look stuck.
func TestProgressAdvancesTheAppliedRevision(t *testing.T) {
	var ticks atomic.Int64

	start := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return start.Add(time.Duration(ticks.Add(1)) * time.Second) }

	repository := NewMemoryRepository()
	synchronizer := synchronized(t, repository, SynchronizerOptions{Now: now})
	before := synchronizer.Status()

	revision := repository.Progress()

	eventually(t, "the progress notification is applied", func() bool {
		return synchronizer.Status().AppliedRevision == revision
	})

	if after := synchronizer.Status(); !after.LastContact.After(before.LastContact) || after.FullReads != 1 {
		t.Fatalf("Status() after a progress notification = %+v, want a later contact than %v", after, before.LastContact)
	}
}

// lossyRepository withholds the changes of one record from its watches, as a defect in a watch path would. It
// withholds whole answers for a second record, as a watch that fell behind would, and ends a watch as stalled
// on demand.
type lossyRepository struct {
	*MemoryRepository

	stall  chan struct{}
	lost   Key
	behind Key
}

// Watch delivers every batch without the events of the lost record, and no batch about the record it is behind
// on.
func (r *lossyRepository) Watch(ctx context.Context, afterRevision int64) <-chan Batch {
	filtered := make(chan Batch)
	batches := r.MemoryRepository.Watch(ctx, afterRevision)

	go func() {
		defer close(filtered)

		for {
			var batch Batch

			select {
			case <-ctx.Done():
				return
			case <-r.stall:
				batch = Batch{Err: ErrStalled}
			case received, open := <-batches:
				if !open {
					return
				}

				if batch = r.withhold(received); batch.Revision == 0 && batch.Err == nil {
					continue
				}
			}

			select {
			case <-ctx.Done():
				return
			case filtered <- batch:
			}

			if batch.Err != nil {
				return
			}
		}
	}()

	return filtered
}

// withhold removes what the repository loses from a batch. The zero batch means that nothing is delivered.
func (r *lossyRepository) withhold(batch Batch) Batch {
	kept := batch.Events[:0]

	for _, event := range batch.Events {
		if event.Key == r.behind && r.behind != (Key{}) {
			return Batch{}
		}

		if event.Key != r.lost {
			kept = append(kept, event)
		}
	}

	batch.Events = kept

	return batch
}

// TestPeriodicFullReadRepairsADivergedIndex verifies the safety net: a full read replaces an index that
// differs from the store at the same revision, and counts the difference.
func TestPeriodicFullReadRepairsADivergedIndex(t *testing.T) {
	repository := &lossyRepository{MemoryRepository: NewMemoryRepository(), lost: itemKey("lost")}
	synchronizer := synchronized(t, repository, SynchronizerOptions{ResyncInterval: 250 * time.Millisecond})

	mustStore(t, repository, repository.lost, validItem)

	eventually(t, "the full read restores the lost record", func() bool {
		return nameOf(synchronizer.Index(), repository.lost) == "One"
	})

	// Whether the repair counts as a divergence depends on whether the watch had passed the write when the read
	// ran; TestFullReadFindsALostRecordBehindOtherWrites pins the count without that race.
	repaired := synchronizer.Status()
	if repaired.Divergences > 1 || repaired.FullReads < 2 {
		t.Fatalf("Status() = %+v, want the repair by a periodic full read", repaired)
	}

	eventually(t, "another full read happened", func() bool { return synchronizer.Status().FullReads > repaired.FullReads })

	if status := synchronizer.Status(); status.Divergences != repaired.Divergences {
		t.Fatalf("Status() = %+v, want no divergence for an index that agrees with the store", status)
	}
}

// replacedRepository reads and watches a store that can be exchanged for another one, as happens when an etcd
// cluster is rebuilt or restored from a snapshot and its revisions start anew.
type replacedRepository struct {
	Repository
	current atomic.Pointer[MemoryRepository]
}

// List reads the store that is in place now.
func (r *replacedRepository) List(ctx context.Context) (Listing, error) {
	return r.current.Load().List(ctx)
}

// Watch follows the store that is in place now.
func (r *replacedRepository) Watch(ctx context.Context, afterRevision int64) <-chan Batch {
	return r.current.Load().Watch(ctx, afterRevision)
}

// TestAStoreThatWentBackIsTakenAsItIsAndCounted verifies what happens when the store is replaced by one with
// lower revisions: the instance takes the store as the truth, counts the step back as a divergence, and follows
// the new store from its revision.
func TestAStoreThatWentBackIsTakenAsItIsAndCounted(t *testing.T) {
	first := NewMemoryRepository()
	repository := &replacedRepository{}
	repository.current.Store(first)

	mustStore(t, first, itemKey("one"), validItem)
	mustStore(t, first, itemKey("two"), validItem)

	synchronizer := synchronized(t, repository, SynchronizerOptions{ResyncInterval: 100 * time.Millisecond})
	before := synchronizer.Status()

	second := NewMemoryRepository()
	repository.current.Store(second)

	eventually(t, "the instance holds what the new store holds", func() bool {
		status := synchronizer.Status()

		return status.Records == 0 && status.AppliedRevision < before.AppliedRevision
	})

	if status := synchronizer.Status(); status.Divergences != 1 || !status.Synchronized {
		t.Fatalf("Status() = %+v, want the step back counted as one divergence", status)
	}

	mustStore(t, second, itemKey("three"), validItem)

	eventually(t, "the instance follows the new store", func() bool {
		return nameOf(synchronizer.Index(), itemKey("three")) == "One"
	})

	if status := synchronizer.Status(); status.Divergences != 1 {
		t.Fatalf("Status() = %+v, want no further divergence in the new store", status)
	}
}

// TestFullReadFindsALostRecordBehindOtherWrites verifies the divergence check in a store that keeps changing:
// the read is at a later revision than the instance has applied, and the record the instance should have held
// still counts, while a record that is only on its way does not.
func TestFullReadFindsALostRecordBehindOtherWrites(t *testing.T) {
	repository := &lossyRepository{
		MemoryRepository: NewMemoryRepository(), stall: make(chan struct{}),
		lost: itemKey("lost"), behind: itemKey("behind"),
	}
	synchronizer := synchronized(t, repository, SynchronizerOptions{})

	lost := mustStore(t, repository, repository.lost, validItem)

	eventually(t, "the instance applied the revision of the lost record", func() bool {
		return synchronizer.Status().AppliedRevision == lost.Revision
	})

	mustStore(t, repository, repository.behind, validItem)

	repository.stall <- struct{}{}

	eventually(t, "the full read restores both records", func() bool {
		return nameOf(synchronizer.Index(), repository.lost) == "One" && nameOf(synchronizer.Index(), repository.behind) == "One"
	})

	if status := synchronizer.Status(); status.Divergences != 1 || status.FullReads != 2 || status.Failures != 0 {
		t.Fatalf("Status() = %+v, want one divergence found by the second full read and no failure", status)
	}

	// A read that only brings what was on its way is no divergence.
	late := mustStore(t, repository, itemKey("late"), validItem)

	eventually(t, "the instance applied the late record", func() bool {
		return synchronizer.Status().AppliedRevision == late.Revision
	})

	repository.behind = itemKey("unused")
	mustStore(t, repository.MemoryRepository, repository.behind, validItem)

	repository.stall <- struct{}{}

	eventually(t, "the third full read completed", func() bool { return synchronizer.Status().FullReads == 3 })

	if status := synchronizer.Status(); status.Divergences != 1 {
		t.Fatalf("Status() = %+v, want no divergence for a record that was only on its way", status)
	}
}

// brokenRepository answers a full read and fails what follows it in a chosen way, every time.
type brokenRepository struct {
	*MemoryRepository

	watchError error
	lists      atomic.Int64
}

// List counts the full reads.
func (r *brokenRepository) List(ctx context.Context) (Listing, error) {
	r.lists.Add(1)

	return r.MemoryRepository.List(ctx)
}

// Watch ends at once with the chosen error.
func (r *brokenRepository) Watch(context.Context, int64) <-chan Batch {
	batches := make(chan Batch, 1)
	batches <- Batch{Err: r.watchError}

	close(batches)

	return batches
}

// TestAWatchThatNeverHoldsIsNotRetriedAtFullSpeed verifies the pause between attempts when the read succeeds
// and the watch breaks at once: the pause grows, whether the watch failed, went silent or was compacted, and
// only a failure counts as one.
func TestAWatchThatNeverHoldsIsNotRetriedAtFullSpeed(t *testing.T) {
	for name, test := range map[string]struct {
		watchError  error
		wantFailure bool
	}{
		"failed":    {watchError: ErrUnavailable, wantFailure: true},
		"stalled":   {watchError: ErrStalled},
		"compacted": {watchError: ErrCompacted},
	} {
		t.Run(name, func(t *testing.T) {
			repository := &brokenRepository{MemoryRepository: NewMemoryRepository(), watchError: test.watchError}
			synchronizer := synchronized(t, repository, SynchronizerOptions{RetryFloor: 20 * time.Millisecond, RetryCeiling: 80 * time.Millisecond})

			time.Sleep(400 * time.Millisecond)

			// Pauses of 20, 40 and 80 ms, then 80 ms each: about seven reads in 400 ms, and thousands without a pause.
			if reads := repository.lists.Load(); reads < 3 || reads > 12 {
				t.Fatalf("full reads in 400 ms = %d, want a growing pause between them", reads)
			}

			if status := synchronizer.Status(); (status.Failures != 0) != test.wantFailure || status.Connected == test.wantFailure {
				t.Fatalf("Status() = %+v, want failures counted: %v", status, test.wantFailure)
			}
		})
	}
}

// compactedListRepository forgets the revision of its first full read while that read is under way.
type compactedListRepository struct {
	*MemoryRepository

	lists atomic.Int64
}

// List fails the first read as compacted.
func (r *compactedListRepository) List(ctx context.Context) (Listing, error) {
	if r.lists.Add(1) == 1 {
		return Listing{}, ErrCompacted
	}

	return r.MemoryRepository.List(ctx)
}

// TestACompactedFullReadIsReadAgain verifies that a full read whose revision the store forgot is no failure.
func TestACompactedFullReadIsReadAgain(t *testing.T) {
	repository := &compactedListRepository{MemoryRepository: NewMemoryRepository()}
	synchronizer := synchronized(t, repository, SynchronizerOptions{})

	if status := synchronizer.Status(); status.Failures != 0 || status.FullReads != 1 || repository.lists.Load() != 2 {
		t.Fatalf("Status() = %+v after %d reads, want the second read to succeed without a counted failure", status, repository.lists.Load())
	}
}

// TestSkippedRecordsAreBoundedInTheStatus verifies that store content cannot inflate what an instance reports:
// the list is capped while the count is complete, and a location is cut without splitting a character.
func TestSkippedRecordsAreBoundedInTheStatus(t *testing.T) {
	repository := NewMemoryRepository()

	const strays = MaxReportedSkipped + 50

	for number := range strays {
		repository.PutOutOfBand(fmt.Sprintf("%sdefault/stray-%03d-%s", TenantsSegment, number, strings.Repeat("\u00e9", 2000)), []byte("x"))
	}

	status := synchronized(t, repository, SynchronizerOptions{}).Status()
	if status.SkippedRecords != strays || len(status.Skipped) != MaxReportedSkipped {
		t.Fatalf("Status() reports %d skipped records and lists %d, want %d and %d", status.SkippedRecords, len(status.Skipped), strays, MaxReportedSkipped)
	}

	for index, skipped := range status.Skipped {
		if len(skipped.Location) > maxLocationLength || !utf8.ValidString(skipped.Location) ||
			!strings.Contains(skipped.Location, fmt.Sprintf("stray-%03d-", index)) {
			t.Fatalf("Skipped[%d].Location = %q (%d bytes), want the bounded location in order", index, skipped.Location, len(skipped.Location))
		}
	}
}

// TestSynchronizerRunsOnceAtATime verifies that a second Run returns instead of applying the store twice.
func TestSynchronizerRunsOnceAtATime(t *testing.T) {
	synchronizer := synchronized(t, NewMemoryRepository(), SynchronizerOptions{})
	returned := make(chan struct{})

	go func() {
		defer close(returned)

		synchronizer.Run(t.Context())
	}()

	select {
	case <-returned:
	case <-time.After(eventualTimeout):
		t.Fatal("a second Run did not return")
	}

	if status := synchronizer.Status(); status.FullReads != 1 {
		t.Fatalf("Status() = %+v, want no read by the second Run", status)
	}
}

// recordingHandler keeps the messages of the log records it receives.
type recordingHandler struct {
	mu       sync.Mutex
	messages []string
}

// Enabled accepts every level.
func (h *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }

// Handle keeps the message of a record.
func (h *recordingHandler) Handle(_ context.Context, record slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.messages = append(h.messages, record.Message)

	return nil
}

// WithAttrs returns the handler itself; the tests read messages only.
func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

// WithGroup returns the handler itself; the tests read messages only.
func (h *recordingHandler) WithGroup(string) slog.Handler { return h }

// count returns how many kept messages contain a text.
func (h *recordingHandler) count(text string) int {
	h.mu.Lock()
	defer h.mu.Unlock()

	found := 0

	for _, message := range h.messages {
		if strings.Contains(message, text) {
			found++
		}
	}

	return found
}

// TestAStoreFailureIsLoggedForWhatTheInstanceHolds verifies that the log of a failed store says what it means
// for the instance: before the first complete read there is no state to serve, afterwards the last one stays in
// use.
func TestAStoreFailureIsLoggedForWhatTheInstanceHolds(t *testing.T) {
	const (
		withoutState = "the instance has no state of it yet"
		withState    = "the last known state stays in use"
	)

	logs := &recordingHandler{}
	repository := NewMemoryRepository()
	repository.SetUnavailable(true)

	synchronizer := startSynchronizer(t, repository, SynchronizerOptions{Logger: slog.New(logs)})

	eventually(t, "the failed first read is reported", func() bool { return synchronizer.Status().Failures > 1 })

	if logs.count(withoutState) != 1 || logs.count(withState) != 0 {
		t.Fatalf("logs before the first read: %d without state, %d with state, want 1 and 0",
			logs.count(withoutState), logs.count(withState))
	}

	repository.SetUnavailable(false)
	eventually(t, "the first read completed", func() bool { return synchronizer.Status().Synchronized })

	repository.SetUnavailable(true)
	eventually(t, "the outage is reported", func() bool { return !synchronizer.Status().Connected })

	failures := synchronizer.Status().Failures

	eventually(t, "the outage lasted for further attempts", func() bool { return synchronizer.Status().Failures > failures+2 })

	if logs.count(withoutState) != 1 || logs.count(withState) != 1 {
		t.Fatalf("logs after the outage: %d without state, %d with state, want 1 and 1",
			logs.count(withoutState), logs.count(withState))
	}
}

// changingFailureRepository fails every read with a text of its own, as a cluster does whose members are tried
// in turn.
type changingFailureRepository struct {
	*MemoryRepository
	attempts atomic.Int64
}

// List fails with a reason that names the attempt.
func (r *changingFailureRepository) List(context.Context) (Listing, error) {
	return Listing{}, fmt.Errorf("%w: member %d does not answer", ErrUnavailable, r.attempts.Add(1))
}

// TestAnOutageIsLoggedOnceWhateverItsText verifies that an outage whose failure text changes with every attempt
// is logged once, while the status carries the latest text.
func TestAnOutageIsLoggedOnceWhateverItsText(t *testing.T) {
	logs := &recordingHandler{}
	repository := &changingFailureRepository{MemoryRepository: NewMemoryRepository()}
	synchronizer := startSynchronizer(t, repository, SynchronizerOptions{Logger: slog.New(logs)})

	eventually(t, "several attempts failed", func() bool { return synchronizer.Status().Failures >= 4 })

	if logged := logs.count("The managed resource store cannot be read"); logged != 1 {
		t.Fatalf("the outage was logged %d times, want once", logged)
	}

	if status := synchronizer.Status(); !strings.Contains(status.LastError, "member") || strings.Contains(status.LastError, "member 1 ") {
		t.Fatalf("Status().LastError = %q, want the latest failure", status.LastError)
	}
}

// TestRejectedRecordsAreLoggedOncePerStateOnEveryPath verifies what an operator reads in the log: a rejected
// record once per revision, not once per read, and its return once, on the watch and on a full read alike.
func TestRejectedRecordsAreLoggedOncePerStateOnEveryPath(t *testing.T) {
	const (
		rejected   = "is invalid and not in the index"
		validAgain = "is valid again and back in the index"
	)

	for _, path := range []string{"watch", "full read"} {
		t.Run(path, func(t *testing.T) {
			logs := &recordingHandler{}
			key := itemKey("one")
			repository := &lossyRepository{MemoryRepository: NewMemoryRepository(), stall: make(chan struct{})}

			if path == "full read" {
				repository.lost = key
			}

			synchronizer := synchronized(t, repository, SynchronizerOptions{Logger: slog.New(logs)})

			// apply makes the instance see a write: through the watch, or through a full read when the watch
			// loses the record.
			apply := func(revision int64) {
				reads := synchronizer.Status().FullReads

				eventually(t, "the watch reached the write", func() bool { return synchronizer.Status().AppliedRevision >= revision })

				repository.stall <- struct{}{}

				eventually(t, "the next full read completed", func() bool { return synchronizer.Status().FullReads > reads })
			}

			// The synchronizer writes its log lines after it released its state, so a line may follow the
			// status that announces its read: the test waits for the line it expects before it counts.
			apply(repository.PutOutOfBand(key.Location(), []byte(`{`)))
			eventually(t, "the rejection was logged", func() bool { return logs.count(rejected) == 1 })
			apply(repository.Revision())

			if logs.count(rejected) != 1 || logs.count(validAgain) != 0 {
				t.Fatalf("after two reads of one rejected record: %d rejections and %d returns logged, want 1 and 0", logs.count(rejected), logs.count(validAgain))
			}

			apply(repository.PutOutOfBand(key.Location(), []byte(validItem)))
			eventually(t, "the return was logged", func() bool { return logs.count(validAgain) == 1 })

			if logs.count(rejected) != 1 || logs.count(validAgain) != 1 || nameOf(synchronizer.Index(), key) != "One" {
				t.Fatalf("after the repair: %d rejections and %d returns logged, want 1 and 1", logs.count(rejected), logs.count(validAgain))
			}
		})
	}
}
