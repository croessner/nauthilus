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
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultResyncInterval is how often the synchronizer reads the whole store again as a safety net.
	DefaultResyncInterval = 10 * time.Minute

	// DefaultRetryFloor is the pause after the first failed attempt to reach the store.
	DefaultRetryFloor = 250 * time.Millisecond

	// DefaultRetryCeiling is the longest pause between two attempts.
	DefaultRetryCeiling = 5 * time.Second

	// MaxReportedSkipped bounds the list of skipped records in a status; Status.SkippedRecords counts them all.
	MaxReportedSkipped = 100

	// maxLocationLength bounds what the location of a skipped record contributes to logs and status; store
	// content is not trusted.
	maxLocationLength = 256

	logKeyLocation = "location"
	logKeyRevision = "revision"
	logKeyReason   = "reason"
	logKeyError    = "error"
)

// errDue ends a watch cycle because the periodic full read is due: the next cycle starts at once.
var errDue = errors.New("the periodic full read of managed resources is due")

// errResync ends a watch cycle whose watch can no longer be trusted although the store did not fail: the next
// cycle reads everything again after a short pause.
var errResync = errors.New("managed resources are read again")

// errWatchEnded reports a watch that the repository closed without naming a reason.
var errWatchEnded = errors.New("managed resource watch ended")

// Skipped describes a record that is in the store but not in the index, and why.
type Skipped struct {
	Location string
	Reason   string
	Revision int64
}

// Status is what an instance reports about its copy of the store. One revision and one contact time cover the
// whole store, because the store counts its revisions across all tenants.
type Status struct {
	// LastContact is when the store last answered: a full read, a change or a progress notification.
	LastContact time.Time

	// LastError is the reason of the most recent failed attempt; it is empty while the store answers.
	LastError string

	// Skipped lists the records that are not in the index, ordered by location. It holds at most
	// MaxReportedSkipped of them.
	Skipped []Skipped

	// AppliedRevision is the store revision up to which the index is complete.
	AppliedRevision int64

	// Records is the number of entries in the index, SkippedRecords the number of records that are not in it.
	Records        int
	SkippedRecords int

	// FullReads counts the completed full reads, Divergences those among them that found the index to differ
	// from the store in a record the index should have held. The count is a lower bound: a lost delete shows
	// only in a read at exactly the applied revision.
	FullReads   uint64
	Divergences uint64

	// Failures counts the attempts that ended because the store could not be read or followed.
	Failures uint64

	// Synchronized is set once the first full read has completed. It never falls back: an instance keeps its
	// last index when the store goes away.
	Synchronized bool

	// Connected is set while the latest attempt to reach the store succeeded.
	Connected bool
}

// SynchronizerOptions tunes a synchronizer. The zero value selects the defaults.
type SynchronizerOptions struct {
	// Logger receives the reports about skipped records and store failures.
	Logger *slog.Logger

	// Now replaces the clock in tests.
	Now func() time.Time

	// ResyncInterval is the pause between two full reads; a negative value turns the periodic read off.
	ResyncInterval time.Duration

	// RetryFloor and RetryCeiling bound the pause after a failed attempt, which doubles from one to the other.
	RetryFloor   time.Duration
	RetryCeiling time.Duration
}

// Synchronizer builds the index from a full read of the repository and keeps it current through a watch. When
// the store goes away it keeps the last index and tries again; it never gives up on its own.
type Synchronizer struct {
	repository Repository
	kinds      *Kinds
	index      *Index
	logger     *slog.Logger
	now        func() time.Time
	ready      chan struct{}
	skipped    map[string]Skipped
	status     Status
	resync     time.Duration
	retryFloor time.Duration
	retryCeil  time.Duration
	mu         sync.Mutex
	readyOnce  sync.Once
	running    atomic.Bool

	// outageLogged says that the current outage of the store is in the log already; mu guards it.
	outageLogged bool
}

// reports collects log records while the state is locked, so that a slow log handler never holds the lock.
type reports []func()

// add queues one log record.
func (r *reports) add(report func()) {
	*r = append(*r, report)
}

// emit writes the queued log records in their order.
func (r reports) emit() {
	for _, report := range r {
		report()
	}
}

// NewSynchronizer returns a synchronizer over a repository and the kinds of the instance. Run starts it.
func NewSynchronizer(repository Repository, kinds *Kinds, options SynchronizerOptions) *Synchronizer {
	synchronizer := &Synchronizer{
		repository: repository,
		kinds:      kinds,
		index:      newIndex(),
		logger:     options.Logger,
		now:        options.Now,
		ready:      make(chan struct{}),
		skipped:    map[string]Skipped{},
		resync:     options.ResyncInterval,
	}

	if synchronizer.logger == nil {
		synchronizer.logger = slog.New(slog.DiscardHandler)
	}

	if synchronizer.now == nil {
		synchronizer.now = time.Now
	}

	if synchronizer.resync == 0 {
		synchronizer.resync = DefaultResyncInterval
	}

	synchronizer.retryFloor, synchronizer.retryCeil = options.RetryPauses()

	return synchronizer
}

// RetryPauses returns the shortest and the longest pause between two attempts to reach the store, with the
// defaults in place of values that are not set. A caller that waits for the store beside the synchronizer
// uses the same pauses.
func (o SynchronizerOptions) RetryPauses() (floor, ceiling time.Duration) {
	floor, ceiling = o.RetryFloor, o.RetryCeiling

	if floor <= 0 {
		floor = DefaultRetryFloor
	}

	if ceiling < floor {
		ceiling = max(DefaultRetryCeiling, floor)
	}

	return floor, ceiling
}

// StatusSource returns the state of an instance's copy of the store; false when managed resources are off or
// the copy is not running. Readers of the state, such as the status API and the health check, take this type.
type StatusSource func() (Status, bool)

// Index returns the index the synchronizer maintains. It is empty until the first full read has completed.
func (s *Synchronizer) Index() *Index {
	return s.index
}

// Status returns the current state of the copy.
func (s *Synchronizer) Status() Status {
	s.mu.Lock()

	status := s.status
	status.Records = s.index.Len()
	status.SkippedRecords = len(s.skipped)
	status.Skipped = make([]Skipped, 0, len(s.skipped))

	for _, skipped := range s.skipped {
		status.Skipped = append(status.Skipped, skipped)
	}

	s.mu.Unlock()

	slices.SortFunc(status.Skipped, func(a, b Skipped) int { return strings.Compare(a.Location, b.Location) })
	status.Skipped = status.Skipped[:min(len(status.Skipped), MaxReportedSkipped)]

	return status
}

// WaitSynchronized blocks until the first full read has completed or the context ends.
func (s *Synchronizer) WaitSynchronized(ctx context.Context) error {
	select {
	case <-s.ready:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// Run synchronizes until the context ends. A failure of the store is logged and retried with a growing pause;
// the index stays as it was in the meantime. A synchronizer runs once at a time: a second Run returns at once.
func (s *Synchronizer) Run(ctx context.Context) {
	if !s.running.CompareAndSwap(false, true) {
		s.logger.Error("The synchronizer of managed resources is already running; the second start is ignored")

		return
	}

	defer s.running.Store(false)

	pause := s.retryFloor

	for ctx.Err() == nil {
		began := time.Now()

		read, err := s.cycle(ctx)
		if ctx.Err() != nil {
			return
		}

		// Only a cycle that followed the store for a while ends a series of failures. One that broke right
		// after its read does not, or a watch that never holds would be retried at full speed.
		if read && time.Since(began) >= s.retryCeil {
			pause = s.retryFloor
		}

		switch {
		case errors.Is(err, errDue):
			continue
		case errors.Is(err, errResync):
		default:
			s.noteFailure(err)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}

		pause = min(2*pause, s.retryCeil)
	}
}

// cycle reads the whole store once and follows its changes until the watch ends. It reports whether the read
// succeeded, and the reason why the cycle ended.
func (s *Synchronizer) cycle(ctx context.Context) (bool, error) {
	listing, err := s.repository.List(ctx)
	if err != nil {
		return false, s.cycleEnd(err)
	}

	s.applyListing(listing)

	watchContext, stop := context.WithCancel(ctx)
	defer stop()

	return true, s.follow(watchContext, s.repository.Watch(watchContext, listing.Revision))
}

// follow applies the batches of one watch until it ends, the context ends, or the next full read is due.
func (s *Synchronizer) follow(ctx context.Context, batches <-chan Batch) error {
	var due <-chan time.Time

	if s.resync > 0 {
		timer := time.NewTimer(s.resync)
		defer timer.Stop()

		due = timer.C
	}

	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-due:
			return errDue
		case batch, open := <-batches:
			if !open {
				return errWatchEnded
			}

			if batch.Err != nil {
				return s.cycleEnd(batch.Err)
			}

			s.applyBatch(batch)
		}
	}
}

// cycleEnd turns the error of a read or a watch into the reason of the cycle. A compacted revision and a watch
// that went silent are no failures of the store: the instance only has to read everything again, and that
// read tells whether the store answers.
func (s *Synchronizer) cycleEnd(err error) error {
	switch {
	case errors.Is(err, ErrCompacted):
		s.logger.Info("Managed resources are read again because the store compacted the revision in use")

		return errResync
	case errors.Is(err, ErrStalled):
		s.logger.Info("Managed resources are read again because the watch went silent")

		return errResync
	}

	return err
}

// applyListing replaces the index by the valid records of a full read. A record the index should have held
// and did not is a divergence; it is counted and logged, and the full read wins.
func (s *Synchronizer) applyListing(listing Listing) {
	entries := make(map[Key]Entry, len(listing.Records))
	skipped := make(map[string]Skipped)

	for _, record := range listing.Records {
		value, reason := s.kinds.evaluate(record)
		if reason != "" {
			skipped[record.Location] = newSkipped(record, reason)

			continue
		}

		entries[record.Key] = Entry{Resource: value, Key: record.Key, Revision: record.Revision}
	}

	var out reports

	s.mu.Lock()

	if s.status.Synchronized && s.diverged(listing.Revision, entries, skipped) {
		s.status.Divergences++

		out.add(func() {
			s.logger.Error("The index of managed resources differed from the store and was replaced",
				logKeyRevision, listing.Revision)
		})
	}

	s.reportChanges(entries, skipped, &out)
	s.index.replace(entries)

	s.skipped = skipped
	s.status.AppliedRevision = listing.Revision
	s.status.FullReads++
	s.status.Synchronized = true
	s.noteContact()
	s.readyOnce.Do(func() { close(s.ready) })
	s.mu.Unlock()

	out.emit()
}

// newSkipped describes a rejected record with a bounded location.
func newSkipped(record Record, reason string) Skipped {
	return Skipped{Location: boundedText(record.Location, maxLocationLength), Reason: reason, Revision: record.Revision}
}

// diverged reports whether a full read contradicts what the instance holds. Changes after the applied
// revision are still on their way, so only a record up to that revision counts: the index, or the set of
// skipped records, must hold it at the same revision. Whether a record that is gone was deleted before or
// after the applied revision cannot be told, unless the read is at exactly that revision. A read below the
// applied revision means the store itself went back, for example after a restore, and always counts. The
// caller holds the lock.
func (s *Synchronizer) diverged(revision int64, entries map[Key]Entry, skipped map[string]Skipped) bool {
	applied := s.status.AppliedRevision
	if revision < applied {
		return true
	}

	revisions := s.index.revisions()

	for key, entry := range entries {
		if entry.Revision <= applied && revisions[key] != entry.Revision {
			return true
		}
	}

	for location, entry := range skipped {
		if entry.Revision <= applied && s.skipped[location].Revision != entry.Revision {
			return true
		}
	}

	return applied == revision && (len(revisions) != len(entries) || len(s.skipped) != len(skipped))
}

// applyBatch applies the changes of one watch answer in their order and advances the applied revision.
func (s *Synchronizer) applyBatch(batch Batch) {
	var out reports

	s.mu.Lock()

	for _, event := range batch.Events {
		s.applyEvent(event, &out)
	}

	s.status.AppliedRevision = max(s.status.AppliedRevision, batch.Revision)
	s.noteContact()
	s.mu.Unlock()

	out.emit()
}

// applyEvent applies one change. A record that fails the rule for records leaves the index, also when an
// earlier state of it was valid. The caller holds the lock.
func (s *Synchronizer) applyEvent(event Event, out *reports) {
	if event.Deleted {
		s.forget(event.Record)

		return
	}

	value, reason := s.kinds.evaluate(event.Record)
	if reason != "" {
		s.forget(event.Record)

		skipped := newSkipped(event.Record, reason)
		s.skipped[event.Location] = skipped

		out.add(func() { s.logSkipped(skipped) })

		return
	}

	if known, was := s.skipped[event.Location]; was {
		delete(s.skipped, event.Location)
		out.add(func() { s.logValidAgain(known) })
	}

	s.index.put(Entry{Resource: value, Key: event.Key, Revision: event.Revision})
}

// forget drops what the instance knows about a location. The caller holds the lock.
func (s *Synchronizer) forget(record Record) {
	delete(s.skipped, record.Location)

	if record.KeyError == "" {
		s.index.remove(record.Key)
	}
}

// reportChanges queues the log records of a full read: one for each rejected record that was not known in this
// state before, and one for each record that was rejected before and is valid now. The caller holds the lock.
func (s *Synchronizer) reportChanges(entries map[Key]Entry, skipped map[string]Skipped, out *reports) {
	for location, entry := range skipped {
		if known, was := s.skipped[location]; was && known == entry {
			continue
		}

		out.add(func() { s.logSkipped(entry) })
	}

	for location, known := range s.skipped {
		if _, still := skipped[location]; still {
			continue
		}

		if key, err := ParseLocation(location); err == nil {
			if _, valid := entries[key]; valid {
				out.add(func() { s.logValidAgain(known) })
			}
		}
	}
}

// logSkipped writes the report about one rejected record.
func (s *Synchronizer) logSkipped(skipped Skipped) {
	s.logger.Warn("A managed resource is invalid and not in the index",
		logKeyLocation, skipped.Location, logKeyRevision, skipped.Revision, logKeyReason, skipped.Reason)
}

// logValidAgain writes the report about a record that was rejected and is valid now.
func (s *Synchronizer) logValidAgain(skipped Skipped) {
	s.logger.Info("A managed resource is valid again and back in the index", logKeyLocation, skipped.Location)
}

// noteContact records that the store answered. The caller holds the lock.
func (s *Synchronizer) noteContact() {
	s.status.LastContact = s.now()
	s.status.Connected = true
	s.status.LastError = ""
	s.outageLogged = false
}

// noteFailure records and logs that the store could not be reached or ended the watch. It logs once per
// outage, not once per attempt: the text of a failure changes with the member that was tried, and the status
// carries the latest one.
func (s *Synchronizer) noteFailure(err error) {
	reason := boundedReason(err.Error())

	s.mu.Lock()
	logged := s.outageLogged
	applied := s.status.AppliedRevision
	synchronized := s.status.Synchronized
	s.outageLogged = true
	s.status.Connected = false
	s.status.LastError = reason
	s.status.Failures++
	s.mu.Unlock()

	if logged {
		return
	}

	message := "The managed resource store cannot be read; the instance has no state of it yet"
	if synchronized {
		message = "The managed resource store cannot be followed; the last known state stays in use"
	}

	s.logger.Error(message, logKeyError, reason, logKeyRevision, applied)
}
