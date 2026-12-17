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

package managedresource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// Alter builds the successor of a stored record and returns a credential it generated.
type Alter[R any] func(stored *R) (R, string, error)

// Create stores a new resource as a caller sent it. A kind whose input needs more than its record, such as a
// secret, builds the record itself and calls CreateRecord.
func (s *Service[R, T]) Create(ctx context.Context, write Write, resource R) (Result[R], error) {
	return s.Run(ctx, OperationCreate, write, func(write Write, rules Rules[R, T], repository managedstore.Repository) (Result[R], error) {
		return s.CreateRecord(ctx, rules, repository, write, &resource)
	})
}

// Replace stores new settings for a resource as a caller sent them. The creation time stays as it is.
func (s *Service[R, T]) Replace(ctx context.Context, write Write, resource R) (Result[R], error) {
	return s.Run(ctx, OperationReplace, write, func(write Write, rules Rules[R, T], repository managedstore.Repository) (Result[R], error) {
		return s.ChangeRecord(ctx, rules, repository, write, func(*R) (R, string, error) {
			return s.spec.Clone(&resource), "", nil
		})
	})
}

// Delete removes a resource. Its record becomes a tombstone that keeps the identifier unusable for the grace
// period, also when the file of this instance holds the identifier: another instance may have served the
// record meanwhile. Only a record that cannot be read is removed at once, because it was a resource nowhere.
func (s *Service[R, T]) Delete(ctx context.Context, write Write) (Result[R], error) {
	return s.Run(ctx, OperationDelete, write, func(write Write, rules Rules[R, T], repository managedstore.Repository) (Result[R], error) {
		return s.RemoveRecord(ctx, rules, repository, write)
	})
}

// CreateRecord stores a resource as a new one created now. A credential the resource holds is settled already. A
// dry run answers as the create would, without storing anything.
func (s *Service[R, T]) CreateRecord(ctx context.Context, rules Rules[R, T], repository managedstore.Repository, write Write, resource *R) (Result[R], error) {
	if rules.FileOwned(write.ID) {
		return Result[R]{}, OwnedByFile()
	}

	// The lifecycle is the service's own: a caller cannot hand in a deletion time that would make the new
	// record a tombstone.
	*s.spec.Lifecycle(resource) = Lifecycle{CreatedAt: wholeSecond(s.now())}

	if found := writeFindings(rules, write.ID, resource); len(found) > 0 {
		return Result[R]{}, Invalid(found...)
	}

	if found := authorityFindings(rules, write.Authority, resource); len(found) > 0 {
		return Result[R]{}, Forbidden(found...)
	}

	key := s.Key(rules.Tenant(), write.ID)

	prepared, err := s.prepare(key, write, resource, resource, nil, true)
	if err != nil {
		return Result[R]{}, err
	}

	if write.DryRun {
		if err = s.checkFree(ctx, rules, repository, key); err != nil {
			return Result[R]{}, err
		}

		if _, err = s.claimLinks(ctx, rules, repository, write.ID, resource, nil); err != nil {
			return Result[R]{}, err
		}

		return Result[R]{View: s.view(write.ID, resource, 0)}, nil
	}

	record, err := s.storeNew(ctx, rules, repository, key, prepared, resource)
	if err != nil {
		return Result[R]{}, err
	}

	return Result[R]{View: s.view(write.ID, resource, record.Revision), StoreRevision: record.Revision}, nil
}

// checkFree reports what a create would find under a key: nothing, the tombstone of a resource whose grace
// period is over, or a problem.
func (s *Service[R, T]) checkFree(ctx context.Context, rules Rules[R, T], repository managedstore.Repository, key managedstore.Key) error {
	existing, err := repository.Get(ctx, key)
	if errors.Is(err, managedstore.ErrNotFound) {
		return nil
	}

	if err != nil {
		return s.storeProblem(err)
	}

	return s.checkTakeover(rules, existing)
}

// checkTakeover reports whether a new resource may take the place of a stored record: only that of a
// tombstone whose grace period is over.
func (s *Service[R, T]) checkTakeover(rules Rules[R, T], existing managedstore.Record) error {
	stored, state := s.decodeStored(existing.Value)
	if state != stateRecord || !s.spec.Lifecycle(stored).IsTombstone() {
		return NewProblem(ProblemExists)
	}

	return s.CheckGrace(rules, s.spec.Lifecycle(stored).DeletedAt)
}

// CheckGrace reports whether the identifier of a resource that was deleted at a time is free again.
func (s *Service[R, T]) CheckGrace(rules Rules[R, T], deletedAt time.Time) error {
	if freeAt := deletedAt.Add(rules.GracePeriod()); s.now().Before(freeAt) {
		return &Problem{Kind: ProblemDeleted, FreeAt: freeAt}
	}

	return nil
}

// storeNew creates the record, or takes the place of a tombstone whose grace period is over. Another writer may
// touch the record between two steps: the sweeper that removes the tombstone, a second create, or a writer of a
// name the resource claims. The create then starts over, so that it answers as if it had come after that writer.
// The new resource starts a history of its own.
func (s *Service[R, T]) storeNew(
	ctx context.Context, rules Rules[R, T], repository managedstore.Repository, key managedstore.Key, prepared preparedWrite, resource *R,
) (managedstore.Record, error) {
	var last error

	for range writeAttempts {
		record, settled, err := s.tryStoreNew(ctx, rules, repository, key, prepared, resource)
		if settled {
			return record, err
		}

		last = err
	}

	// A claim that kept moving is a change in between; a record that kept moving holds the identifier.
	if errors.Is(last, managedstore.ErrLinkedChanged) {
		return managedstore.Record{}, s.storeProblem(last)
	}

	return managedstore.Record{}, NewProblem(ProblemExists)
}

// tryStoreNew makes one attempt to store a new record. It reports false when the record or a claim changed under
// it and the attempt says nothing about the state it would meet now; err then is managedstore.ErrLinkedChanged
// when a claim moved.
func (s *Service[R, T]) tryStoreNew(
	ctx context.Context, rules Rules[R, T], repository managedstore.Repository, key managedstore.Key, prepared preparedWrite, resource *R,
) (record managedstore.Record, settled bool, err error) {
	// A tombstone claims nothing, so the claims of the new resource never replace those of a record before it.
	links, err := s.claimLinks(ctx, rules, repository, key.ID, resource, nil)
	if err != nil {
		return managedstore.Record{}, true, err
	}

	record, err = repository.Create(ctx, key, prepared.value, prepared.options(links)...)
	if errors.Is(err, managedstore.ErrLinkedChanged) {
		return managedstore.Record{}, false, err
	}

	if !errors.Is(err, managedstore.ErrExists) {
		return record, true, s.storeProblem(err)
	}

	existing, err := repository.Get(ctx, key)
	if errors.Is(err, managedstore.ErrNotFound) {
		return managedstore.Record{}, false, nil
	}

	if err != nil {
		return managedstore.Record{}, true, s.storeProblem(err)
	}

	if err = s.checkTakeover(rules, existing); err != nil {
		return managedstore.Record{}, true, err
	}

	record, err = repository.Replace(ctx, key, prepared.value, existing.Revision, prepared.options(links)...)
	if errors.Is(err, managedstore.ErrLinkedChanged) {
		return managedstore.Record{}, false, err
	}

	if errors.Is(err, managedstore.ErrRevisionMismatch) || errors.Is(err, managedstore.ErrNotFound) {
		return managedstore.Record{}, false, nil
	}

	return record, true, s.storeProblem(err)
}

// ChangeRecord reads the record of a resource, lets alter build its successor, and stores that at the revision it
// read, with an entry in the history of the resource. A caller that named no revision starts over when the
// record changed in between.
func (s *Service[R, T]) ChangeRecord(ctx context.Context, rules Rules[R, T], repository managedstore.Repository, write Write, alter Alter[R]) (Result[R], error) {
	if rules.FileOwned(write.ID) {
		return Result[R]{}, OwnedByFile()
	}

	key := s.Key(rules.Tenant(), write.ID)

	for attempt := 1; ; attempt++ {
		existing, stored, err := s.readLive(ctx, repository, key, write.Revision)
		if err != nil {
			return Result[R]{}, err
		}

		resource, generated, err := s.successor(rules, write, stored, alter)
		if err != nil {
			return Result[R]{}, err
		}

		prepared, err := s.prepare(key, write, &resource, &resource, stored, false)
		if err != nil {
			return Result[R]{}, err
		}

		links, err := s.claimLinks(ctx, rules, repository, write.ID, &resource, stored)
		if err != nil {
			return Result[R]{}, err
		}

		if write.DryRun {
			return Result[R]{View: s.view(write.ID, &resource, existing.Revision)}, nil
		}

		record, err := repository.Replace(ctx, key, prepared.value, existing.Revision, prepared.options(links)...)
		if retryChange(err, write.Revision) && attempt < writeAttempts {
			continue
		}

		if err != nil {
			return Result[R]{}, s.storeProblem(err)
		}

		return Result[R]{View: s.view(write.ID, &resource, record.Revision), StoreRevision: record.Revision, Generated: generated}, nil
	}
}

// retryChange reports whether a change starts over after a refused write: when the record changed and the caller
// named no revision, or when only a linked claim record changed, which the change reads again.
func retryChange(err error, named int64) bool {
	return (errors.Is(err, managedstore.ErrRevisionMismatch) && named == managedstore.AnyRevision) ||
		errors.Is(err, managedstore.ErrLinkedChanged)
}

// successor lets alter build the successor of a stored record and checks it, the authority of the write
// included: a caller hands on no right it does not hold, also when the record carried it before. The successor
// keeps the creation time of the record and is never a tombstone; a kind without a credential returns no
// generated one.
func (s *Service[R, T]) successor(rules Rules[R, T], write Write, stored *R, alter Alter[R]) (R, string, error) {
	resource, generated, err := alter(stored)
	if err != nil {
		return resource, "", err
	}

	*s.spec.Lifecycle(&resource) = Lifecycle{CreatedAt: s.spec.Lifecycle(stored).CreatedAt}

	if !s.names.Credential {
		generated = ""
	}

	if found := append(writeFindings(rules, write.ID, &resource), checkSuccessor(rules, stored, &resource)...); len(found) > 0 {
		return resource, "", Invalid(found...)
	}

	if found := authorityFindings(rules, write.Authority, &resource); len(found) > 0 {
		return resource, "", Forbidden(found...)
	}

	return resource, generated, nil
}

// readLive reads the record of a live resource and holds it against the revision the caller named.
func (s *Service[R, T]) readLive(
	ctx context.Context, repository managedstore.Repository, key managedstore.Key, revision int64,
) (managedstore.Record, *R, error) {
	existing, err := repository.Get(ctx, key)
	if err != nil {
		return existing, nil, s.storeProblem(err)
	}

	stored, state := s.decodeStored(existing.Value)
	if err = s.checkCurrent(stored, state, revision, existing.Revision); err != nil {
		return existing, nil, err
	}

	switch state {
	case stateNewer:
		return existing, nil, Invalid(FieldError{
			Field:  s.names.IDField,
			Detail: fmt.Sprintf("the stored record has a schema this instance does not understand; change the %s from a newer instance", s.names.Item),
		})
	case stateUnreadable:
		return existing, nil, Invalid(FieldError{
			Field:  s.names.IDField,
			Detail: fmt.Sprintf("the stored record is no %s record; delete it and create the %s again", s.names.Item, s.names.Item),
		})
	}

	return existing, stored, nil
}

// RemoveRecord performs a delete under the rules of its tenant. The record becomes a tombstone that keeps the
// identifier unusable for the grace period, also when the file of this instance holds the identifier: another
// instance may have served the record meanwhile. Only a record that cannot be read is removed at once, because
// it was a resource nowhere.
func (s *Service[R, T]) RemoveRecord(ctx context.Context, rules Rules[R, T], repository managedstore.Repository, write Write) (Result[R], error) {
	for attempt := 1; ; attempt++ {
		result, err := s.removeOnce(ctx, rules, repository, write)
		if !errors.Is(err, managedstore.ErrLinkedChanged) {
			return result, err
		}

		if attempt >= writeAttempts {
			return result, s.storeProblem(err)
		}
	}
}

// removeOnce makes one attempt of a delete. It answers managedstore.ErrLinkedChanged as it is when a claim the
// record gives up changed in between, and every other error as the problem a caller acts on.
func (s *Service[R, T]) removeOnce(ctx context.Context, rules Rules[R, T], repository managedstore.Repository, write Write) (Result[R], error) {
	key := s.Key(rules.Tenant(), write.ID)

	existing, err := repository.Get(ctx, key)
	if errors.Is(err, managedstore.ErrNotFound) && rules.FileOwned(write.ID) {
		return Result[R]{}, OwnedByFile()
	}

	if err != nil {
		return Result[R]{}, s.storeProblem(err)
	}

	stored, state := s.decodeStored(existing.Value)
	if err = s.checkCurrent(stored, state, write.Revision, existing.Revision); err != nil {
		return Result[R]{}, err
	}

	// A record of a newer schema was a resource: it leaves a tombstone like any other.
	if state == stateUnreadable {
		return s.dropUnreadable(ctx, repository, key, existing.Revision, write.DryRun)
	}

	prepared, err := s.prepareRemoval(key, write)
	if err != nil || write.DryRun {
		return Result[R]{}, err
	}

	links, err := s.claimLinks(ctx, rules, repository, write.ID, nil, stored)
	if err != nil {
		return Result[R]{}, err
	}

	record, err := repository.Replace(ctx, key, prepared.value, existing.Revision, prepared.options(links)...)
	if errors.Is(err, managedstore.ErrLinkedChanged) {
		return Result[R]{}, err
	}

	return Result[R]{StoreRevision: record.Revision}, s.storeProblem(err)
}

// checkCurrent holds a stored record against what a write expects of it: a live resource, at the revision the
// caller named, if any. A record this instance cannot read is no tombstone; what becomes of it is the caller's
// call.
func (s *Service[R, T]) checkCurrent(stored *R, state storedState, expected, revision int64) error {
	if state == stateRecord && s.spec.Lifecycle(stored).IsTombstone() {
		return NewProblem(ProblemNotFound)
	}

	if expected != managedstore.AnyRevision && expected != revision {
		return NewProblem(ProblemStale)
	}

	return nil
}

// dropUnreadable removes a record that is no resource of the kind at once: it was a resource nowhere, so it
// leaves no tombstone. A dry run removes nothing.
func (s *Service[R, T]) dropUnreadable(
	ctx context.Context, repository managedstore.Repository, key managedstore.Key, revision int64, dryRun bool,
) (Result[R], error) {
	if dryRun {
		return Result[R]{}, nil
	}

	removed, err := repository.Delete(ctx, key, revision)

	return Result[R]{StoreRevision: removed}, s.storeProblem(err)
}

// tombstone returns the record that replaces a deleted resource.
func (s *Service[R, T]) tombstone() *R {
	var record R

	*s.spec.Lifecycle(&record) = Lifecycle{DeletedAt: wholeSecond(s.now())}

	return &record
}

// encode returns the stored value of a record: the envelope with the schema version and the resource. A
// credential is written as its text on purpose; the type that carries it at run time may print a placeholder.
func (s *Service[R, T]) encode(resource *R) ([]byte, error) {
	raw, err := json.Marshal(resource)
	if err != nil {
		return nil, fmt.Errorf("encode managed %s: %w", s.names.Noun, err)
	}

	return json.Marshal(managedstore.Envelope{SchemaVersion: s.names.SchemaVersion, Resource: raw})
}

// storedState says what a stored value is to this instance.
type storedState int

const (
	// stateRecord is a record of the kind, live or a tombstone.
	stateRecord storedState = iota

	// stateUnreadable is no record of the kind: it was a resource nowhere.
	stateUnreadable

	// stateNewer is a record of a newer schema, which this instance neither serves nor writes over.
	stateNewer
)

// decodeStored reads the resource of a stored record without judging its settings, and says what the value is.
// It reads the envelope as the index does, so that a write touches no record the index of this instance refuses
// for its form or its schema.
func (s *Service[R, T]) decodeStored(value []byte) (*R, storedState) {
	envelope, err := managedstore.OpenEnvelope(value, s.names.SchemaVersion)
	if errors.Is(err, managedstore.ErrNewerSchema) {
		return nil, stateNewer
	}

	if err != nil {
		return nil, stateUnreadable
	}

	var resource R
	if err = json.Unmarshal(envelope.Resource, &resource); err != nil {
		return nil, stateUnreadable
	}

	if life := s.spec.Lifecycle(&resource); !life.IsTombstone() && life.CreatedAt.IsZero() {
		return nil, stateUnreadable
	}

	return &resource, stateRecord
}

// storeProblem turns an error of the store into the problem a caller acts on.
func (s *Service[R, T]) storeProblem(err error) error {
	return storeProblem(err, s.spec.TooLarge())
}
