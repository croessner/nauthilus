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

// CreateRecord stores a resource as a new one created now. A credential the resource holds is settled already. A
// dry run answers as the create would, without storing anything.
func (s *Service[R, T]) CreateRecord(ctx context.Context, rules Rules[R, T], repository managedstore.Repository, write Write, resource *R) (Result[R], error) {
	if rules.FileOwned(write.ID) {
		return Result[R]{}, OwnedByFile()
	}

	s.spec.Lifecycle(resource).CreatedAt = wholeSecond(s.now())

	if found := rules.Check(write.ID, resource); len(found) > 0 {
		return Result[R]{}, Invalid(found...)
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

		return Result[R]{View: s.view(write.ID, resource, 0)}, nil
	}

	record, err := s.storeNew(ctx, rules, repository, key, prepared)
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
	stored, readable := s.decodeStored(existing.Value)
	if !readable || !s.spec.Lifecycle(stored).IsTombstone() {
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
// touch the record between two steps: the sweeper that removes the tombstone, or a second create. The create
// then starts over, so that it answers as if it had come after that writer. The new resource starts a history
// of its own.
func (s *Service[R, T]) storeNew(
	ctx context.Context, rules Rules[R, T], repository managedstore.Repository, key managedstore.Key, prepared preparedWrite,
) (managedstore.Record, error) {
	for range writeAttempts {
		record, settled, err := s.tryStoreNew(ctx, rules, repository, key, prepared)
		if settled {
			return record, err
		}
	}

	return managedstore.Record{}, NewProblem(ProblemExists)
}

// tryStoreNew makes one attempt to store a new record. It reports false when the record changed under it and
// the attempt says nothing about the state it would meet now.
func (s *Service[R, T]) tryStoreNew(
	ctx context.Context, rules Rules[R, T], repository managedstore.Repository, key managedstore.Key, prepared preparedWrite,
) (record managedstore.Record, settled bool, err error) {
	record, err = repository.Create(ctx, key, prepared.value, prepared.history)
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

	record, err = repository.Replace(ctx, key, prepared.value, existing.Revision, prepared.history)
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

		resource, generated, err := alter(stored)
		if err != nil {
			return Result[R]{}, err
		}

		if found := rules.Check(write.ID, &resource); len(found) > 0 {
			return Result[R]{}, Invalid(found...)
		}

		prepared, err := s.prepare(key, write, &resource, &resource, stored, false)
		if err != nil {
			return Result[R]{}, err
		}

		if write.DryRun {
			return Result[R]{View: s.view(write.ID, &resource, existing.Revision)}, nil
		}

		record, err := repository.Replace(ctx, key, prepared.value, existing.Revision, prepared.history)
		if errors.Is(err, managedstore.ErrRevisionMismatch) && write.Revision == managedstore.AnyRevision && attempt < writeAttempts {
			continue
		}

		if err != nil {
			return Result[R]{}, s.storeProblem(err)
		}

		return Result[R]{View: s.view(write.ID, &resource, record.Revision), StoreRevision: record.Revision, Generated: generated}, nil
	}
}

// readLive reads the record of a live resource and holds it against the revision the caller named.
func (s *Service[R, T]) readLive(
	ctx context.Context, repository managedstore.Repository, key managedstore.Key, revision int64,
) (managedstore.Record, *R, error) {
	existing, err := repository.Get(ctx, key)
	if err != nil {
		return existing, nil, s.storeProblem(err)
	}

	stored, readable := s.decodeStored(existing.Value)
	if err = s.checkCurrent(stored, readable, revision, existing.Revision); err != nil {
		return existing, nil, err
	}

	if !readable {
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
	key := s.Key(rules.Tenant(), write.ID)

	existing, err := repository.Get(ctx, key)
	if errors.Is(err, managedstore.ErrNotFound) && rules.FileOwned(write.ID) {
		return Result[R]{}, OwnedByFile()
	}

	if err != nil {
		return Result[R]{}, s.storeProblem(err)
	}

	stored, readable := s.decodeStored(existing.Value)
	if err = s.checkCurrent(stored, readable, write.Revision, existing.Revision); err != nil {
		return Result[R]{}, err
	}

	if !readable {
		return s.dropUnreadable(ctx, repository, key, existing.Revision, write.DryRun)
	}

	prepared, err := s.prepareRemoval(key, write)
	if err != nil || write.DryRun {
		return Result[R]{}, err
	}

	record, err := repository.Replace(ctx, key, prepared.value, existing.Revision, prepared.history)

	return Result[R]{StoreRevision: record.Revision}, s.storeProblem(err)
}

// checkCurrent holds a stored record against what a write expects of it: a live resource, at the revision the
// caller named, if any. A record that cannot be read is no tombstone; what becomes of it is the caller's call.
func (s *Service[R, T]) checkCurrent(stored *R, readable bool, expected, revision int64) error {
	if readable && s.spec.Lifecycle(stored).IsTombstone() {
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

// decodeStored reads the resource of a stored record without judging it, and reports whether it is one.
func (s *Service[R, T]) decodeStored(value []byte) (*R, bool) {
	var envelope managedstore.Envelope
	if err := json.Unmarshal(value, &envelope); err != nil || len(envelope.Resource) == 0 {
		return nil, false
	}

	var resource R
	if err := json.Unmarshal(envelope.Resource, &resource); err != nil {
		return nil, false
	}

	life := s.spec.Lifecycle(&resource)

	return &resource, life.IsTombstone() || !life.CreatedAt.IsZero()
}

// storeProblem turns an error of the store into the problem a caller acts on.
func (s *Service[R, T]) storeProblem(err error) error {
	return storeProblem(err, s.spec.TooLarge())
}
