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
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// historySchemaVersion is the version of the form of a stored history entry.
	historySchemaVersion = 1

	// FieldRevision names the revision a rollback asks for.
	FieldRevision = "revision"
)

// HistoryEntry is one version in the history of a resource: when and by whom it was written, by which
// operation, what the write did to a credential, and the settings it stored. The settings carry no credential;
// the entry of a deletion carries none at all. Revision is the store revision of the version, which a rollback
// names.
type HistoryEntry[R any] struct {
	Time     time.Time `json:"time"`
	Resource *R        `json:"resource,omitempty"`
	Actor    string    `json:"actor,omitempty"`
	// Operation names the write, such as "create" or "rollback".
	Operation string `json:"operation"`
	// Credential keeps the key "secret" that the first kind with a credential gave it, so that stored
	// histories stay readable.
	Credential CredentialChange `json:"secret,omitempty"`
	Revision   int64            `json:"-"`
	Schema     int              `json:"schema_version"`
}

// IsDeletion reports whether the entry records the deletion of the resource.
func (e *HistoryEntry[R]) IsDeletion() bool {
	return e.Resource == nil
}

// baseOperations are the operations every kind has.
var baseOperations = []string{OperationCreate, OperationReplace, OperationDelete, OperationImport, OperationRollback}

// credentialChanges are the markers an entry of a kind with credentials carries.
var credentialChanges = []CredentialChange{CredentialSet, CredentialKept, CredentialNone}

// wellFormed reports whether an entry has the form the service writes: the known schema, a time, a known
// operation, and a credential marker exactly when it holds settings of a kind with credentials. A deletion
// comes from a delete or from an import that pruned the resource; a delete holds no settings. Whoever can write
// the store past the service can plant entries; one of another form is no version.
func (s *Service[R, T]) wellFormed(entry *HistoryEntry[R]) bool {
	known := slices.Contains(baseOperations, entry.Operation) || slices.Contains(s.names.Operations, entry.Operation)
	if entry.Schema != historySchemaVersion || entry.Time.IsZero() || !known {
		return false
	}

	if entry.IsDeletion() {
		return entry.Credential == "" && (entry.Operation == OperationDelete || entry.Operation == OperationImport)
	}

	if entry.Operation == OperationDelete {
		return false
	}

	if !s.names.Credential {
		return entry.Credential == ""
	}

	return slices.Contains(credentialChanges, entry.Credential)
}

// preparedWrite is what a write puts into the store: the record and the option with its history entry.
type preparedWrite struct {
	history managedstore.WriteOption
	value   []byte
}

// options returns the write options of a prepared write: its history entry and the linked records of its claims.
func (p preparedWrite) options(links []managedstore.Linked) []managedstore.WriteOption {
	if len(links) == 0 {
		return []managedstore.WriteOption{p.history}
	}

	return []managedstore.WriteOption{p.history, managedstore.WithLinked(links...)}
}

// prepare encodes the record a write stores and the history entry it adds, with settings nil for a deletion,
// and holds both against the bound of the store. previous is the record before the write, nil for a create. A
// dry run prepares its write too, so that it refuses what the write would.
func (s *Service[R, T]) prepare(key managedstore.Key, write Write, record, settings, previous *R, fresh bool) (preparedWrite, error) {
	value, err := s.encode(record)
	if err != nil {
		return preparedWrite{}, err
	}

	history, err := s.historyOption(write, settings, previous, fresh)
	if err != nil {
		return preparedWrite{}, err
	}

	options := managedstore.ResolveWriteOptions([]managedstore.WriteOption{history})
	if err = managedstore.CheckWrite(key, value, options, true); err != nil {
		return preparedWrite{}, s.storeProblem(err)
	}

	return preparedWrite{history: history, value: value}, nil
}

// prepareRemoval prepares the tombstone a delete stores and the deletion it records.
func (s *Service[R, T]) prepareRemoval(key managedstore.Key, write Write) (preparedWrite, error) {
	return s.prepare(key, write, s.tombstone(), nil, nil, false)
}

// historyOption returns the option that records a write in the history of its resource. previous is the record
// before the write. A nil resource records a deletion. A fresh history drops the entries of an earlier resource
// under the identifier.
func (s *Service[R, T]) historyOption(write Write, resource, previous *R, fresh bool) (managedstore.WriteOption, error) {
	entry := HistoryEntry[R]{Time: wholeSecond(s.now()), Actor: write.Actor, Operation: write.operation, Schema: historySchemaVersion}

	if resource != nil {
		settings := s.spec.Settings(resource)
		entry.Resource = &settings

		if s.names.Credential {
			entry.Credential = s.spec.Credential(resource, previous)
		}
	}

	value, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode managed %s history: %w", s.names.Noun, err)
	}

	if fresh {
		return managedstore.WithNewHistory(value), nil
	}

	return managedstore.WithHistory(value), nil
}

// History returns the versions the store keeps of a resource, oldest first. A deleted resource keeps its
// history until its identifier is free again. An entry in a form this version does not read is left out.
func (s *Service[R, T]) History(ctx context.Context, tenant, id string) ([]HistoryEntry[R], error) {
	ctx, span := s.tracer.Start(ctx, s.names.Trace+"."+operationHistory)
	defer span.End()

	rules, _, repository, err := s.open(tenant, false)
	if err != nil {
		return nil, err
	}

	key := s.Key(rules.Tenant(), id)

	entries, err := s.readHistory(ctx, repository, key)
	if err != nil || len(entries) > 0 {
		return entries, err
	}

	if _, err = repository.Get(ctx, key); err == nil {
		return entries, nil
	}

	if rules.FileOwned(id) && errors.Is(err, managedstore.ErrNotFound) {
		return nil, OwnedByFile()
	}

	return nil, s.storeProblem(err)
}

// readHistory reads and decodes the history of a record.
func (s *Service[R, T]) readHistory(ctx context.Context, repository managedstore.Repository, key managedstore.Key) ([]HistoryEntry[R], error) {
	versions, err := repository.History(ctx, key)
	if err != nil {
		return nil, s.storeProblem(err)
	}

	entries := make([]HistoryEntry[R], 0, len(versions))

	for _, version := range versions {
		var entry HistoryEntry[R]
		if json.Unmarshal(version.Value, &entry) != nil || !s.wellFormed(&entry) {
			continue
		}

		// The service writes no credential; one that was planted is not served.
		if !entry.IsDeletion() {
			settings := s.spec.Settings(entry.Resource)
			entry.Resource = &settings
		}

		entry.Revision = version.Revision
		entries = append(entries, entry)
	}

	return entries, nil
}

// Rollback stores the settings of an earlier version of a resource as its newest version. It is a replace
// with those settings, taken as a caller's input would be, so a version brings nothing only the service sets;
// what the kind does with a credential, Spec.Restore says. A deleted resource cannot be rolled back; it comes
// back as a new resource.
func (s *Service[R, T]) Rollback(ctx context.Context, write Write, revision int64) (Result[R], error) {
	return s.Run(ctx, OperationRollback, write, func(write Write, rules Rules[R, T], repository managedstore.Repository) (Result[R], error) {
		key := s.Key(rules.Tenant(), write.ID)

		// The history is read after the record: a resource created in between under the identifier changes the
		// revision the replace is bound to, so the replace never stores a version of an earlier resource.
		return s.ChangeRecord(ctx, rules, repository, write, func(stored *R) (R, string, error) {
			target, err := s.findVersion(ctx, repository, key, revision)
			if err != nil {
				var none R

				return none, "", err
			}

			return s.spec.Restore(target, stored)
		})
	})
}

// findVersion returns the settings of the version of a resource at a revision. Only a live resource is rolled
// back, so the history it reads holds no deletion.
func (s *Service[R, T]) findVersion(ctx context.Context, repository managedstore.Repository, key managedstore.Key, revision int64) (*R, error) {
	entries, err := s.readHistory(ctx, repository, key)
	if err != nil {
		return nil, err
	}

	for index := range entries {
		if entries[index].Revision == revision && !entries[index].IsDeletion() {
			return entries[index].Resource, nil
		}
	}

	return nil, Invalid(FieldError{
		Field: FieldRevision, Detail: fmt.Sprintf("names no version the history of the %s keeps", s.names.Item),
	})
}
