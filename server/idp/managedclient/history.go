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

package managedclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// SecretChange says what a write did to the secret of a client. The history keeps no digest, only this.
type SecretChange string

const (
	// SecretSet reports that the write gave the client a new secret.
	SecretSet SecretChange = "set"

	// SecretKept reports that the client kept the secret it held.
	SecretKept SecretChange = "kept"

	// SecretNone reports that the client holds no secret after the write.
	SecretNone SecretChange = "none"
)

const (
	// historySchemaVersion is the version of the form of a stored history entry.
	historySchemaVersion = 1

	operationRollback = "rollback"
	operationHistory  = "history"

	fieldRevision = "revision"
)

// HistoryEntry is one version in the history of a client: when and by whom it was written, by which operation,
// what the write did to the secret, and the settings it stored. The settings carry no digest; the entry of a
// deletion carries none at all. Revision is the store revision of the version, which a rollback names.
type HistoryEntry struct {
	Time      time.Time    `json:"time"`
	Resource  *Resource    `json:"resource,omitempty"`
	Actor     string       `json:"actor,omitempty"`
	Operation string       `json:"operation"`
	Secret    SecretChange `json:"secret,omitempty"`
	Revision  int64        `json:"-"`
	Schema    int          `json:"schema_version"`
}

// IsDeletion reports whether the entry records the deletion of the client.
func (e *HistoryEntry) IsDeletion() bool {
	return e.Resource == nil
}

// historyOperations are the operations a history entry may name.
var historyOperations = []string{
	operationCreate, operationUpdate, operationSecret, operationDelete, operationImport, operationRollback,
}

// wellFormed reports whether an entry has the form the service writes: the known schema, a time, a known
// operation, and a secret marker exactly when it holds settings. A deletion comes from a delete or from an
// import that pruned the client; a delete holds no settings. Whoever can write the store past the service can
// plant entries; one of another form is no version.
func (e *HistoryEntry) wellFormed() bool {
	if e.Schema != historySchemaVersion || e.Time.IsZero() || !slices.Contains(historyOperations, e.Operation) {
		return false
	}

	if e.IsDeletion() {
		return e.Secret == "" && (e.Operation == operationDelete || e.Operation == operationImport)
	}

	return e.Operation != operationDelete && slices.Contains([]SecretChange{SecretSet, SecretKept, SecretNone}, e.Secret)
}

// preparedWrite is what a write puts into the store: the record and the option with its history entry.
type preparedWrite struct {
	history managedstore.WriteOption
	value   []byte
}

// prepare encodes the record a write stores and the history entry it adds, with settings nil for a deletion,
// and holds both against the bound of the store. A dry run prepares its write too, so that it refuses what
// the write would.
func (s *Service) prepare(
	key managedstore.Key, write Write, record, settings *Resource, previousDigest string, fresh bool,
) (preparedWrite, error) {
	value, err := record.encode()
	if err != nil {
		return preparedWrite{}, err
	}

	history, err := s.historyOption(write, settings, previousDigest, fresh)
	if err != nil {
		return preparedWrite{}, err
	}

	options := managedstore.ResolveWriteOptions([]managedstore.WriteOption{history})
	if err = managedstore.CheckWrite(key, value, options, true); err != nil {
		return preparedWrite{}, storeProblem(err)
	}

	return preparedWrite{history: history, value: value}, nil
}

// prepareRemoval prepares the tombstone a delete stores and the deletion it records.
func (s *Service) prepareRemoval(key managedstore.Key, write Write) (preparedWrite, error) {
	return s.prepare(key, write, tombstone(s.now()), nil, "", false)
}

// historyOption returns the option that records a write in the history of its client. previousDigest is the
// digest the client held before the write. A nil resource records a deletion. A fresh history drops the
// entries of an earlier client under the identifier.
func (s *Service) historyOption(write Write, resource *Resource, previousDigest string, fresh bool) (managedstore.WriteOption, error) {
	entry := HistoryEntry{
		Time: s.now().UTC().Truncate(time.Second), Actor: write.Actor, Operation: write.operation, Schema: historySchemaVersion,
	}

	if resource != nil {
		settings := resource.clone()
		settings.ClientSecretDigest = ""
		entry.Resource = &settings
		entry.Secret = secretChange(resource.ClientSecretDigest, previousDigest)
	}

	value, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode managed client history: %w", err)
	}

	if fresh {
		return managedstore.WithNewHistory(value), nil
	}

	return managedstore.WithHistory(value), nil
}

// secretChange names what a write did to the secret of a client, from the digest it stores and the one the
// client held before.
func secretChange(digest, previous string) SecretChange {
	switch {
	case digest == "":
		return SecretNone
	case sameDigest(digest, previous):
		return SecretKept
	}

	return SecretSet
}

// sameDigest reports whether two digests are one: the hexadecimal digits may be written in either case.
func sameDigest(a, b string) bool {
	return strings.EqualFold(a, b)
}

// History returns the versions the store keeps of a client, oldest first. A deleted client keeps its history
// until its identifier is free again. An entry in a form this version does not read is left out.
func (s *Service) History(ctx context.Context, tenant, clientID string) ([]HistoryEntry, error) {
	ctx, span := s.tracer.Start(ctx, "managedclient."+operationHistory)
	defer span.End()

	rules, _, repository, err := s.open(tenant, false)
	if err != nil {
		return nil, err
	}

	entries, err := readHistory(ctx, repository, Key(rules.tenant, clientID))
	if err != nil || len(entries) > 0 {
		return entries, err
	}

	if _, err = repository.Get(ctx, Key(rules.tenant, clientID)); err == nil {
		return entries, nil
	}

	if _, owned := rules.FileClient(clientID); owned && errors.Is(err, managedstore.ErrNotFound) {
		return nil, &Problem{Kind: ProblemOwned, Owner: config.OIDCClientSourceFile}
	}

	return nil, storeProblem(err)
}

// readHistory reads and decodes the history of a record.
func readHistory(ctx context.Context, repository managedstore.Repository, key managedstore.Key) ([]HistoryEntry, error) {
	versions, err := repository.History(ctx, key)
	if err != nil {
		return nil, storeProblem(err)
	}

	entries := make([]HistoryEntry, 0, len(versions))

	for _, version := range versions {
		var entry HistoryEntry
		if json.Unmarshal(version.Value, &entry) != nil || !entry.wellFormed() {
			continue
		}

		// The service writes no digest; one that was planted is not served.
		if !entry.IsDeletion() {
			entry.Resource.ClientSecretDigest = ""
		}

		entry.Revision = version.Revision
		entries = append(entries, entry)
	}

	return entries, nil
}

// Rollback stores the settings of an earlier version of a client as its newest version. It is a replace with
// those settings, taken as a caller's input would be, so a version brings nothing only the service sets: the client keeps its secret and its creation time, a version without a secret drops the
// secret, and a version that needs one while the client holds none gets a generated one, returned once. A
// deleted client cannot be rolled back; it comes back as a new client.
func (s *Service) Rollback(ctx context.Context, write Write, revision int64) (Result, error) {
	return s.run(ctx, operationRollback, write, func(write Write, rules *Rules, repository managedstore.Repository) (Result, error) {
		key := Key(rules.tenant, write.ClientID)

		// The history is read after the record: a client created in between under the identifier changes the
		// revision the replace is bound to, so the replace never stores a version of an earlier client.
		return s.change(ctx, rules, repository, write, func(stored *Resource) (Resource, string, error) {
			target, err := findVersion(ctx, repository, key, revision)
			if err != nil {
				return Resource{}, "", err
			}

			requirePKCE := target.RequirePKCE

			return replacement(Input{RequirePKCE: &requirePKCE, Resource: *target}.resource(), "")(stored)
		})
	})
}

// findVersion returns the settings of the version of a client at a revision. Only a live client is rolled
// back, so the history it reads holds no deletion.
func findVersion(ctx context.Context, repository managedstore.Repository, key managedstore.Key, revision int64) (*Resource, error) {
	entries, err := readHistory(ctx, repository, key)
	if err != nil {
		return nil, err
	}

	for index := range entries {
		if entries[index].Revision == revision && !entries[index].IsDeletion() {
			return entries[index].Resource, nil
		}
	}

	return nil, invalid(FieldError{Field: fieldRevision, Detail: "names no version the history of the client keeps"})
}
