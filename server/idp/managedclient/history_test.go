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

package managedclient_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// historyStep is what a test expects of one entry in the history of a client.
type historyStep struct {
	actor     string
	operation string
	secret    managedclient.SecretChange
	name      string
	revision  int64
}

// history reads the history of a client of the default tenant or fails the test.
func (f *fixture) history(t *testing.T, clientID string) []managedclient.HistoryEntry {
	t.Helper()

	entries, err := f.service.History(context.Background(), config.DefaultTenantName, clientID)
	if err != nil {
		t.Fatalf("History(%s) error = %v", clientID, err)
	}

	return entries
}

// expectSteps compares a history with the steps a test expects, oldest first. An entry names who wrote it and
// when, and never carries a digest. managedclienttest.Create writes as "test", the writes of the tests as
// "operator".
func expectSteps(t *testing.T, entries []managedclient.HistoryEntry, want []historyStep) {
	t.Helper()

	if len(entries) != len(want) {
		t.Fatalf("history = %d entries, want %d: %+v", len(entries), len(want), entries)
	}

	for index, step := range want {
		expectStep(t, index, &entries[index], step)
	}
}

// expectStep compares one history entry with the step a test expects. A step without a name is a deletion.
func expectStep(t *testing.T, index int, entry *managedclient.HistoryEntry, step historyStep) {
	t.Helper()

	got := historyStep{actor: entry.Actor, operation: entry.Operation, secret: entry.Credential, revision: entry.Revision}
	if !entry.IsDeletion() {
		got.name = entry.Resource.Name
	}

	if got != step || entry.Time.IsZero() {
		t.Fatalf("history[%d] = %+v at %s, want %+v", index, got, entry.Time, step)
	}

	if !entry.IsDeletion() && (got.name == "" || entry.Resource.ClientSecretDigest != "") {
		t.Fatalf("history[%d] carries a digest or settings without a name", index)
	}
}

// renamed returns the input of the confidential test client under another name.
func renamed(name string) managedclient.Input {
	input := managedclienttest.Confidential()
	input.Resource.Name = name

	return input
}

// TestHistoryFollowsTheWritesOfAClient pins that every write of a client adds a version to its history, with
// the operation, the actor and what it did to the secret, and that the store keeps no digest in it.
func TestHistoryFollowsTheWritesOfAClient(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	created := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	replaced, err := f.service.Replace(ctx, write(testClientID), renamed("Renamed"))
	if err != nil {
		t.Fatal(err)
	}

	secret, err := f.service.SetSecret(ctx, write(testClientID), "")
	if err != nil {
		t.Fatal(err)
	}

	deleted, err := f.service.Delete(ctx, write(testClientID))
	if err != nil {
		t.Fatal(err)
	}

	expectSteps(t, f.history(t, testClientID), []historyStep{
		{actor: "test", operation: "create", secret: managedclient.SecretSet, name: "Example application", revision: created.StoreRevision},
		{actor: "operator", operation: "replace", secret: managedclient.SecretKept, name: "Renamed", revision: replaced.StoreRevision},
		{actor: "operator", operation: "secret", secret: managedclient.SecretSet, name: "Renamed", revision: secret.StoreRevision},
		{actor: "operator", operation: "delete", revision: deleted.StoreRevision},
	})

	versions, err := f.store.Memory.History(ctx, managedclient.Key(config.DefaultTenantName, testClientID))
	if err != nil || len(versions) != 4 {
		t.Fatalf("stored history = %d versions, %v", len(versions), err)
	}

	for _, version := range versions {
		if bytes.Contains(version.Value, []byte("digest")) || bytes.Contains(version.Value, []byte("sha256")) {
			t.Fatalf("a stored history entry carries a digest: %s", version.Value)
		}
	}
}

// TestHistoryEndsWithTheIdentifier pins that a deleted client keeps its history while its identifier is
// blocked, and that a new client starts a history of its own: after the sweep removed the tombstone with the
// history, and when the create takes the place of a tombstone the sweep has not reached yet.
func TestHistoryEndsWithTheIdentifier(t *testing.T) {
	for name, swept := range map[string]bool{"after the sweep": true, "in place of the tombstone": false} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, testConfig())
			ctx := context.Background()

			managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

			if _, err := f.service.Delete(ctx, write(testClientID)); err != nil {
				t.Fatal(err)
			}

			if entries := f.history(t, testClientID); len(entries) != 2 || !entries[1].IsDeletion() {
				t.Fatalf("history of a deleted client = %+v", entries)
			}

			f.clock.Advance(16 * time.Minute)
			f.store.Await(t)

			if swept {
				expectSwept(t, f)
			}

			again := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

			expectSteps(t, f.history(t, testClientID), []historyStep{
				{actor: "test", operation: "create", secret: managedclient.SecretSet, name: "Example application", revision: again.StoreRevision},
			})
		})
	}
}

// expectSwept runs the sweep over the tombstone of testClientID and checks that its history went with it.
func expectSwept(t *testing.T, f *fixture) {
	t.Helper()

	ctx := context.Background()

	if removed := f.service.Sweep(ctx); removed != 1 {
		t.Fatalf("Sweep() = %d, want the tombstone removed", removed)
	}

	if _, err := f.service.History(ctx, config.DefaultTenantName, testClientID); problemKind(t, err) != managedclient.ProblemNotFound {
		t.Fatalf("history of a swept client: %v", err)
	}
}

// TestHistoryReadsOnlyWhatTheServiceWrote pins how a history read and a rollback treat entries written past the
// service: an entry of another form is left out, and a planted deletion of a live client is no version.
func TestHistoryReadsOnlyWhatTheServiceWrote(t *testing.T) {
	f := newFixture(t, testConfig())
	key := managedclient.Key(config.DefaultTenantName, testClientID)

	created := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	f.store.Memory.PutOutOfBand(managedstore.HistoryLocation(key, 1000), []byte(`{"schema_version":2,"operation":"replace"}`))
	f.store.Memory.PutOutOfBand(managedstore.HistoryLocation(key, 1001), []byte(`not json`))
	planted := f.store.Memory.PutOutOfBand(managedstore.HistoryLocation(key, 1002),
		[]byte(`{"schema_version":1,"operation":"delete","time":"2026-12-15T12:00:00Z"}`))

	expectSteps(t, f.history(t, testClientID), []historyStep{
		{actor: "test", operation: "create", secret: managedclient.SecretSet, name: "Example application", revision: created.StoreRevision},
		{operation: "delete", revision: planted},
	})

	expectRollbackField(t, f, write(testClientID), planted)
}

// TestHistoryHoldsPlantedEntriesToItsForm pins what a read and a rollback make of schema-1 entries written past
// the service: an entry with an unknown operation, a secret marker of a deletion or no time is left out, a digest
// is never served, and a version that carries a deletion time or a digest is restored as live settings without
// them.
func TestHistoryHoldsPlantedEntriesToItsForm(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()
	key := managedclient.Key(config.DefaultTenantName, testClientID)

	created := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	for revision, entry := range map[int64]string{
		1000: `{"schema_version":1,"operation":"erase","time":"2026-12-15T12:00:00Z"}`,
		1001: `{"schema_version":1,"operation":"delete","secret":"set","time":"2026-12-15T12:00:00Z"}`,
		1002: `{"schema_version":1,"operation":"replace","secret":"kept","resource":{"name":"No time"}}`,
		1003: `{"schema_version":1,"operation":"replace","secret":"lost","time":"2026-12-15T12:00:00Z","resource":{"name":"Odd"}}`,
		1005: `{"schema_version":1,"operation":"delete","secret":"kept","time":"2026-12-15T12:00:00Z","resource":{"name":"Deleted"}}`,
		1006: `{"schema_version":1,"operation":"create","time":"2026-12-15T12:00:00Z"}`,
		1007: `{"schema_version":1,"operation":"erase","secret":"kept","time":"2026-12-15T12:00:00Z","resource":{"name":"Erased"}}`,
	} {
		f.store.Memory.PutOutOfBand(managedstore.HistoryLocation(key, revision), []byte(entry))
	}

	planted := plantedVersion(t, created)
	revision := f.store.Memory.PutOutOfBand(managedstore.HistoryLocation(key, 1004), planted)

	history := f.history(t, testClientID)
	if len(history) != 2 || history[1].Revision != revision || history[1].Resource.ClientSecretDigest != "" {
		t.Fatalf("history with planted entries = %+v", history)
	}

	result, err := f.service.Rollback(ctx, write(testClientID), revision)
	if err != nil || result.View.Resource.Name != "Planted" || !result.View.HasCredential {
		t.Fatalf("Rollback(planted) = %+v, %v", result, err)
	}

	client, err := f.resolve(t, testClientID)
	if err != nil || client.Name != "Planted" || !client.ClientSecretDigest.Matches(created.Generated) {
		t.Fatalf("the client after a rollback to a planted version = %+v, %v; want it live with its own secret", client, err)
	}
}

// plantedVersion returns a schema-1 entry whose settings carry a deletion time and a digest of another secret.
func plantedVersion(t *testing.T, created managedclient.Result) []byte {
	t.Helper()

	resource := created.View.Resource
	resource.Name = "Planted"
	resource.DeletedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	resource.ClientSecretDigest = "sha256:" + strings.Repeat("ab", 32)

	value, err := json.Marshal(map[string]any{
		"schema_version": 1, "operation": "replace", "secret": "set", "time": "2026-12-15T12:00:00Z", "resource": resource,
	})
	if err != nil {
		t.Fatal(err)
	}

	return value
}

// TestHistoryOfAClientNoStoreHolds pins the answers for identifiers without a managed record: one the file
// holds, one nobody holds, and one that is no identifier.
func TestHistoryOfAClientNoStoreHolds(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	for clientID, want := range map[string]managedclient.ProblemKind{
		"portal":     managedclient.ProblemOwned,
		"absent":     managedclient.ProblemNotFound,
		"with/slash": managedclient.ProblemNotFound,
	} {
		if _, err := f.service.History(ctx, config.DefaultTenantName, clientID); problemKind(t, err) != want {
			t.Fatalf("History(%s) = %v, want %q", clientID, err, want)
		}
	}

	if _, err := f.service.History(ctx, otherTenant, testClientID); problemKind(t, err) != managedclient.ProblemDisabled {
		t.Fatalf("History of a tenant without managed clients: %v", err)
	}
}

// TestImportWritesTheHistory pins that the clients an import writes name the import in their history.
func TestImportWritesTheHistory(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := slices.DeleteFunc(entriesOf(f.exported(t)), func(entry managedclient.ImportEntry) bool {
		return entry.ClientID == publicClientID
	})

	for index := range entries {
		if entries[index].ClientID == secretClientID {
			// The same digest in upper-case digits keeps the secret.
			digest := entries[index].SecretDigest
			entries[index].SecretDigest = digest[:strings.Index(digest, ":")+1] + strings.ToUpper(digest[strings.Index(digest, ":")+1:])
			entries[index].Input.Resource.Name = "Imported"
		}
	}

	// An entry records its time in whole seconds, so that its size does not follow the clock.
	f.clock.Advance(123 * time.Nanosecond)

	report, err := importInto(t, f.service, entries, true, false)
	if err != nil || outcomes(report)[secretClientID] != managedclient.ImportReplaced || outcomes(report)[publicClientID] != managedclient.ImportDeleted {
		t.Fatalf("import = %+v, %v", report, err)
	}

	history := f.history(t, secretClientID)
	last := history[len(history)-1]

	if last.Operation != "import" || last.Credential != managedclient.SecretKept || last.Resource.Name != "Imported" || last.Time.Nanosecond() != 0 {
		t.Fatalf("the newest entry after an import = %+v", last)
	}

	// The client the import pruned ends with a deletion that names the import.
	pruned := f.history(t, publicClientID)
	if last = pruned[len(pruned)-1]; last.Operation != "import" || !last.IsDeletion() {
		t.Fatalf("the newest entry of the pruned client = %+v", last)
	}
}

// TestRollbackRestoresTheSettingsOfAVersion pins that a rollback stores the settings of an earlier version as
// a new one and keeps the secret and the creation time of the client.
func TestRollbackRestoresTheSettingsOfAVersion(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	created := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())
	since := f.clock.Now()

	f.clock.Advance(time.Hour)

	changed := renamed("Renamed")
	changed.Resource.Scopes = []string{"openid"}

	if _, err := f.service.Replace(ctx, write(testClientID), changed); err != nil {
		t.Fatal(err)
	}

	result, err := f.service.Rollback(ctx, write(testClientID), created.StoreRevision)
	if err != nil || result.Generated != "" || result.View.Resource.Name != "Example application" {
		t.Fatalf("Rollback() = %+v, %v", result, err)
	}

	client, err := f.resolve(t, testClientID)
	if err != nil || len(client.Scopes) != 2 || !client.ManagedSince.Equal(since) || !client.ClientSecretDigest.Matches(created.Generated) {
		t.Fatalf("the client after the rollback = %+v, %v", client, err)
	}

	history := f.history(t, testClientID)
	if last := history[len(history)-1]; last.Operation != "rollback" || last.Credential != managedclient.SecretKept || last.Revision != result.StoreRevision {
		t.Fatalf("the newest entry after a rollback = %+v", last)
	}
}

// TestRollbackSettlesTheSecretLikeAReplace pins that a rollback to a version without a secret drops the
// secret, and that one back to a version with a secret gives the client a generated one, returned once.
func TestRollbackSettlesTheSecretLikeAReplace(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	created := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	public := managedclienttest.Confidential()
	public.Resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone

	replaced, err := f.service.Replace(ctx, write(testClientID), public)
	if err != nil || replaced.View.HasCredential {
		t.Fatalf("Replace(public) = %+v, %v", replaced, err)
	}

	result, err := f.service.Rollback(ctx, write(testClientID), created.StoreRevision)
	if err != nil || len(result.Generated) != 64 || !result.View.HasCredential || result.Generated == created.Generated {
		t.Fatalf("Rollback(confidential) = %+v, %v", result, err)
	}

	back, err := f.service.Rollback(ctx, write(testClientID), replaced.StoreRevision)
	if err != nil || back.View.HasCredential || back.Generated != "" {
		t.Fatalf("Rollback(public) = %+v, %v", back, err)
	}

	history := f.history(t, testClientID)
	expectSecrets := []managedclient.SecretChange{
		managedclient.SecretSet, managedclient.SecretNone, managedclient.SecretSet, managedclient.SecretNone,
	}

	for index, want := range expectSecrets {
		if history[index].Credential != want {
			t.Fatalf("history[%d].Secret = %q, want %q", index, history[index].Credential, want)
		}
	}
}

// TestRollbackRefusals pins what a rollback refuses: a revision the history does not keep, a stale revision of
// the record, a client of the file and a deleted client, also back to its own deletion. A checked rollback
// stores nothing.
func TestRollbackRefusals(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	created := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	replaced, err := f.service.Replace(ctx, write(testClientID), renamed("Renamed"))
	if err != nil {
		t.Fatal(err)
	}

	expectRollbackField(t, f, write(testClientID), created.StoreRevision+1000)

	dry := write(testClientID)
	dry.DryRun = true
	before := f.store.Memory.Revision()

	if result, err := f.service.Rollback(ctx, dry, created.StoreRevision); err != nil || result.View.Resource.Name != "Example application" ||
		f.store.Memory.Revision() != before {
		t.Fatalf("a checked rollback = %+v, %v, store revision %d, was %d", result, err, f.store.Memory.Revision(), before)
	}

	stale := write(testClientID)
	stale.Revision = created.StoreRevision

	if _, err = f.service.Rollback(ctx, stale, created.StoreRevision); problemKind(t, err) != managedclient.ProblemStale {
		t.Fatalf("a rollback at a stale revision: %v", err)
	}

	if _, err = f.service.Rollback(ctx, write("portal"), 1); problemKind(t, err) != managedclient.ProblemOwned {
		t.Fatalf("a rollback of a client of the file: %v", err)
	}

	deleted, err := f.service.Delete(ctx, write(testClientID))
	if err != nil {
		t.Fatal(err)
	}

	for _, revision := range []int64{replaced.StoreRevision, deleted.StoreRevision} {
		if _, err = f.service.Rollback(ctx, write(testClientID), revision); problemKind(t, err) != managedclient.ProblemNotFound {
			t.Fatalf("a rollback of a deleted client to %d: %v", revision, err)
		}
	}
}

// expectRollbackField checks that a rollback to a revision is refused for the revision it names.
func expectRollbackField(t *testing.T, f *fixture, write managedclient.Write, revision int64) {
	t.Helper()

	_, err := f.service.Rollback(context.Background(), write, revision)
	if problemKind(t, err) != managedclient.ProblemInvalid {
		t.Fatalf("Rollback(%d) = %v, want a refusal", revision, err)
	}

	if failed := err.(*managedclient.Problem); failed.Fields[0].Field != "revision" {
		t.Fatalf("Rollback(%d) names %+v, want the revision", revision, failed.Fields)
	}
}

// TestADryRunHoldsTheWriteToTheBoundOfTheStore covers a client within the rules whose record and history entry
// together exceed what the store takes: query strings are not bound by the redirect patterns, and the encoder
// writes every ampersand as six bytes. A dry run of a create, of a replace and of an import refuses it as the
// write does.
func TestADryRunHoldsTheWriteToTheBoundOfTheStore(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()
	large := oversizedInput()

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	dry := write("app-large")
	dry.DryRun = true

	_, created := f.service.Create(ctx, dry, large)

	replace := write(testClientID)
	replace.DryRun = true

	_, replaced := f.service.Replace(ctx, replace, large)

	for name, err := range map[string]error{"create": created, "replace": replaced} {
		var found *managedclient.Problem
		if !errors.As(err, &found) || found.Kind != managedclient.ProblemInvalid || found.Fields[0].Field != "redirect_uris" {
			t.Errorf("dry run of a %s of an oversized client = %v, want invalid redirect_uris", name, err)
		}
	}

	requirePKCE := true

	report, err := f.service.Import(ctx, managedclient.ImportOptions{Tenant: config.DefaultTenantName, Actor: "operator", DryRun: true},
		managedclient.ImportDocument{Clients: []managedclient.ImportEntry{{ClientID: "app-large", SecretDigest: "sha256:" + strings.Repeat("ab", 32), Input: managedclient.Input{
			RequirePKCE: &requirePKCE, Resource: large.Resource,
		}}}})
	if err != nil || len(report.Entries) != 1 || report.Entries[0].Outcome != managedclient.ImportFailed {
		t.Fatalf("dry run of an import of an oversized client = %+v, %v", report, err)
	}
}

// oversizedInput returns the settings of a confidential client whose redirect URIs carry long query strings.
func oversizedInput() managedclient.Input {
	input := managedclienttest.Confidential()
	input.Resource.RedirectURIs = nil

	for index := range 32 {
		prefix := fmt.Sprintf("https://app.example.test/callback?n=%02d", index)
		input.Resource.RedirectURIs = append(input.Resource.RedirectURIs, prefix+strings.Repeat("&", 2000-len(prefix)))
	}

	input.Resource.PostLogoutRedirectURIs = input.Resource.RedirectURIs

	return input
}

// TestADryRunOfADeletionHoldsItsEntryToTheBound covers a deletion whose history entry the store cannot take,
// here for an actor the store cannot hold: a dry run of a delete and the preview of an import that prunes the
// client refuse it as the write does.
func TestADryRunOfADeletionHoldsItsEntryToTheBound(t *testing.T) {
	f, _ := newTransferFixture(t)
	ctx := context.Background()
	actor := strings.Repeat("a", managedstore.MaxValueBytes)

	dry := write(publicClientID)
	dry.DryRun, dry.Actor = true, actor

	_, err := f.service.Delete(ctx, dry)

	var found *managedclient.Problem
	if !errors.As(err, &found) || found.Kind != managedclient.ProblemInvalid {
		t.Errorf("dry run of a delete with an oversized entry = %v, want invalid", err)
	}

	// A tombstone records its time in whole seconds, as the history does, so its size does not follow the clock.
	f.clock.Advance(123 * time.Nanosecond)

	if _, err = f.service.Delete(ctx, write(secretClientID)); err != nil {
		t.Fatal(err)
	}

	_, err = f.service.Create(ctx, write(secretClientID), managedclienttest.Confidential())
	if !errors.As(err, &found) || found.Kind != managedclient.ProblemDeleted || found.FreeAt.Nanosecond() != 0 {
		t.Errorf("create in place of the deleted client = %v, want deleted, free at a whole second", err)
	}

	entries := slices.DeleteFunc(entriesOf(f.exported(t)), func(entry managedclient.ImportEntry) bool {
		return entry.ClientID == publicClientID
	})

	report, err := f.service.Import(ctx, managedclient.ImportOptions{Tenant: config.DefaultTenantName, Actor: actor, Prune: true, DryRun: true},
		managedclient.ImportDocument{Clients: entries})
	if err != nil || outcomes(report)[publicClientID] != managedclient.ImportFailed {
		t.Fatalf("dry run of an import that prunes with an oversized entry = %+v, %v", outcomes(report), err)
	}
}

// TestAReplaceWithoutAMethodWidensAPinnedClientUntilARollback pins what a write without an authentication method
// does to a client created with client_secret_basic, as clients created before the rule were: a replace that names
// none lets the client sign in over Basic or the form, and a rollback to the earlier version pins it again.
func TestAReplaceWithoutAMethodWidensAPinnedClientUntilARollback(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	pinned := managedclienttest.Confidential()
	pinned.Resource.TokenEndpointAuthMethod = config.AuthorityClientSecretBasicAuth
	created := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, pinned)

	if _, err := f.service.Replace(ctx, write(testClientID), managedclienttest.Confidential()); err != nil {
		t.Fatal(err)
	}

	if client, err := f.resolve(t, testClientID); err != nil || client.TokenEndpointAuthMethod != "" {
		t.Fatalf("a replace without a method kept the method: %v", err)
	}

	if _, err := f.service.Rollback(ctx, write(testClientID), created.StoreRevision); err != nil {
		t.Fatal(err)
	}

	client, err := f.resolve(t, testClientID)
	if err != nil || client.TokenEndpointAuthMethod != config.AuthorityClientSecretBasicAuth || !client.ClientSecretDigest.Matches(created.Generated) {
		t.Fatalf("the rollback did not pin the method again: %v", err)
	}
}
