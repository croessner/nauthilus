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
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

const (
	secretClientID = "app-secret"
	publicClientID = "app-public"
	keyedClientID  = "app-keyed"
)

// entriesOf returns the entries a document carries for exported clients.
func entriesOf(clients []managedclient.ExportedClient) []managedclient.ImportEntry {
	entries := make([]managedclient.ImportEntry, 0, len(clients))

	for index := range clients {
		requirePKCE := clients[index].Resource.RequirePKCE

		entries = append(entries, managedclient.ImportEntry{
			ClientID:     clients[index].ID,
			SecretDigest: clients[index].Resource.ClientSecretDigest,
			Input:        managedclient.Input{RequirePKCE: &requirePKCE, Resource: clients[index].Resource},
		})
	}

	return entries
}

// importInto runs an import of the default tenant.
func importInto(t *testing.T, service *managedclient.Service, entries []managedclient.ImportEntry, prune, dryRun bool) (managedclient.ImportReport, error) {
	t.Helper()

	return service.Import(context.Background(), managedclient.ImportOptions{
		Tenant: config.DefaultTenantName, Actor: "operator", Prune: prune, DryRun: dryRun,
	}, managedclient.ImportDocument{Clients: entries})
}

// TestImportReplacesAClientWhoseDigestDiffers imports a client again with the digest of another secret. Only
// the digest differs, and that is a change: the client is replaced and signs in with the new secret alone.
func TestImportReplacesAClientWhoseDigestDiffers(t *testing.T) {
	f := newFixture(t, testConfig())
	first, second := strings.Repeat("first-secret-", 4), strings.Repeat("second-secret-", 4)

	for _, step := range []struct {
		secret  string
		outcome managedclient.ImportOutcome
	}{{first, managedclient.ImportCreated}, {second, managedclient.ImportReplaced}} {
		entry := managedclient.ImportEntry{
			ClientID: testClientID, SecretDigest: string(config.NewOIDCClientSecretDigest(step.secret)), Input: managedclienttest.Confidential(),
		}

		report, err := importInto(t, f.service, []managedclient.ImportEntry{entry}, false, false)
		if err != nil || !report.Complete || report.Entries[0].Outcome != step.outcome {
			t.Fatalf("import = %+v, %v; want %s", report, err, step.outcome)
		}
	}

	client, err := f.resolve(t, testClientID)
	if err != nil || !client.ClientSecretDigest.Matches(second) || client.ClientSecretDigest.Matches(first) {
		t.Fatalf("the client after the second import = %+v, %v; want it to sign in with the second secret alone", client, err)
	}
}

// outcomes returns the outcome of every client of a report by identifier.
func outcomes(report managedclient.ImportReport) map[string]managedclient.ImportOutcome {
	byClient := make(map[string]managedclient.ImportOutcome, len(report.Entries))
	for _, client := range report.Entries {
		byClient[client.ID] = client.Outcome
	}

	return byClient
}

// expectOutcomes checks the outcome a report names for each of the given clients.
func expectOutcomes(t *testing.T, report managedclient.ImportReport, want map[string]managedclient.ImportOutcome) {
	t.Helper()

	got := outcomes(report)
	for clientID, outcome := range want {
		if got[clientID] != outcome {
			t.Errorf("%s = %q, want %q", clientID, got[clientID], outcome)
		}
	}
}

// expectBlocked checks that a client of a report failed because a deleted client still holds its identifier.
func expectBlocked(t *testing.T, imported managedclient.ImportedClient, clientID string) {
	t.Helper()

	if imported.ID != clientID || imported.Outcome != managedclient.ImportFailed {
		t.Fatalf("the blocked client = %+v, want %s failed", imported, clientID)
	}

	if imported.Problem == nil || imported.Problem.Kind != managedclient.ProblemDeleted {
		t.Fatalf("the reason of the blocked client = %+v, want a deleted client", imported.Problem)
	}
}

// exported returns the export of the default tenant.
func (f *fixture) exported(t *testing.T) []managedclient.ExportedClient {
	t.Helper()
	f.store.Await(t)

	clients, err := f.service.Export(config.DefaultTenantName, "operator")
	if err != nil {
		t.Fatalf("export: %v", err)
	}

	return clients
}

// newTransferFixture starts managed clients with one client of each kind of credential and returns the secret
// that was generated for the first.
func newTransferFixture(t *testing.T) (*fixture, string) {
	t.Helper()

	f := newFixture(t, testConfig())
	created := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, secretClientID, managedclienttest.Confidential())

	public := managedclienttest.Confidential()
	public.Resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, publicClientID, public)

	keyed := managedclienttest.Keyed(clientKeys().rsa)
	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, keyedClientID, keyed)

	return f, created.Generated
}

// TestExportAndImportMoveClientsToAnotherStore exports the clients of one store and imports them into an
// empty one: every client is there again with its settings, the secret of before still authenticates, and the
// clients count as created now.
func TestExportAndImportMoveClientsToAnotherStore(t *testing.T) {
	source, generated := newTransferFixture(t)
	clients := source.exported(t)

	if len(clients) != 3 || clients[1].ID != publicClientID || clients[2].Resource.ClientSecretDigest == "" {
		t.Fatalf("export = %+v, want three clients in the order of their identifiers, with digests", clients)
	}

	target := newFixture(t, testConfig())
	target.clock.Advance(time.Hour)

	report, err := importInto(t, target.service, entriesOf(clients), false, false)
	if err != nil || !report.Complete || report.Count(managedclient.ImportCreated) != 3 || report.StoreRevision == 0 {
		t.Fatalf("import = %+v, %v", report, err)
	}

	expectMovedClients(t, target, clients, generated)

	if again := target.exported(t); len(again) != 3 || again[2].Resource.ClientSecretDigest != clients[2].Resource.ClientSecretDigest {
		t.Fatalf("the export of the target differs: %+v", again)
	}
}

// expectMovedClients checks the clients an import created from an export: the secret of before authenticates,
// the key is the exported one, and the creation time is the time of the import.
func expectMovedClients(t *testing.T, target *fixture, clients []managedclient.ExportedClient, secret string) {
	t.Helper()

	client, err := target.resolve(t, secretClientID)
	if err != nil || !client.ClientSecretDigest.Matches(secret) || !client.ManagedSince.Equal(target.clock.Now()) {
		t.Fatalf("the imported client = %+v, %v", client, err)
	}

	keyed, err := target.resolve(t, keyedClientID)
	if err != nil || keyed.ClientPublicKey != clients[0].Resource.ClientPublicKey || keyed.HasClientSecret() {
		t.Fatalf("the imported key based client = %+v, %v", keyed, err)
	}
}

// TestImportChangesOnlyWhatDiffers runs the same document twice and then with one client changed: the second
// run writes nothing, and the changed client keeps its creation time, so that what was issued to it stays
// valid.
func TestImportChangesOnlyWhatDiffers(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := entriesOf(f.exported(t))
	before := f.store.Memory.Revision()

	report, err := importInto(t, f.service, entries, true, false)
	if err != nil || !report.Complete || report.Count(managedclient.ImportUnchanged) != 3 || f.store.Memory.Revision() != before {
		t.Fatalf("an import of the stored state = %+v, %v; store revision %d, was %d", report, err, f.store.Memory.Revision(), before)
	}

	created := f.clock.Now()
	f.clock.Advance(time.Hour)

	entries[2].Input.Resource.Name = "Renamed"
	entries[2].SecretDigest = string(config.NewOIDCClientSecretDigest(strings.Repeat("n", managedclient.MinimumSecretLength)))

	report, err = importInto(t, f.service, entries, false, false)
	if err != nil || outcomes(report)[secretClientID] != managedclient.ImportReplaced || report.Count(managedclient.ImportUnchanged) != 2 {
		t.Fatalf("an import with one changed client = %+v, %v", report, err)
	}

	client, err := f.resolve(t, secretClientID)
	if err != nil || client.Name != "Renamed" || !client.ManagedSince.Equal(created) {
		t.Fatalf("the replaced client = %+v, %v", client, err)
	}

	if !client.ClientSecretDigest.Matches(strings.Repeat("n", managedclient.MinimumSecretLength)) {
		t.Fatal("the digest of the document did not replace the stored one")
	}
}

// TestImportPrunesOnlyWhenAsked pins that a client the document does not name stays unless pruning is on, and
// is deleted like any other client when it is.
func TestImportPrunesOnlyWhenAsked(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := entriesOf(f.exported(t))[:2]

	report, err := importInto(t, f.service, entries, false, false)
	if err != nil || len(report.Entries) != 2 {
		t.Fatalf("an import without pruning = %+v, %v", report, err)
	}

	if _, err = f.resolve(t, secretClientID); err != nil {
		t.Fatalf("a client the document does not name was removed without pruning: %v", err)
	}

	report, err = importInto(t, f.service, entries, true, false)
	if err != nil || !report.Complete || outcomes(report)[secretClientID] != managedclient.ImportDeleted {
		t.Fatalf("an import with pruning = %+v, %v", report, err)
	}

	if _, err = f.resolve(t, secretClientID); err == nil {
		t.Fatal("pruning left the client in place")
	}

	dry := write(secretClientID)
	dry.DryRun = true

	if _, err = f.service.Create(context.Background(), dry, managedclienttest.Confidential()); problemKind(t, err) != managedclient.ProblemDeleted {
		t.Fatalf("a pruned client left no tombstone: %v", err)
	}
}

// brokenDocument is one document an import refuses, with the field its problem names.
type brokenDocument struct {
	change func(entries []managedclient.ImportEntry) []managedclient.ImportEntry
	name   string
	field  string
}

var brokenDocuments = []brokenDocument{
	{name: "identifier listed twice", field: "identity.oidc.clients[3].client_id", change: func(entries []managedclient.ImportEntry) []managedclient.ImportEntry {
		return append(entries, entries[0])
	}},
	{name: "client of the file", field: "identity.oidc.clients[0].client_id", change: func(entries []managedclient.ImportEntry) []managedclient.ImportEntry {
		entries[0].ClientID = "portal"

		return entries
	}},
	{name: "secret instead of its digest", field: "identity.oidc.clients[2].client_secret", change: func(entries []managedclient.ImportEntry) []managedclient.ImportEntry {
		entries[2].Input.ClientSecret = strings.Repeat("s", managedclient.MinimumSecretLength)

		return entries
	}},
	{name: "empty secret named beside the digest", field: "identity.oidc.clients[2].client_secret", change: func(entries []managedclient.ImportEntry) []managedclient.ImportEntry {
		entries[2].CarriesSecret = true

		return entries
	}},
	{name: "secret client without a digest", field: "identity.oidc.clients[2].client_secret_digest", change: func(entries []managedclient.ImportEntry) []managedclient.ImportEntry {
		entries[2].SecretDigest = ""

		return entries
	}},
	{name: "digest that is none", field: "identity.oidc.clients[2].client_secret_digest", change: func(entries []managedclient.ImportEntry) []managedclient.ImportEntry {
		entries[2].SecretDigest = "sha256:1234"

		return entries
	}},
	{name: "public client with a digest", field: "identity.oidc.clients[1].client_secret_digest", change: func(entries []managedclient.ImportEntry) []managedclient.ImportEntry {
		entries[1].SecretDigest = entries[2].SecretDigest

		return entries
	}},
	{name: "redirect outside the bounds", field: "identity.oidc.clients[1].redirect_uris[0]", change: func(entries []managedclient.ImportEntry) []managedclient.ImportEntry {
		entries[1].Input.Resource.RedirectURIs = []string{"https://elsewhere.example.test/callback"}

		return entries
	}},
	{name: "grant the provider does not serve", field: "identity.oidc.clients[0].grant_types[1]", change: func(entries []managedclient.ImportEntry) []managedclient.ImportEntry {
		entries[0].Input.Resource.GrantTypes = []string{"authorization_code", "password"}

		return entries
	}},
}

// TestImportRefusesABrokenDocumentAsAWhole imports documents with one broken entry each into an empty store.
// The problem names the entry by its place, and no client of the document is stored, the valid ones included.
func TestImportRefusesABrokenDocumentAsAWhole(t *testing.T) {
	source, _ := newTransferFixture(t)
	clients := source.exported(t)

	for _, document := range brokenDocuments {
		t.Run(document.name, func(t *testing.T) {
			target := newFixture(t, testConfig())
			before := target.store.Memory.Revision()

			_, err := importInto(t, target.service, document.change(entriesOf(clients)), true, false)
			if problemKind(t, err) != managedclient.ProblemInvalid {
				t.Fatalf("import = %v, want a refusal", err)
			}

			var failed *managedclient.Problem

			if !errors.As(err, &failed) || len(failed.Fields) != 1 || failed.Fields[0].Field != document.field {
				t.Fatalf("fields = %+v, want one finding for %s", failed.Fields, document.field)
			}

			if target.store.Memory.Revision() != before {
				t.Fatal("a refused document wrote to the store")
			}
		})
	}
}

// TestImportRefusesWhatTheReaderOfTheDocumentFound hands an import a finding of the reader beside a client
// that breaks a rule: the document is refused with both, the finding of the reader first.
func TestImportRefusesWhatTheReaderOfTheDocumentFound(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := entriesOf(f.exported(t))
	entries[0].Input.Resource.RedirectURIs = []string{"file:///etc/passwd"}
	before := f.store.Memory.Revision()

	_, err := f.service.Import(context.Background(), managedclient.ImportOptions{Tenant: config.DefaultTenantName, Actor: "operator"},
		managedclient.ImportDocument{Clients: entries, Findings: []managedclient.FieldError{{Field: "somewhere", Detail: "is wrong"}}})

	var failed *managedclient.Problem
	if !errors.As(err, &failed) || failed.Kind != managedclient.ProblemInvalid || len(failed.Fields) != 2 {
		t.Fatalf("import = %v, want a refused document with two findings", err)
	}

	if failed.Fields[0].Field != "somewhere" || failed.Fields[1].Field != managedclient.ImportField(0, "redirect_uris[0]") {
		t.Fatalf("findings = %+v", failed.Fields)
	}

	if f.store.Memory.Revision() != before {
		t.Fatal("a refused document wrote to the store")
	}
}

// TestImportFindingsRepeatNoValue breaks every rule in every entry of a large document: the problem lists a
// bounded number of findings and repeats nothing a client holds.
func TestImportFindingsRepeatNoValue(t *testing.T) {
	const marker = "MARKER-9f3a"

	f := newFixture(t, testConfig())
	entry := managedclient.ImportEntry{ClientID: marker + "/x", SecretDigest: marker, Input: managedclient.Input{
		ClientSecret: marker,
		Resource: managedclient.Resource{
			Name: marker + "\x00", RedirectURIs: []string{"ftp://" + marker}, Scopes: []string{marker},
			GrantTypes: []string{marker}, TokenEndpointAuthMethod: "client_secret_post", ClientPublicKey: marker,
		},
	}}

	entries := make([]managedclient.ImportEntry, 40)
	for index := range entries {
		entries[index] = entry
	}

	_, err := importInto(t, f.service, entries, false, false)

	var failed *managedclient.Problem
	if !errors.As(err, &failed) || len(failed.Fields) != 101 {
		t.Fatalf("import = %v, want a problem with a bounded list of findings", err)
	}

	if strings.Contains(failed.Error(), marker) {
		t.Fatalf("the problem repeats a value: %s", failed.Error())
	}

	for _, finding := range failed.Fields {
		if strings.Contains(finding.Error(), marker) {
			t.Errorf("a finding repeats a value of the document: %s", finding.Error())
		}
	}

	_, err = importInto(t, f.service, make([]managedclient.ImportEntry, managedclient.MaxImportClients+1), false, false)

	// One finding for the list as a whole: a document above the bound is not looked into.
	failed = nil
	if !errors.As(err, &failed) || len(failed.Fields) != 1 || failed.Fields[0].Field != managedclient.ImportClientsField {
		t.Fatalf("a document above the bound: %v", err)
	}
}

// TestImportReportsWhatItCouldNotDo imports a document over a store in which one identifier is still blocked
// by a deleted client: that client fails with the reason, the others are stored, and the same import
// completes once the grace period is over.
func TestImportReportsWhatItCouldNotDo(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := entriesOf(f.exported(t))

	if _, err := f.service.Delete(context.Background(), write(publicClientID)); err != nil {
		t.Fatal(err)
	}

	entries[0].Input.Resource.Name = "Renamed"

	report, err := importInto(t, f.service, entries, false, false)
	if err != nil || report.Complete || report.Count(managedclient.ImportFailed) != 1 {
		t.Fatalf("import = %+v, %v", report, err)
	}

	expectBlocked(t, report.Entries[1], publicClientID)
	expectOutcomes(t, report, map[string]managedclient.ImportOutcome{
		keyedClientID: managedclient.ImportReplaced, secretClientID: managedclient.ImportUnchanged,
	})

	f.clock.Advance(time.Hour)

	report, err = importInto(t, f.service, entries, false, false)
	if err != nil || !report.Complete || outcomes(report)[publicClientID] != managedclient.ImportCreated {
		t.Fatalf("the import after the grace period = %+v, %v", report, err)
	}
}

// expectedImportMetrics is what the counter of writes holds after the imports of TestImportCountsHowItEnded:
// an import counts once by how it ended, and each client it wrote or failed to write counts like a write of
// its own.
const expectedImportMetrics = `
# HELP managed_oidc_client_writes_total Writes of managed OIDC clients through the management API by operation and outcome.
# TYPE managed_oidc_client_writes_total counter
managed_oidc_client_writes_total{operation="create",outcome="applied"} 4
managed_oidc_client_writes_total{operation="create",outcome="deleted"} 1
managed_oidc_client_writes_total{operation="delete",outcome="applied"} 1
managed_oidc_client_writes_total{operation="import",outcome="applied"} 1
managed_oidc_client_writes_total{operation="import",outcome="dry_run"} 2
managed_oidc_client_writes_total{operation="import",outcome="incomplete"} 1
managed_oidc_client_writes_total{operation="import",outcome="invalid"} 1
`

// TestImportCountsHowItEnded runs two dry runs, an import that leaves a client failed, one that completes and
// a refused document, and reads the counter: an alert on incomplete imports depends on that outcome, so a dry
// run that would leave a client failed counts as a dry run and nothing else.
func TestImportCountsHowItEnded(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := entriesOf(f.exported(t))

	if _, err := importInto(t, f.service, entries, false, true); err != nil {
		t.Fatal(err)
	}

	if _, err := f.service.Delete(context.Background(), write(publicClientID)); err != nil {
		t.Fatal(err)
	}

	if report, err := importInto(t, f.service, entries, false, true); err != nil || report.Complete {
		t.Fatalf("the dry run over a deleted client = %+v, %v", report, err)
	}

	if report, err := importInto(t, f.service, entries, false, false); err != nil || report.Complete {
		t.Fatalf("the import over a deleted client = %+v, %v", report, err)
	}

	f.clock.Advance(time.Hour)

	if report, err := importInto(t, f.service, entries, false, false); err != nil || !report.Complete {
		t.Fatalf("the import after the grace period = %+v, %v", report, err)
	}

	if _, err := importInto(t, f.service, append(entries, entries[0]), false, false); problemKind(t, err) != managedclient.ProblemInvalid {
		t.Fatalf("a document that names a client twice: %v", err)
	}

	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(f.service.Collector())

	err := testutil.GatherAndCompare(registry, strings.NewReader(expectedImportMetrics), "managed_oidc_client_writes_total")
	if err != nil {
		t.Fatal(err)
	}
}

// failingStore is the store of a fixture whose repository stops answering after a number of writes; without
// a repository it has none at all, like an instance that has not reached the store yet.
type failingStore struct {
	*managedclienttest.Store

	repository *failingRepository
}

// Repository returns the repository that fails.
func (s *failingStore) Repository() managedstore.Repository {
	if s.repository == nil {
		return nil
	}

	return s.repository
}

// failingRepository lets a number of creates through and then makes the store go away.
type failingRepository struct {
	*managedstore.MemoryRepository

	creates int
}

// Create stores a record until the creates are used up; then the store stops answering.
func (r *failingRepository) Create(
	ctx context.Context, key managedstore.Key, value []byte, options ...managedstore.WriteOption,
) (managedstore.Record, error) {
	if r.creates == 0 {
		r.SetUnavailable(true)
	}

	r.creates--

	return r.MemoryRepository.Create(ctx, key, value, options...)
}

// TestImportStopsWhenTheStoreStopsAnswering lets the store go away after the first write of an import: the
// report names the client that was written, the one that failed and the one the import did not get to.
func TestImportStopsWhenTheStoreStopsAnswering(t *testing.T) {
	source, _ := newTransferFixture(t)
	entries := entriesOf(source.exported(t))

	target := newFixture(t, testConfig())
	store := &failingStore{Store: target.store, repository: &failingRepository{MemoryRepository: target.store.Memory, creates: 1}}

	var logged bytes.Buffer

	service := managedclient.NewService(managedclient.NewRuleSet(testConfig()), store, slog.New(slog.NewJSONHandler(&logged, nil)))

	report, err := importInto(t, service, entries, true, false)
	if err != nil || report.Complete || len(report.Entries) != 3 {
		t.Fatalf("import = %+v, %v", report, err)
	}

	// The report names the outage; what the store said is in the log, once, beside the line of the import.
	requireAuditLog(t, logged.String(), nil, []string{
		`"msg":"The managed resource store did not answer during an import; the import stops"`,
		`"msg":"Managed OIDC client import"`, `"outcome":"incomplete"`, `"dry_run":false`,
	})

	if strings.Count(logged.String(), "did not answer during an import") != 1 {
		t.Fatalf("the outage is logged more than once:\n%s", logged.String())
	}

	want := []managedclient.ImportOutcome{managedclient.ImportCreated, managedclient.ImportFailed, managedclient.ImportSkipped}
	for index, client := range report.Entries {
		if client.Outcome != want[index] {
			t.Errorf("client %d = %s, want %s", index, client.Outcome, want[index])
		}
	}

	if failed := report.Entries[1].Problem; failed == nil || failed.Kind != managedclient.ProblemUnavailable {
		t.Fatalf("the failed client carries %+v", failed)
	}
}

// TestImportWithoutAStoreReportsWhatItLeft runs an import on an instance that has no store to write to: it
// still answers with a report, in which a client the copy holds as the document names it is unchanged and
// every other one is skipped.
func TestImportWithoutAStoreReportsWhatItLeft(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := entriesOf(f.exported(t))
	entries[0].Input.Resource.Name = "Renamed"

	var logged bytes.Buffer

	service := managedclient.NewService(
		managedclient.NewRuleSet(testConfig()), &failingStore{Store: f.store}, slog.New(slog.NewJSONHandler(&logged, nil)),
	)

	report, err := importInto(t, service, entries, false, false)
	if err != nil || report.Complete || !report.Unavailable || report.OutOfTime || report.StoreRevision != 0 {
		t.Fatalf("import = %+v, %v", report, err)
	}

	expectOutcomes(t, report, map[string]managedclient.ImportOutcome{
		keyedClientID: managedclient.ImportSkipped, publicClientID: managedclient.ImportUnchanged,
		secretClientID: managedclient.ImportUnchanged,
	})

	// A store that was never there said nothing, so the line says that there is none.
	if strings.Contains(logged.String(), "did not answer") || strings.Count(logged.String(), "has no managed resource store") != 1 {
		t.Fatalf("an instance without a store logs an outage:\n%s", logged.String())
	}

	expectNoStoreNeeded(t, service, entriesOf(f.exported(t)), entries)
}

// expectNoStoreNeeded runs what an instance without a store can still do: an import of a document that needs no
// write, in which nothing is missing and nothing is reported as such, and a dry run of one that needs a write,
// which reads the copy alone and says what a real run would do.
func expectNoStoreNeeded(t *testing.T, service *managedclient.Service, current, changed []managedclient.ImportEntry) {
	t.Helper()

	report, err := importInto(t, service, current, true, false)
	if err != nil || !report.Complete || report.Unavailable || report.Count(managedclient.ImportUnchanged) != 3 {
		t.Fatalf("an import that needs no write = %+v, %v", report, err)
	}

	report, err = importInto(t, service, changed, true, true)
	if err != nil || !report.Complete || report.Unavailable || outcomes(report)[keyedClientID] != managedclient.ImportReplaced {
		t.Fatalf("a dry run without a store = %+v, %v", report, err)
	}
}

// blindStore is the store of a fixture whose copy shows nothing, as on an instance that lags behind.
type blindStore struct {
	*managedclienttest.Store
}

// Index returns no copy.
func (s *blindStore) Index() *managedstore.Index {
	return nil
}

// TestImportAsksTheStoreWhatTheCopyDoesNotShow imports the stored state on an instance whose copy is empty:
// the store decides, so nothing is written and nothing is reported as created.
func TestImportAsksTheStoreWhatTheCopyDoesNotShow(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := entriesOf(f.exported(t))
	before := f.store.Memory.Revision()

	service := managedclient.NewService(managedclient.NewRuleSet(testConfig()), &blindStore{Store: f.store}, slog.New(slog.DiscardHandler))

	report, err := importInto(t, service, entries, false, false)
	if err != nil || !report.Complete || report.Count(managedclient.ImportUnchanged) != 3 || f.store.Memory.Revision() != before {
		t.Fatalf("import = %+v, %v; store revision %d, was %d", report, err, f.store.Memory.Revision(), before)
	}
}

// TestImportStopsWhenItsTimeIsUsedUp gives an import no time at all and then all it needs: the first run
// skips every client it would have to write and says why, the second completes, and a client that is stored
// already costs no time.
func TestImportStopsWhenItsTimeIsUsedUp(t *testing.T) {
	source, _ := newTransferFixture(t)
	entries := entriesOf(source.exported(t))

	target := newFixture(t, testConfig())
	managedclienttest.Create(t, target.service, target.store, config.DefaultTenantName, "app-surplus", managedclienttest.Confidential())

	if _, err := importInto(t, target.service, entries[:1], false, false); err != nil {
		t.Fatal(err)
	}

	target.store.Await(t)

	hurried := managedclient.NewService(
		managedclient.NewRuleSet(testConfig()), target.store, slog.New(slog.DiscardHandler), managedclient.WithImportBudget(0),
	)

	report, err := importInto(t, hurried, entries, true, false)
	if err != nil || report.Complete || !report.OutOfTime || report.StoreRevision != 0 {
		t.Fatalf("an import without time = %+v, %v", report, err)
	}

	expectOutcomes(t, report, map[string]managedclient.ImportOutcome{
		keyedClientID: managedclient.ImportUnchanged, publicClientID: managedclient.ImportSkipped,
		secretClientID: managedclient.ImportSkipped, "app-surplus": managedclient.ImportSkipped,
	})

	report, err = importInto(t, target.service, entries, true, false)
	if err != nil || !report.Complete || report.OutOfTime || report.Count(managedclient.ImportCreated) != 2 || report.Count(managedclient.ImportDeleted) != 1 {
		t.Fatalf("the repeated import = %+v, %v", report, err)
	}
}

// TestImportDryRunWritesNothing checks a document against a store that needs a create, a replace and a delete:
// the report names them, and the store stays as it was.
func TestImportDryRunWritesNothing(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := entriesOf(f.exported(t))[:2]
	entries[0].Input.Resource.Name = "Renamed"
	entries = append(entries, entries[1])
	entries[2].ClientID = "app-new"

	before := f.store.Memory.Revision()

	report, err := importInto(t, f.service, entries, true, true)
	if err != nil || !report.Complete || report.StoreRevision != 0 || f.store.Memory.Revision() != before {
		t.Fatalf("dry run = %+v, %v; store revision %d, was %d", report, err, f.store.Memory.Revision(), before)
	}

	expectOutcomes(t, report, map[string]managedclient.ImportOutcome{
		keyedClientID: managedclient.ImportReplaced, publicClientID: managedclient.ImportUnchanged,
		"app-new": managedclient.ImportCreated, secretClientID: managedclient.ImportDeleted,
	})
}

// TestImportDryRunReadsTheCopyAlone checks a document while the store is away: the dry run answers from the
// copy of the instance, and it names the identifier a deleted client still holds until the grace period ends.
func TestImportDryRunReadsTheCopyAlone(t *testing.T) {
	f, _ := newTransferFixture(t)
	entries := entriesOf(f.exported(t))

	if _, err := f.service.Delete(context.Background(), write(publicClientID)); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)
	f.store.Memory.SetUnavailable(true)

	report, err := importInto(t, f.service, entries, true, true)
	if err != nil || report.Complete || report.OutOfTime || report.Count(managedclient.ImportUnchanged) != 2 {
		t.Fatalf("dry run during an outage = %+v, %v", report, err)
	}

	expectBlocked(t, report.Entries[1], publicClientID)

	if freeAt := report.Entries[1].Problem.FreeAt; !freeAt.Equal(f.clock.Now().Add(15 * time.Minute)) {
		t.Fatalf("the identifier of the deleted client is free at %s, want the end of the grace period", freeAt)
	}

	f.clock.Advance(time.Hour)

	report, err = importInto(t, f.service, entries, true, true)
	if err != nil || !report.Complete || outcomes(report)[publicClientID] != managedclient.ImportCreated {
		t.Fatalf("dry run after the grace period = %+v, %v", report, err)
	}
}

// TestExportLeavesOutWhatIsNoManagedClient pins what an export holds: no deleted client, no client of the
// file, and nothing for a tenant without managed clients.
func TestExportLeavesOutWhatIsNoManagedClient(t *testing.T) {
	f, _ := newTransferFixture(t)

	if _, err := f.service.Delete(context.Background(), write(publicClientID)); err != nil {
		t.Fatal(err)
	}

	clients := f.exported(t)
	if len(clients) != 2 || clients[0].ID != keyedClientID || clients[1].ID != secretClientID {
		t.Fatalf("export = %+v, want the two live managed clients", clients)
	}

	if _, err := f.service.Export("no-such-tenant", "operator"); problemKind(t, err) != managedclient.ProblemDisabled {
		t.Fatalf("export of a tenant without managed clients: %v", err)
	}

	if _, err := importInto(t, newFixture(t, &config.FileSettings{}).service, nil, true, false); problemKind(t, err) != managedclient.ProblemDisabled {
		t.Fatalf("import without managed clients: %v", err)
	}
}
