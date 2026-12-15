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
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// MaxImportClients bounds the clients of one document.
	MaxImportClients = 10000

	// defaultImportBudget is how long one import starts writes. The write under way when it ends may take
	// the request timeout of the store, and the copy is then given a moment to follow. With the default
	// request timeout all of that stays below the time a client usually waits for an answer, so that a
	// large import ends with a report instead of a broken connection.
	defaultImportBudget = 5 * time.Second

	// maxImportFindings bounds the broken rules one refused document reports.
	maxImportFindings = 100

	// ImportClientsField is where a document lists its clients, in the syntax of the configuration file.
	ImportClientsField = "identity.oidc.clients"

	operationExport = "export"
	operationImport = "import"

	// outcomeIncomplete is the outcome of an import that left clients failed or skipped.
	outcomeIncomplete = "incomplete"
)

// errUnchanged ends a change that would store what is stored already.
var errUnchanged = errors.New("managed client is unchanged")

// ImportBoundFinding is the finding of a document that lists more clients than MaxImportClients.
func ImportBoundFinding() FieldError {
	return FieldError{Field: ImportClientsField, Detail: fmt.Sprintf("must list at most %d clients", MaxImportClients)}
}

// ImportField names a field of one client of a document by its place, as the problem of a refused document
// does.
func ImportField(index int, field string) string {
	return fmt.Sprintf("%s[%d].%s", ImportClientsField, index, field)
}

// ImportOutcome says what an import did with one client.
type ImportOutcome string

const (
	// ImportCreated reports a client the document names and the store did not hold.
	ImportCreated ImportOutcome = "created"

	// ImportReplaced reports a client whose settings or digest differed from the document.
	ImportReplaced ImportOutcome = "replaced"

	// ImportUnchanged reports a client that is stored as the document names it.
	ImportUnchanged ImportOutcome = "unchanged"

	// ImportDeleted reports a client the document does not name, removed by pruning.
	ImportDeleted ImportOutcome = "deleted"

	// ImportFailed reports a client the import could not bring to the state of the document.
	ImportFailed ImportOutcome = "failed"

	// ImportSkipped reports a client the import did not get to, because the store stopped answering.
	ImportSkipped ImportOutcome = "skipped"
)

// ExportedClient is a managed client as an export carries it. Unlike a View its resource holds the digest of
// the secret, so that an import stores the same client again.
type ExportedClient struct {
	ClientID string
	Resource Resource
}

// ImportEntry is one client of a document: its identifier, its settings and the digest of its secret. A
// document never carries a secret itself: CarriesSecret marks an entry that names one with any value, also an
// empty one, and an entry with a secret in Input is refused the same way.
type ImportEntry struct {
	ClientID      string
	SecretDigest  string
	Input         Input
	CarriesSecret bool
}

// resource returns the resource the entry asks for, with the defaults of a create and the digest of the entry.
func (e *ImportEntry) resource() Resource {
	resource := e.Input.resource()
	resource.ClientSecretDigest = e.SecretDigest

	return resource
}

// ImportDocument is what an import works from: the clients of a document in its order, and what its reader
// found wrong with the document before any rule was applied, such as a list that is missing. A document with
// such a finding is refused, and counted, like one that breaks a rule.
type ImportDocument struct {
	Clients  []ImportEntry
	Findings []FieldError
}

// ImportOptions names the tenant and the caller of an import and how it runs: with Prune it deletes the
// managed clients the document does not name, with DryRun it only reports what it would do. A dry run holds
// the document against the copy of this instance and does not ask the store, so it takes no time to speak of
// and works while the store is away.
type ImportOptions struct {
	Tenant string
	Actor  string
	Prune  bool
	DryRun bool
}

// ImportedClient is what an import did with one client. Problem says why when the outcome is ImportFailed.
type ImportedClient struct {
	Problem  *Problem
	ClientID string
	Outcome  ImportOutcome
	Revision int64
}

// ImportReport is the outcome of an import: every client in the order of the document, then the pruned ones.
// Complete is false when a client failed or was skipped; running the import again then finishes the work,
// because every step only moves a client towards the document. OutOfTime says that clients were skipped
// because the import used up its time, and Unavailable that the store did not answer.
type ImportReport struct {
	Clients       []ImportedClient
	StoreRevision int64
	Complete      bool
	OutOfTime     bool
	Unavailable   bool
}

// Count returns how many clients of the report ended with an outcome.
func (r *ImportReport) Count(outcome ImportOutcome) int {
	count := 0

	for index := range r.Clients {
		if r.Clients[index].Outcome == outcome {
			count++
		}
	}

	return count
}

// Export returns every managed client of a tenant with the digest of its secret, in the order of the
// identifiers, as the copy of this instance holds them. Deleted clients and clients of the file are no part of
// it. The digests are what a client secret is checked against, so the caller is named in an audit line.
func (s *Service) Export(tenant, actor string) ([]ExportedClient, error) {
	_, source, err := s.scope(tenant)
	if err != nil {
		return nil, err
	}

	var clients []ExportedClient

	source.each(func(clientID string, _ int64, entry *Entry) {
		if !entry.IsTombstone() {
			clients = append(clients, ExportedClient{ClientID: clientID, Resource: entry.Resource.clone()})
		}
	})

	_ = level.Notice(s.logger).Log(
		definitions.LogKeyMsg, "Managed OIDC client export",
		"operation", operationExport,
		definitions.LogKeyTenant, tenant,
		"kind", KindPath,
		"actor", actor,
		"clients", len(clients),
		"revision", s.AppliedRevision(),
	)

	return clients, nil
}

// Import brings the managed clients of a tenant to the state a document names: it creates the clients the
// store does not hold, replaces those that differ, leaves the others alone, and with Prune deletes the ones
// the document does not name. A document that breaks a rule anywhere is refused before anything is written.
// The writes are single changes, each with its audit line, and not one transaction: an import that stops half
// way reports how far it got, and running it again completes it.
func (s *Service) Import(ctx context.Context, options ImportOptions, document ImportDocument) (ImportReport, error) {
	ctx, span := s.tracer.Start(ctx, "managedclient."+operationImport)
	defer span.End()

	// Without a store the import still answers with a report: what is stored as the document names it is
	// known from the copy, and the first client that needs a write ends the run.
	rules, source, repository, err := s.open(options.Tenant, true)
	if err != nil {
		return ImportReport{}, err
	}

	entries := document.Clients

	desired, err := rules.importResources(document)
	if err != nil {
		s.recordImport(options, &ImportReport{}, err)

		return ImportReport{}, err
	}

	run := &importRun{
		service: s, rules: rules, source: source, repository: repository, options: options,
		deadline: s.now().Add(s.importBudget), report: ImportReport{Complete: true},
	}

	for index := range entries {
		run.reconcile(ctx, entries[index].ClientID, &desired[index])
	}

	if options.Prune {
		run.prune(ctx, entries)
	}

	s.recordImport(options, &run.report, run.err)

	if run.err != nil {
		return ImportReport{}, run.err
	}

	if run.report.StoreRevision > 0 {
		s.AwaitApplied(ctx, run.report.StoreRevision)
	}

	return run.report, nil
}

// recordImport writes the audit line of an import: who ran it and how it ended, in numbers. A refused
// document counts by the reason it was refused for. A dry run of a document that passed counts as a dry run
// whatever it found, because it left nothing half done.
func (s *Service) recordImport(options ImportOptions, report *ImportReport, err error) {
	outcome := writeOutcome(err, options.DryRun)
	if err == nil && !options.DryRun && !report.Complete {
		outcome = outcomeIncomplete
	}

	s.writes.WithLabelValues(operationImport, outcome).Inc()

	_ = level.Notice(s.logger).Log(
		definitions.LogKeyMsg, "Managed OIDC client import",
		"operation", operationImport,
		"outcome", outcome,
		definitions.LogKeyTenant, options.Tenant,
		"kind", KindPath,
		"actor", options.Actor,
		"prune", options.Prune,
		"dry_run", options.DryRun,
		"created", report.Count(ImportCreated),
		"replaced", report.Count(ImportReplaced),
		"unchanged", report.Count(ImportUnchanged),
		"deleted", report.Count(ImportDeleted),
		"failed", report.Count(ImportFailed),
		"skipped", report.Count(ImportSkipped),
		"revision", report.StoreRevision,
	)
}

// importResources returns the resources a document asks for, in its order, or the problem that lists the
// rules the document breaks. A field is named by its place in the document and never by a value.
func (r *Rules) importResources(document ImportDocument) ([]Resource, error) {
	entries := document.Clients
	if len(entries) > MaxImportClients {
		return nil, invalid(ImportBoundFinding())
	}

	found := findings(slices.Clone(document.Findings))

	resources := make([]Resource, len(entries))
	seen := make(map[string]bool, len(entries))

	for index := range entries {
		entry := &entries[index]
		resources[index] = entry.resource()

		for _, finding := range r.checkImported(entry, &resources[index], seen[entry.ClientID]) {
			found.add(ImportField(index, finding.Field), finding.Detail)
		}

		seen[entry.ClientID] = true
	}

	if len(found) > maxImportFindings {
		found = append(found[:maxImportFindings], FieldError{Field: ImportClientsField, Detail: "breaks more rules than are listed"})
	}

	if len(found) > 0 {
		return nil, invalid(found...)
	}

	return resources, nil
}

// checkImported applies the rules of a client and those of a document to one entry: an identifier is listed
// once, belongs to no client of the file, and comes with a digest instead of a secret.
func (r *Rules) checkImported(entry *ImportEntry, resource *Resource, repeated bool) []FieldError {
	var found findings

	if repeated {
		found.add(fieldClientID, "is listed more than once")
	}

	if _, owned := r.FileClient(entry.ClientID); owned {
		found.add(fieldClientID, "is a client of the configuration file")
	}

	if entry.CarriesSecret || entry.Input.ClientSecret != "" {
		found.add(fieldSecret, "a document carries the digest of a secret in "+fieldSecretDigest+", never the secret")
	}

	for _, finding := range r.Check(entry.ClientID, resource) {
		// What a client lacks or must not hold is its secret; in a document that is the digest.
		if finding.Field == fieldSecret {
			finding.Field = fieldSecretDigest
		}

		found = append(found, finding)
	}

	return found
}

// importRun is one import under way: the writes it makes and the report it fills.
type importRun struct {
	deadline   time.Time
	err        error
	service    *Service
	rules      *Rules
	source     *Source
	repository managedstore.Repository
	options    ImportOptions
	report     ImportReport
	stopped    bool
}

// skips reports whether the run writes no more, and enters the client as skipped when it does not: the
// instance has no store to write to, the store stopped answering, or the time of the run is used up. It is
// asked only for a client that needs a write, so a run that needs none never finds the store missing.
func (r *importRun) skips(clientID string) bool {
	switch {
	case r.stopped:
	case r.repository == nil:
		r.halt("This instance has no managed resource store to write to; the import stops", problem(ProblemUnavailable))
	case !r.service.now().Before(r.deadline):
		r.stopped, r.report.OutOfTime = true, true
	}

	if r.stopped {
		r.add(clientID, ImportSkipped, Result{}, nil)
	}

	return r.stopped
}

// isCurrent reports whether the copy of this instance holds a client as the document names it. Such a client
// needs no look at the store, which keeps a repeated import of a large document short.
func (r *importRun) isCurrent(clientID string, desired *Resource) bool {
	entry, _, found := r.source.lookup(clientID)

	return found && !entry.IsTombstone() && desired.describes(&entry.Resource)
}

// write returns the write of one client of the run. It names no revision: the document decides. The history
// of the client names the import as the operation.
func (r *importRun) write(clientID string) Write {
	return Write{
		Tenant: r.options.Tenant, ClientID: clientID, Actor: r.options.Actor, Revision: managedstore.AnyRevision,
		operation: operationImport,
	}
}

// preview enters what the run would do with a client that is not stored as the document names it, as the
// copy of this instance shows it: replace a live client, or create one, unless a deleted client still holds
// the identifier. It prepares the write as the run would make it, so that it also refuses a client the store
// cannot take.
func (r *importRun) preview(clientID string, desired *Resource) {
	entry, _, found := r.source.lookup(clientID)
	resource := desired.clone()
	write := r.write(clientID)
	key := Key(r.rules.tenant, clientID)

	if found && !entry.IsTombstone() {
		resource.CreatedAt = entry.Resource.CreatedAt
		_, err := r.service.prepare(key, write, &resource, &resource, entry.Resource.ClientSecretDigest, false)
		r.add(clientID, ImportReplaced, Result{}, err)

		return
	}

	resource.CreatedAt = r.service.now().UTC().Truncate(time.Second)

	_, err := r.service.prepare(key, write, &resource, &resource, "", true)
	if err == nil && found {
		err = r.service.checkGrace(r.rules, entry.Resource.DeletedAt)
	}

	r.add(clientID, ImportCreated, Result{}, err)
}

// reconcile brings one client to the state the document names. A stored client keeps its creation time, so
// that what was issued to it stays valid; a client the store does not hold is created now.
func (r *importRun) reconcile(ctx context.Context, clientID string, desired *Resource) {
	if r.isCurrent(clientID, desired) {
		r.add(clientID, ImportUnchanged, Result{}, nil)

		return
	}

	if r.options.DryRun {
		r.preview(clientID, desired)

		return
	}

	if r.skips(clientID) {
		return
	}

	write := r.write(clientID)
	operation, outcome := operationUpdate, ImportReplaced

	result, err := r.service.change(ctx, r.rules, r.repository, write, func(stored *Resource) (Resource, string, error) {
		resource := desired.clone()
		resource.CreatedAt = stored.CreatedAt

		if desired.describes(stored) {
			return resource, "", errUnchanged
		}

		return resource, "", nil
	})

	switch {
	case errors.Is(err, errUnchanged):
		r.add(clientID, ImportUnchanged, Result{}, nil)

		return
	case isProblem(err, ProblemNotFound):
		created := desired.clone()
		operation, outcome = operationCreate, ImportCreated
		result, err = r.service.createResource(ctx, r.rules, r.repository, write, &created)
	}

	r.finish(operation, outcome, write, result, err)
}

// prune deletes the managed clients the document does not name. A client that is gone already needs no line.
func (r *importRun) prune(ctx context.Context, entries []ImportEntry) {
	named := make(map[string]bool, len(entries))
	for index := range entries {
		named[entries[index].ClientID] = true
	}

	var surplus []string

	r.source.each(func(clientID string, _ int64, entry *Entry) {
		if !entry.IsTombstone() && !named[clientID] {
			surplus = append(surplus, clientID)
		}
	})

	for _, clientID := range surplus {
		if r.options.DryRun {
			_, err := r.service.prepareRemoval(Key(r.rules.tenant, clientID), r.write(clientID))
			r.add(clientID, ImportDeleted, Result{}, err)

			continue
		}

		if r.skips(clientID) {
			continue
		}

		write := r.write(clientID)

		result, err := r.service.remove(ctx, r.rules, r.repository, write)
		if !isProblem(err, ProblemNotFound) {
			r.finish(operationDelete, ImportDeleted, write, result, err)
		}
	}
}

// finish reports one write of the run and records it like a write of its own.
func (r *importRun) finish(operation string, outcome ImportOutcome, write Write, result Result, err error) {
	r.service.record(operation, write, result, err)
	r.add(write.ClientID, outcome, result, err)
}

// add enters one client into the report. A store that stops answering ends the run: every further write would
// wait for its timeout, so the clients left are reported as skipped. An error that is no problem of a client
// ends the run with that error.
func (r *importRun) add(clientID string, outcome ImportOutcome, result Result, err error) {
	imported := ImportedClient{ClientID: clientID, Outcome: outcome, Revision: result.StoreRevision}

	var failed *Problem

	switch {
	case errors.As(err, &failed):
		imported.Outcome, imported.Problem = ImportFailed, failed

		if failed.Kind == ProblemUnavailable {
			r.halt("The managed resource store did not answer during an import; the import stops", failed)
		}
	case err != nil:
		imported.Outcome = ImportFailed
		r.err, r.stopped = err, true
	}

	if imported.Outcome == ImportFailed || imported.Outcome == ImportSkipped {
		r.report.Complete = false
	}

	r.report.StoreRevision = max(r.report.StoreRevision, result.StoreRevision)
	r.report.Clients = append(r.report.Clients, imported)
}

// halt ends the run because no store takes its writes, and logs once why: the report of the import names
// that the store is unavailable and not the cause.
func (r *importRun) halt(message string, failed *Problem) {
	if r.stopped {
		return
	}

	r.stopped, r.report.Unavailable = true, true

	_ = level.Warn(r.service.logger).Log(
		definitions.LogKeyMsg, message,
		definitions.LogKeyTenant, r.options.Tenant,
		definitions.LogKeyError, failed.Error(),
	)
}

// isProblem reports whether an error is a problem of a kind.
func isProblem(err error, kind ProblemKind) bool {
	var failed *Problem

	return errors.As(err, &failed) && failed.Kind == kind
}

// describes reports whether a stored client is what the resource of a document asks for. The creation time is
// no part of a document, so it does not count.
func (r *Resource) describes(stored *Resource) bool {
	wanted := r.clone()
	wanted.CreatedAt = stored.CreatedAt

	if sameDigest(wanted.ClientSecretDigest, stored.ClientSecretDigest) {
		wanted.ClientSecretDigest = stored.ClientSecretDigest
	}

	mine, err := wanted.encode()
	if err != nil {
		return false
	}

	theirs, err := stored.encode()

	return err == nil && bytes.Equal(mine, theirs)
}
