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
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// MaxImportEntries bounds the resources of one document.
	MaxImportEntries = 10000

	// defaultImportBudget is how long one import starts writes. The write under way when it ends may take
	// the request timeout of the store, and the copy is then given a moment to follow. With the default
	// request timeout all of that stays below the time a client usually waits for an answer, so that a
	// large import ends with a report instead of a broken connection.
	defaultImportBudget = 5 * time.Second

	// maxImportFindings bounds the broken rules one refused document reports.
	maxImportFindings = 100

	// outcomeIncomplete is the outcome of an import that left resources failed or skipped.
	outcomeIncomplete = "incomplete"
)

// errUnchanged ends a change that would store what is stored already.
var errUnchanged = errors.New("managed resource is unchanged")

// ImportOutcome says what an import did with one resource.
type ImportOutcome string

const (
	// ImportCreated reports a resource the document names and the store did not hold.
	ImportCreated ImportOutcome = "created"

	// ImportReplaced reports a resource whose settings or credential differed from the document.
	ImportReplaced ImportOutcome = "replaced"

	// ImportUnchanged reports a resource that is stored as the document names it.
	ImportUnchanged ImportOutcome = "unchanged"

	// ImportDeleted reports a resource the document does not name, removed by pruning.
	ImportDeleted ImportOutcome = "deleted"

	// ImportFailed reports a resource the import could not bring to the state of the document.
	ImportFailed ImportOutcome = "failed"

	// ImportSkipped reports a resource the import did not get to, because the store stopped answering.
	ImportSkipped ImportOutcome = "skipped"
)

// BoundFinding is the finding of a document that lists more resources than MaxImportEntries.
func (n Names) BoundFinding() FieldError {
	return FieldError{Field: n.DocumentList, Detail: fmt.Sprintf("must list at most %d %s", MaxImportEntries, n.Items)}
}

// DocumentField names a field of one resource of a document by its place, as the problem of a refused document
// does. An empty field names the resource itself.
func (n Names) DocumentField(index int, field string) string {
	place := fmt.Sprintf("%s[%d]", n.DocumentList, index)
	if field == "" {
		return place
	}

	return place + "." + field
}

// Exported is a managed resource as an export carries it. Unlike a View its resource holds the credential, so
// that an import stores the same resource again.
type Exported[R any] struct {
	ID       string
	Resource R
}

// ImportEntry is one resource of a document: its identifier, the record it asks for with the defaults of a
// create, and what the kind found wrong with the entry itself, by field of the resource.
type ImportEntry[R any] struct {
	ID       string
	Resource R
	Findings []FieldError
}

// ImportDocument is what an import works from: the resources of a document in its order, and what its reader
// found wrong with the document before any rule was applied, such as a list that is missing. A document with
// such a finding is refused, and counted, like one that breaks a rule.
type ImportDocument[R any] struct {
	Entries  []ImportEntry[R]
	Findings []FieldError
}

// ImportOptions names the tenant and the caller of an import and how it runs: with Prune it deletes the
// managed resources the document does not name, with DryRun it only reports what it would do. A dry run holds
// the document against the copy of this instance and does not ask the store, so it takes no time to speak of
// and works while the store is away.
type ImportOptions struct {
	// Authority is what the caller may hand on to the resources the document writes; see Write.Authority.
	Authority Authority

	Tenant string
	Actor  string
	Prune  bool
	DryRun bool
}

// Imported is what an import did with one resource. Problem says why when the outcome is ImportFailed. Name is
// the name of the kind's spec, taken from the record the import worked on: for a pruned resource that is the
// record it found in the store, so the report names it even when it was created after the import began.
type Imported struct {
	Problem  *Problem
	ID       string
	Name     string
	Outcome  ImportOutcome
	Revision int64
}

// ImportReport is the outcome of an import: every resource in the order of the document, then the pruned ones.
// Complete is false when a resource failed or was skipped; running the import again then finishes the work,
// because every step only moves a resource towards the document. OutOfTime says that resources were skipped
// because the import used up its time, and Unavailable that the store did not answer.
type ImportReport struct {
	Entries       []Imported
	StoreRevision int64
	Complete      bool
	OutOfTime     bool
	Unavailable   bool
}

// Count returns how many resources of the report ended with an outcome.
func (r *ImportReport) Count(outcome ImportOutcome) int {
	count := 0

	for index := range r.Entries {
		if r.Entries[index].Outcome == outcome {
			count++
		}
	}

	return count
}

// Export returns every managed resource of a tenant with its credential, in the order of the identifiers, as
// the copy of this instance holds them. Deleted resources and resources of the file are no part of it. A
// credential is what a sign-in is checked against, so the caller is named in an audit line.
func (s *Service[R, T]) Export(tenant, actor string) ([]Exported[R], error) {
	_, source, err := s.scope(tenant)
	if err != nil {
		return nil, err
	}

	var exported []Exported[R]

	source.Each(func(id string, _ int64, entry *Entry[R, T]) {
		if !entry.IsTombstone() {
			exported = append(exported, Exported[R]{ID: id, Resource: s.spec.Clone(&entry.Resource)})
		}
	})

	_ = level.Notice(s.logger).Log(
		definitions.LogKeyMsg, "Managed "+s.names.Noun+" export",
		"operation", operationExport,
		definitions.LogKeyTenant, tenant,
		"kind", s.names.Kind,
		"actor", actor,
		s.names.CountField, len(exported),
		"revision", s.AppliedRevision(),
	)

	return exported, nil
}

// Import brings the managed resources of a tenant to the state a document names: it creates the resources the
// store does not hold, replaces those that differ, leaves the others alone, and with Prune deletes the ones the
// document does not name. A document that breaks a rule anywhere is refused before anything is written. The
// writes are single changes, each with its audit line, and not one transaction: an import that stops half way
// reports how far it got, and running it again completes it.
func (s *Service[R, T]) Import(ctx context.Context, options ImportOptions, document ImportDocument[R]) (ImportReport, error) {
	ctx, span := s.tracer.Start(ctx, s.names.Trace+"."+OperationImport)
	defer span.End()

	// Without a store the import still answers with a report: what is stored as the document names it is
	// known from the copy, and the first resource that needs a write ends the run.
	rules, source, repository, err := s.open(options.Tenant, true)
	if err != nil {
		return ImportReport{}, err
	}

	if err = s.RefuseOversized(options, len(document.Entries)); err != nil {
		return ImportReport{}, err
	}

	if err = s.checkDocument(rules, source, document, options.Authority); err != nil {
		s.recordImport(options, &ImportReport{}, err)

		return ImportReport{}, err
	}

	run := &importRun[R, T]{
		service: s, rules: rules, source: source, repository: repository, options: options,
		deadline: s.now().Add(s.importBudget), report: ImportReport{Complete: true}, names: map[string]string{},
		claims: newClaimPreview(s, rules, repository, source),
	}

	for index := range document.Entries {
		run.reconcile(ctx, document.Entries[index].ID, &document.Entries[index].Resource)
	}

	if options.Prune {
		run.prune(ctx, document.Entries)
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

// RefuseOversized returns the problem of a document that lists more resources than MaxImportEntries, and
// records the refusal like that of any other refused document. A kind asks it before it converts the entries of
// a large document.
func (s *Service[R, T]) RefuseOversized(options ImportOptions, count int) error {
	if count <= MaxImportEntries {
		return nil
	}

	// A tenant without the kind is refused as such, before anything is recorded.
	if _, _, err := s.scope(options.Tenant); err != nil {
		return err
	}

	err := Invalid(s.names.BoundFinding())
	s.recordImport(options, &ImportReport{}, err)

	return err
}

// recordImport writes the audit line of an import: who ran it and how it ended, in numbers. A refused document
// counts by the reason it was refused for. A dry run of a document that passed counts as a dry run whatever it
// found, because it left nothing half done.
func (s *Service[R, T]) recordImport(options ImportOptions, report *ImportReport, err error) {
	outcome := writeOutcome(err, options.DryRun)
	if err == nil && !options.DryRun && !report.Complete {
		outcome = outcomeIncomplete
	}

	s.writes.WithLabelValues(OperationImport, outcome).Inc()

	_ = level.Notice(s.logger).Log(
		definitions.LogKeyMsg, "Managed "+s.names.Noun+" import",
		"operation", OperationImport,
		"outcome", outcome,
		definitions.LogKeyTenant, options.Tenant,
		"kind", s.names.Kind,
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

// checkDocument returns the problem that lists the rules a document breaks, or nil. A field is named by its
// place in the document and never by a value. The successor rules are held against the copy of this instance;
// the write of each resource holds them against the record it replaces.
func (s *Service[R, T]) checkDocument(rules Rules[R, T], source *Source[R, T], document ImportDocument[R], authority Authority) error {
	entries := document.Entries
	found := documentFindings{found: Findings(slices.Clone(document.Findings)), list: s.names.DocumentList}
	seen := make(map[string]bool, len(entries))

	for index := 0; index < len(entries) && !found.full(); index++ {
		entry := &entries[index]

		for _, finding := range s.checkImported(rules, source, entry, seen[entry.ID]) {
			found.add(s.names.DocumentField(index, finding.Field), finding.Detail)
		}

		seen[entry.ID] = true
	}

	if listed := found.listed(); len(listed) > 0 {
		return Invalid(listed...)
	}

	return s.checkDocumentAuthority(rules, source, document.Entries, authority)
}

// checkDocumentAuthority returns the problem that lists the resources a document would hand rights the caller
// does not hold, or nil. A resource the copy of this instance already holds as the document names it is not
// written, so it needs no authority; the write of each resource holds the authority against the record it
// replaces as well.
func (s *Service[R, T]) checkDocumentAuthority(rules Rules[R, T], source *Source[R, T], entries []ImportEntry[R], authority Authority) error {
	found := documentFindings{list: s.names.DocumentList}

	for index := 0; index < len(entries) && !found.full(); index++ {
		entry := &entries[index]

		if stored, _, live := source.lookup(entry.ID); live && !stored.IsTombstone() && s.spec.Describes(&entry.Resource, &stored.Resource) {
			continue
		}

		for _, finding := range authorityFindings(rules, authority, &entry.Resource) {
			found.add(s.names.DocumentField(index, s.spec.DocumentField(finding.Field)), finding.Detail)
		}
	}

	if listed := found.listed(); len(listed) > 0 {
		return Forbidden(listed...)
	}

	return nil
}

// documentFindings collects the findings of a document up to the limit of one problem. It takes one finding past
// the limit: that one is enough to refuse the document and to say that more rules are broken, so a large broken
// document is not checked to its end.
type documentFindings struct {
	list  string
	found Findings
}

// full reports whether the findings passed the limit.
func (d *documentFindings) full() bool {
	return len(d.found) > maxImportFindings
}

// add takes a finding while the limit is not passed.
func (d *documentFindings) add(field, detail string) {
	if !d.full() {
		d.found.Add(field, detail)
	}
}

// listed returns the findings a problem lists: those within the limit and, past it, a note on the list.
func (d *documentFindings) listed() []FieldError {
	if !d.full() {
		return d.found
	}

	return append(d.found[:maxImportFindings:maxImportFindings], FieldError{Field: d.list, Detail: "breaks more rules than are listed"})
}

// checkImported applies the rules of a resource and those of a document to one entry: an identifier is listed
// once and belongs to no resource of the file, the kind found nothing wrong with the entry, and the record
// keeps the rules of its tenant and may follow the live record the copy holds under its identifier.
func (s *Service[R, T]) checkImported(rules Rules[R, T], source *Source[R, T], entry *ImportEntry[R], repeated bool) []FieldError {
	var found Findings

	if repeated {
		found.Add(s.names.IDField, "is listed more than once")
	}

	if rules.FileOwned(entry.ID) {
		found.Add(s.names.IDField, fmt.Sprintf("is a %s of the configuration file", s.names.Item))
	}

	found = append(found, entry.Findings...)

	findings := writeFindings(rules, entry.ID, &entry.Resource)
	if stored, _, live := source.lookup(entry.ID); live && !stored.IsTombstone() {
		findings = append(findings, checkSuccessor(rules, &stored.Resource, &entry.Resource)...)
	}

	for _, finding := range findings {
		finding.Field = s.spec.DocumentField(finding.Field)
		found = append(found, finding)
	}

	return found
}

// importRun is one import under way: the writes it makes and the report it fills.
type importRun[R, T any] struct {
	deadline   time.Time
	err        error
	service    *Service[R, T]
	rules      Rules[R, T]
	source     *Source[R, T]
	repository managedstore.Repository
	// claims previews the claims of the resources of a dry run; nil for a kind without claims.
	claims *claimPreview[R, T]
	// names holds the name of the spec of every resource the run worked on, by identifier.
	names   map[string]string
	options ImportOptions
	report  ImportReport
	stopped bool
}

// skips reports whether the run writes no more, and enters the resource as skipped when it does not: the
// instance has no store to write to, the store stopped answering, or the time of the run is used up. It is
// asked only for a resource that needs a write, so a run that needs none never finds the store missing.
func (r *importRun[R, T]) skips(id string) bool {
	switch {
	case r.stopped:
	case r.repository == nil:
		r.halt("This instance has no managed resource store to write to; the import stops", NewProblem(ProblemUnavailable))
	case !r.service.now().Before(r.deadline):
		r.stopped, r.report.OutOfTime = true, true
	}

	return r.skipStopped(id)
}

// previewSkips is skips for a dry run: a preview reads the store for the claims of a resource, so it stops when
// the store stopped answering or the time of the run is used up. A dry run without a store previews from the
// copy and never stops for that.
func (r *importRun[R, T]) previewSkips(id string) bool {
	if !r.stopped && r.repository != nil && !r.service.now().Before(r.deadline) {
		r.stopped, r.report.OutOfTime = true, true
	}

	return r.skipStopped(id)
}

// skipStopped enters a resource as skipped once the run stopped, and reports whether it did.
func (r *importRun[R, T]) skipStopped(id string) bool {
	if r.stopped {
		r.add(id, ImportSkipped, 0, nil)
	}

	return r.stopped
}

// isCurrent reports whether the copy of this instance holds a resource as the document names it. Such a
// resource needs no look at the store, which keeps a repeated import of a large document short.
func (r *importRun[R, T]) isCurrent(id string, desired *R) bool {
	entry, _, found := r.source.lookup(id)

	return found && !entry.IsTombstone() && r.service.spec.Describes(desired, &entry.Resource)
}

// write returns the write of one resource of the run. It names no revision: the document decides. The history
// of the resource names the import as the operation.
func (r *importRun[R, T]) write(id string) Write {
	return Write{
		Authority: r.options.Authority, Tenant: r.options.Tenant, ID: id, Actor: r.options.Actor,
		Revision: managedstore.AnyRevision, operation: OperationImport,
	}
}

// preview enters what the run would do with a resource that is not stored as the document names it, as the
// copy of this instance shows it: replace a live resource, or create one, unless a deleted resource still holds
// the identifier or another owner a name the resource claims. It prepares the write as the run would make it, so that it also refuses a resource the store
// cannot take.
func (r *importRun[R, T]) preview(ctx context.Context, id string, desired *R) {
	service := r.service
	entry, _, found := r.source.lookup(id)
	resource := service.spec.Clone(desired)
	life := service.spec.Lifecycle(&resource)
	write := r.write(id)
	key := service.Key(r.rules.Tenant(), id)

	if found && !entry.IsTombstone() {
		*life = Lifecycle{CreatedAt: service.spec.Lifecycle(&entry.Resource).CreatedAt}

		_, err := service.prepare(key, write, &resource, &resource, &entry.Resource, false)
		if err == nil {
			err = r.claims.check(ctx, id, &resource, &entry.Resource)
		}

		r.add(id, ImportReplaced, 0, err)

		return
	}

	*life = Lifecycle{CreatedAt: wholeSecond(service.now())}

	_, err := service.prepare(key, write, &resource, &resource, nil, true)
	if err == nil && found {
		err = service.CheckGrace(r.rules, service.spec.Lifecycle(&entry.Resource).DeletedAt)
	}

	if err == nil {
		err = r.claims.check(ctx, id, &resource, nil)
	}

	r.add(id, ImportCreated, 0, err)
}

// reconcile brings one resource to the state the document names. A stored resource keeps its creation time, so
// that what was issued to it stays valid; a resource the store does not hold is created now.
func (r *importRun[R, T]) reconcile(ctx context.Context, id string, desired *R) {
	r.names[id] = r.service.spec.Name(desired)

	if r.isCurrent(id, desired) {
		r.add(id, ImportUnchanged, 0, nil)

		return
	}

	if r.options.DryRun {
		if !r.previewSkips(id) {
			r.preview(ctx, id, desired)
		}

		return
	}

	if r.skips(id) {
		return
	}

	service := r.service
	write := r.write(id)
	operation, outcome := OperationReplace, ImportReplaced

	result, err := service.ChangeRecord(ctx, r.rules, r.repository, write, func(stored *R) (R, string, error) {
		if service.spec.Describes(desired, stored) {
			return *stored, "", errUnchanged
		}

		return service.spec.Clone(desired), "", nil
	})

	switch {
	case errors.Is(err, errUnchanged):
		r.add(id, ImportUnchanged, 0, nil)

		return
	case IsProblem(err, ProblemNotFound):
		created := service.spec.Clone(desired)
		operation, outcome = OperationCreate, ImportCreated
		result, err = service.CreateRecord(ctx, r.rules, r.repository, write, &created)
	}

	r.finish(operation, outcome, write, result, err)
}

// prune deletes the managed resources the document does not name. A resource that is gone already needs no
// line.
func (r *importRun[R, T]) prune(ctx context.Context, entries []ImportEntry[R]) {
	named := make(map[string]bool, len(entries))
	for index := range entries {
		named[entries[index].ID] = true
	}

	var surplus []string

	r.source.Each(func(id string, _ int64, entry *Entry[R, T]) {
		if !entry.IsTombstone() && !named[id] {
			surplus = append(surplus, id)
			r.names[id] = r.service.spec.Name(&entry.Resource)
		}
	})

	for _, id := range surplus {
		if r.options.DryRun {
			if r.previewSkips(id) {
				continue
			}

			_, err := r.service.prepareRemoval(r.service.Key(r.rules.Tenant(), id), r.write(id))
			r.add(id, ImportDeleted, 0, err)

			continue
		}

		if r.skips(id) {
			continue
		}

		write := r.write(id)

		result, err := r.service.RemoveRecord(ctx, r.rules, r.repository, write)
		if !IsProblem(err, ProblemNotFound) {
			r.finish(OperationDelete, ImportDeleted, write, result, err)
		}
	}
}

// finish reports one write of the run and records it like a write of its own.
func (r *importRun[R, T]) finish(operation string, outcome ImportOutcome, write Write, result Result[R], err error) {
	r.service.record(operation, write, result, err)
	r.add(write.ID, outcome, result.StoreRevision, err)
}

// add enters one resource into the report. A store that stops answering ends the run: every further write
// would wait for its timeout, so the resources left are reported as skipped. An error that is no problem of a
// resource ends the run with that error.
func (r *importRun[R, T]) add(id string, outcome ImportOutcome, revision int64, err error) {
	imported := Imported{ID: id, Name: r.names[id], Outcome: outcome, Revision: revision}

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

	r.report.StoreRevision = max(r.report.StoreRevision, revision)
	r.report.Entries = append(r.report.Entries, imported)
}

// halt ends the run because no store takes its writes, and logs once why: the report of the import names that
// the store is unavailable and not the cause.
func (r *importRun[R, T]) halt(message string, failed *Problem) {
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
