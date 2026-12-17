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
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// writeAttempts bounds how often an unconditional write or a create starts over when the record changed
	// under it.
	writeAttempts = 3

	// appliedWait bounds how long a write waits for the copy of this instance to show it, and a read for the
	// revision its caller asked for.
	appliedWait = 2 * time.Second

	// appliedPoll is the pause between two looks at the applied revision.
	appliedPoll = 5 * time.Millisecond

	operationExport  = "export"
	operationHistory = "history"

	outcomeApplied = "applied"
	outcomeDryRun  = "dry_run"

	// auditInvalidID stands in the audit line for something that is no identifier.
	auditInvalidID = "(invalid)"
)

// The operations every kind has, as the history, the audit lines and the write counter name them.
const (
	OperationCreate   = "create"
	OperationReplace  = "replace"
	OperationDelete   = "delete"
	OperationImport   = "import"
	OperationRollback = "rollback"
)

// Store is what the lifecycle needs of the copy of the managed resource store this process holds. Every part
// is nil or absent while managed resources are off.
type Store interface {
	Index() *managedstore.Index
	Repository() managedstore.Repository
	Status() (managedstore.Status, bool)
}

// Write names one change: who makes it, on which resource of which tenant, at which revision of its record
// (managedstore.AnyRevision for none), and whether it is only checked.
type Write struct {
	// Authority is what the caller may hand on to the resource it writes. Without one it hands on nothing that
	// needs authority.
	Authority Authority

	Tenant string
	ID     string
	Actor  string

	// operation names the change in the history of the resource; Run sets it.
	operation string

	Revision int64
	DryRun   bool
}

// View is a resource as the lifecycle reports it. For a resource another owner holds it carries the
// identifier and the owner alone: the settings of the configuration file are no content of the management API.
type View[R any] struct {
	ID            string
	Owner         Owner
	Resource      R
	Revision      int64
	HasCredential bool
}

// Result is the outcome of a write: the resource as stored, the store revision of the change, and a credential
// the kind generated. The credential exists nowhere else afterwards.
type Result[R any] struct {
	Generated     string
	View          View[R]
	StoreRevision int64
}

// Perform is one write under the rules of its tenant, given the write with its operation, the rules and the
// store.
type Perform[R, T any] func(write Write, rules Rules[R, T], repository managedstore.Repository) (Result[R], error)

// Service reads and writes the managed resources of one kind for every tenant.
type Service[R, T any] struct {
	spec    Spec[R]
	store   Store
	logger  *slog.Logger
	tracer  *monittrace.ScopedTracer
	writes  *prometheus.CounterVec
	now     func() time.Time
	rules   map[string]Rules[R, T]
	sources map[string]*Source[R, T]
	names   Names

	// importBudget is how long one import may write before it reports the rest as skipped.
	importBudget time.Duration
}

// Option changes how a service is built.
type Option func(*options)

// options are the settings an Option changes.
type options struct {
	now          func() time.Time
	importBudget time.Duration
}

// WithClock replaces the clock of a service, for tests that move through a grace period.
func WithClock(now func() time.Time) Option {
	return func(settings *options) {
		settings.now = now
	}
}

// WithImportBudget replaces the time one import may take, for tests that run out of it.
func WithImportBudget(budget time.Duration) Option {
	return func(settings *options) {
		settings.importBudget = budget
	}
}

// NewService returns the service of a kind over the rules of every tenant that has it on and the copy of the
// store.
func NewService[R, T any](spec Spec[R], rules map[string]Rules[R, T], store Store, logger *slog.Logger, opts ...Option) *Service[R, T] {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	settings := options{now: time.Now, importBudget: defaultImportBudget}
	for _, option := range opts {
		option(&settings)
	}

	names := spec.Names()
	service := &Service[R, T]{
		spec:         spec,
		store:        store,
		logger:       logger,
		tracer:       monittrace.New("nauthilus/" + names.Trace),
		now:          settings.now,
		rules:        rules,
		sources:      make(map[string]*Source[R, T], len(rules)),
		names:        names,
		importBudget: settings.importBudget,
		writes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: names.Metric + "_writes_total",
			Help: "Writes of managed " + names.Noun + "s through the management API by operation and outcome.",
		}, []string{"operation", "outcome"}),
	}

	for tenant := range rules {
		service.sources[tenant] = NewSource[R, T](names, tenant, store.Index)
	}

	return service
}

// Enabled reports whether any tenant has the kind on.
func (s *Service[R, T]) Enabled() bool {
	return s != nil && len(s.rules) > 0
}

// Names returns the names of the kind.
func (s *Service[R, T]) Names() Names {
	return s.names
}

// Now returns the time of the clock of the service.
func (s *Service[R, T]) Now() time.Time {
	return s.now()
}

// Key returns the record key of a resource of a tenant.
func (s *Service[R, T]) Key(tenant, id string) managedstore.Key {
	return s.names.Key(tenant, id)
}

// TenantSource returns the copy of the resources of a tenant, or nil when the kind is off for it. tenant is the
// effective tenant name.
func (s *Service[R, T]) TenantSource(tenant string) *Source[R, T] {
	if s == nil {
		return nil
	}

	return s.sources[tenant]
}

// AppliedRevision returns the store revision up to which the copy of this instance is complete.
func (s *Service[R, T]) AppliedRevision() int64 {
	status, _ := s.store.Status()

	return status.AppliedRevision
}

// scope returns the rules and the source of a tenant, or the problem of a tenant without the kind.
func (s *Service[R, T]) scope(tenant string) (Rules[R, T], *Source[R, T], error) {
	rules := s.rules[tenant]
	if rules == nil {
		return nil, nil, NewProblem(ProblemDisabled)
	}

	return rules, s.sources[tenant], nil
}

// Get returns one resource. A deleted resource is not found.
func (s *Service[R, T]) Get(tenant, id string) (View[R], error) {
	rules, source, err := s.scope(tenant)
	if err != nil {
		return View[R]{}, err
	}

	if rules.FileOwned(id) {
		return View[R]{ID: id, Owner: OwnerFile}, nil
	}

	entry, revision, found := source.lookup(id)
	if !found || entry.IsTombstone() {
		return View[R]{}, NewProblem(ProblemNotFound)
	}

	return s.view(id, &entry.Resource, revision), nil
}

// List returns the resources of a tenant after an identifier, in the order of the identifiers and at most
// limit of them, and the identifier to continue after when there are more. owner restricts the list to the
// resources of the file or to the managed ones; empty lists both.
func (s *Service[R, T]) List(tenant string, owner Owner, after string, limit int) ([]View[R], string, error) {
	rules, source, err := s.scope(tenant)
	if err != nil {
		return nil, "", err
	}

	var views []View[R]

	if owner == "" || owner == OwnerFile {
		for _, id := range rules.FileIDs() {
			views = append(views, View[R]{ID: id, Owner: OwnerFile})
		}
	}

	if owner == "" || owner == OwnerManaged {
		source.Each(func(id string, revision int64, entry *Entry[R, T]) {
			if !entry.IsTombstone() {
				views = append(views, s.view(id, &entry.Resource, revision))
			}
		})
	}

	slices.SortFunc(views, func(a, b View[R]) int { return strings.Compare(a.ID, b.ID) })

	views = slices.DeleteFunc(views, func(view View[R]) bool { return view.ID <= after })
	if len(views) <= limit {
		return views, "", nil
	}

	return views[:limit], views[limit-1].ID, nil
}

// view returns the view of a managed resource. The credential stays inside.
func (s *Service[R, T]) view(id string, resource *R, revision int64) View[R] {
	return View[R]{
		ID:            id,
		Owner:         OwnerManaged,
		Resource:      s.spec.Settings(resource),
		Revision:      revision,
		HasCredential: s.names.Credential && s.spec.HasCredential(resource),
	}
}

// Run performs one write under the rules of its tenant: it refuses a tenant without the kind and an instance
// without a store, records the outcome, and lets the copy of this instance catch up with a write that
// happened, so that the caller reads its own write from this instance. perform gets the write with its
// operation named for the history.
func (s *Service[R, T]) Run(ctx context.Context, operation string, write Write, perform Perform[R, T]) (Result[R], error) {
	ctx, span := s.tracer.Start(ctx, s.names.Trace+"."+operation)
	defer span.End()

	write.operation = operation

	// A tenant without the kind and an instance without a store refuse the write before it is one: it is not
	// counted, and the tenant a caller named reaches no audit line.
	rules, _, repository, err := s.open(write.Tenant, false)
	if err != nil {
		return Result[R]{}, err
	}

	result, err := perform(write, rules, repository)

	s.record(operation, write, result, err)

	if err == nil && result.StoreRevision > 0 {
		s.AwaitApplied(ctx, result.StoreRevision)
	}

	return result, err
}

// open returns what a write of a tenant works with: its rules, its copy and the store. It refuses a tenant
// without the kind, and an instance without a store unless the caller reads the copy alone.
func (s *Service[R, T]) open(tenant string, copyAlone bool) (Rules[R, T], *Source[R, T], managedstore.Repository, error) {
	rules, source, err := s.scope(tenant)
	if err != nil {
		return nil, nil, nil, err
	}

	repository := s.store.Repository()
	if repository == nil && !copyAlone {
		return nil, nil, nil, NewProblem(ProblemUnavailable)
	}

	return rules, source, repository, nil
}

// record counts a write and writes its audit line. The line names who changed which resource and how it
// ended, and nothing a resource holds.
func (s *Service[R, T]) record(operation string, write Write, result Result[R], err error) {
	outcome := writeOutcome(err, write.DryRun)

	s.writes.WithLabelValues(operation, outcome).Inc()

	_ = level.Notice(s.logger).Log(
		definitions.LogKeyMsg, "Managed "+s.names.Noun+" write",
		"operation", operation,
		"outcome", outcome,
		definitions.LogKeyTenant, write.Tenant,
		"kind", s.names.Kind,
		s.names.AuditField, s.auditID(write.ID),
		"actor", write.Actor,
		"expected_revision", write.Revision,
		"revision", result.StoreRevision,
	)
}

// writeOutcome names how a write ended, for the counter and the audit line: the kind of its problem, or that
// it was applied or only checked.
func writeOutcome(err error, dryRun bool) string {
	var failed *Problem

	switch {
	case errors.As(err, &failed):
		return string(failed.Kind)
	case err != nil:
		return "error"
	case dryRun:
		return outcomeDryRun
	}

	return outcomeApplied
}

// auditID returns what the audit line names a resource by: its identifier when it has the form of one and the
// kind admits it, and a placeholder otherwise. What a caller sent in place of an identifier can be anything,
// and the line repeats no such text.
func (s *Service[R, T]) auditID(id string) string {
	if s.names.Key(config.DefaultTenantName, id).Validate() != nil || (s.names.ValidID != nil && !s.names.ValidID(id)) {
		return auditInvalidID
	}

	return id
}

// AwaitApplied waits a bounded time for the copy of this instance to reach a revision and reports whether it
// did. A write waits for its own revision this way, and a read for the revision its caller names, so that a
// caller reads its own write from any instance.
func (s *Service[R, T]) AwaitApplied(ctx context.Context, revision int64) bool {
	deadline := time.NewTimer(appliedWait)
	defer deadline.Stop()

	poll := time.NewTicker(appliedPoll)
	defer poll.Stop()

	for s.AppliedRevision() < revision {
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-poll.C:
		}
	}

	return true
}
