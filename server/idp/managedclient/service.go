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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// MinimumSecretLength is the shortest secret a caller may supply. Only a digest is kept, and a plain digest
	// is only as strong as the secret behind it.
	MinimumSecretLength = 32

	// generatedSecretBytes is the entropy of a generated secret: 256 bits, written as hexadecimal digits so
	// that a sender that does not encode its credentials still transmits it unchanged.
	generatedSecretBytes = 32

	// writeAttempts bounds how often an unconditional write or a create starts over when the record changed
	// under it.
	writeAttempts = 3

	// appliedWait bounds how long a write waits for the copy of this instance to show it, and a read for the
	// revision its caller asked for.
	appliedWait = 2 * time.Second

	// appliedPoll is the pause between two looks at the applied revision.
	appliedPoll = 5 * time.Millisecond

	operationCreate = "create"
	operationUpdate = "replace"
	operationDelete = "delete"
	operationSecret = "secret"

	outcomeApplied = "applied"
	outcomeDryRun  = "dry_run"

	// auditInvalidClientID stands in the audit line for something that is no identifier.
	auditInvalidClientID = "(invalid)"

	detailSecretOperation = "is set through the secret operation once the client holds one"
)

// Store is what the service needs of the copy of the managed resource store this process holds. Every part is
// nil or absent while managed resources are off.
type Store interface {
	Index() *managedstore.Index
	Repository() managedstore.Repository
	Status() (managedstore.Status, bool)
}

// Input is what a caller sets on a client: the settable fields of a Resource, whether PKCE is required (absent
// means yes for a client without a secret), and optionally the secret.
type Input struct {
	RequirePKCE  *bool
	ClientSecret string
	Resource     Resource
}

// Write names one change: who makes it, on which client of which tenant, at which revision of its record
// (managedstore.AnyRevision for none), and whether it is only checked.
type Write struct {
	Tenant   string
	ClientID string
	Actor    string

	// operation names the change in the history of the client; the service sets it.
	operation string

	Revision int64
	DryRun   bool
}

// View is a client as the service reports it. For a client another owner holds it carries the identifier and
// the owner alone: the settings of the configuration file are no content of the management API.
type View struct {
	ClientID  string
	Source    config.OIDCClientSource
	Resource  Resource
	Revision  int64
	HasSecret bool
}

// Result is the outcome of a write: the client as stored, the store revision of the change, and the secret
// when the service generated one. The secret exists nowhere else afterwards.
type Result struct {
	GeneratedSecret string
	View            View
	StoreRevision   int64
}

// Service reads and writes the managed clients of every tenant.
type Service struct {
	store   Store
	logger  *slog.Logger
	tracer  *monittrace.ScopedTracer
	writes  *prometheus.CounterVec
	now     func() time.Time
	rules   RuleSet
	sources map[string]*Source

	// importBudget is how long one import may write before it reports the rest as skipped.
	importBudget time.Duration
}

// Option changes how a service is built.
type Option func(*Service)

// WithClock replaces the clock of a service, for tests that move through a grace period.
func WithClock(now func() time.Time) Option {
	return func(service *Service) {
		service.now = now
	}
}

// WithImportBudget replaces the time one import may take, for tests that run out of it.
func WithImportBudget(budget time.Duration) Option {
	return func(service *Service) {
		service.importBudget = budget
	}
}

// NewService returns the service over the rules of the configuration and the copy of the store.
func NewService(rules RuleSet, store Store, logger *slog.Logger, options ...Option) *Service {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	service := &Service{
		store:   store,
		logger:  logger,
		tracer:  monittrace.New("nauthilus/managedclient"),
		now:     time.Now,
		rules:   rules,
		sources: make(map[string]*Source, len(rules)),

		importBudget: defaultImportBudget,
		writes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "managed_oidc_client_writes_total",
			Help: "Writes of managed OIDC clients through the management API by operation and outcome.",
		}, []string{"operation", "outcome"}),
	}

	for tenant := range rules {
		service.sources[tenant] = NewSource(tenant, store.Index)
	}

	for _, option := range options {
		option(service)
	}

	return service
}

// Enabled reports whether any tenant has managed clients on.
func (s *Service) Enabled() bool {
	return s != nil && len(s.rules) > 0
}

// Source returns the owner of the managed clients of a tenant for the client registry, or nil when managed
// clients are off for it. tenant is the effective tenant name.
func (s *Service) Source(tenant string) *Source {
	if s == nil {
		return nil
	}

	return s.sources[tenant]
}

// AppliedRevision returns the store revision up to which the copy of this instance is complete.
func (s *Service) AppliedRevision() int64 {
	status, _ := s.store.Status()

	return status.AppliedRevision
}

// scope returns the rules and the source of a tenant, or the problem of a tenant without managed clients.
func (s *Service) scope(tenant string) (*Rules, *Source, error) {
	rules := s.rules[tenant]
	if rules == nil {
		return nil, nil, problem(ProblemDisabled)
	}

	return rules, s.sources[tenant], nil
}

// Get returns one client. A deleted client is not found.
func (s *Service) Get(tenant, clientID string) (View, error) {
	rules, source, err := s.scope(tenant)
	if err != nil {
		return View{}, err
	}

	if _, owned := rules.FileClient(clientID); owned {
		return View{ClientID: clientID, Source: config.OIDCClientSourceFile}, nil
	}

	entry, revision, found := source.lookup(clientID)
	if !found || entry.IsTombstone() {
		return View{}, problem(ProblemNotFound)
	}

	return managedView(clientID, &entry.Resource, revision), nil
}

// List returns the clients of a tenant after an identifier, in the order of the identifiers and at most limit
// of them, and the identifier to continue after when there are more. owner restricts the list to the clients
// of the file or to the managed ones; empty lists both. Dynamically registered clients are not listed: they
// live in another store and number far more.
func (s *Service) List(tenant string, owner config.OIDCClientSource, after string, limit int) ([]View, string, error) {
	rules, source, err := s.scope(tenant)
	if err != nil {
		return nil, "", err
	}

	var views []View

	if owner == "" || owner == config.OIDCClientSourceFile {
		for index := range rules.section.OIDC.Clients {
			views = append(views, View{ClientID: rules.section.OIDC.Clients[index].ClientID, Source: config.OIDCClientSourceFile})
		}
	}

	if owner == "" || owner == config.OIDCClientSourceManaged {
		source.each(func(clientID string, revision int64, entry *Entry) {
			if !entry.IsTombstone() {
				views = append(views, managedView(clientID, &entry.Resource, revision))
			}
		})
	}

	slices.SortFunc(views, func(a, b View) int { return strings.Compare(a.ClientID, b.ClientID) })

	views = slices.DeleteFunc(views, func(view View) bool { return view.ClientID <= after })
	if len(views) <= limit {
		return views, "", nil
	}

	return views[:limit], views[limit-1].ClientID, nil
}

// managedView returns the view of a managed client. The digest stays inside.
func managedView(clientID string, resource *Resource, revision int64) View {
	view := View{
		ClientID:  clientID,
		Source:    config.OIDCClientSourceManaged,
		Resource:  resource.clone(),
		Revision:  revision,
		HasSecret: resource.ClientSecretDigest != "",
	}
	view.Resource.ClientSecretDigest = ""

	return view
}

// Create stores a new client. A client that signs in with a secret gets the one the caller supplied or a
// generated one.
func (s *Service) Create(ctx context.Context, write Write, input Input) (Result, error) {
	return s.run(ctx, operationCreate, write, func(write Write, rules *Rules, repository managedstore.Repository) (Result, error) {
		resource := input.resource()

		generated, err := assignSecret(&resource, input.ClientSecret, "")
		if err != nil {
			return Result{}, err
		}

		result, err := s.createResource(ctx, rules, repository, write, &resource)
		if err == nil && !write.DryRun {
			result.GeneratedSecret = generated
		}

		return result, err
	})
}

// createResource stores a resource as a new client created now. The resource carries the digest of its secret
// already. A dry run answers as the create would, without storing anything.
func (s *Service) createResource(
	ctx context.Context, rules *Rules, repository managedstore.Repository, write Write, resource *Resource,
) (Result, error) {
	if _, owned := rules.FileClient(write.ClientID); owned {
		return Result{}, &Problem{Kind: ProblemOwned, Owner: config.OIDCClientSourceFile}
	}

	resource.CreatedAt = s.now().UTC().Truncate(time.Second)

	if found := rules.Check(write.ClientID, resource); len(found) > 0 {
		return Result{}, invalid(found...)
	}

	key := Key(rules.tenant, write.ClientID)

	prepared, err := s.prepare(key, write, resource, resource, "", true)
	if err != nil {
		return Result{}, err
	}

	if write.DryRun {
		if err = s.checkFree(ctx, rules, repository, write.ClientID); err != nil {
			return Result{}, err
		}

		return Result{View: managedView(write.ClientID, resource, 0)}, nil
	}

	record, err := s.storeNew(ctx, rules, repository, key, prepared)
	if err != nil {
		return Result{}, err
	}

	return Result{View: managedView(write.ClientID, resource, record.Revision), StoreRevision: record.Revision}, nil
}

// checkFree reports what a create would find under an identifier: nothing, the tombstone of a client whose
// grace period is over, or a problem.
func (s *Service) checkFree(ctx context.Context, rules *Rules, repository managedstore.Repository, clientID string) error {
	existing, err := repository.Get(ctx, Key(rules.tenant, clientID))
	if errors.Is(err, managedstore.ErrNotFound) {
		return nil
	}

	if err != nil {
		return storeProblem(err)
	}

	return s.checkTakeover(rules, existing)
}

// checkTakeover reports whether a new client may take the place of a stored record: only that of a tombstone
// whose grace period is over.
func (s *Service) checkTakeover(rules *Rules, existing managedstore.Record) error {
	stored, readable := decodeStored(existing.Value)
	if !readable || !stored.IsTombstone() {
		return problem(ProblemExists)
	}

	return s.checkGrace(rules, stored.DeletedAt)
}

// checkGrace reports whether the identifier of a client that was deleted at a time is free again.
func (s *Service) checkGrace(rules *Rules, deletedAt time.Time) error {
	if freeAt := deletedAt.Add(rules.GracePeriod()); s.now().Before(freeAt) {
		return &Problem{Kind: ProblemDeleted, FreeAt: freeAt}
	}

	return nil
}

// storeNew creates the record, or takes the place of a tombstone whose grace period is over. Another writer may
// touch the record between two steps: the sweeper that removes the tombstone, or a second create. The create
// then starts over, so that it answers as if it had come after that writer. The new client starts a history
// of its own.
func (s *Service) storeNew(
	ctx context.Context, rules *Rules, repository managedstore.Repository, key managedstore.Key, prepared preparedWrite,
) (managedstore.Record, error) {
	for range writeAttempts {
		record, settled, err := s.tryStoreNew(ctx, rules, repository, key, prepared)
		if settled {
			return record, err
		}
	}

	return managedstore.Record{}, problem(ProblemExists)
}

// tryStoreNew makes one attempt to store a new record. It reports false when the record changed under it and
// the attempt says nothing about the state it would meet now.
func (s *Service) tryStoreNew(
	ctx context.Context, rules *Rules, repository managedstore.Repository, key managedstore.Key, prepared preparedWrite,
) (record managedstore.Record, settled bool, err error) {
	record, err = repository.Create(ctx, key, prepared.value, prepared.history)
	if !errors.Is(err, managedstore.ErrExists) {
		return record, true, storeProblem(err)
	}

	existing, err := repository.Get(ctx, key)
	if errors.Is(err, managedstore.ErrNotFound) {
		return managedstore.Record{}, false, nil
	}

	if err != nil {
		return managedstore.Record{}, true, storeProblem(err)
	}

	if err = s.checkTakeover(rules, existing); err != nil {
		return managedstore.Record{}, true, err
	}

	record, err = repository.Replace(ctx, key, prepared.value, existing.Revision, prepared.history)
	if errors.Is(err, managedstore.ErrRevisionMismatch) || errors.Is(err, managedstore.ErrNotFound) {
		return managedstore.Record{}, false, nil
	}

	return record, true, storeProblem(err)
}

// Replace stores new settings for a client. The secret and the creation time stay as they are.
func (s *Service) Replace(ctx context.Context, write Write, input Input) (Result, error) {
	return s.run(ctx, operationUpdate, write, func(write Write, rules *Rules, repository managedstore.Repository) (Result, error) {
		return s.change(ctx, rules, repository, write, replacement(input.resource(), input.ClientSecret))
	})
}

// replacement returns how a replace builds the successor of a stored client from new settings: the client
// keeps its creation time, and its secret as assignSecret settles it.
func replacement(settings Resource, supplied string) func(stored *Resource) (Resource, string, error) {
	return func(stored *Resource) (Resource, string, error) {
		resource := settings.clone()
		resource.CreatedAt = stored.CreatedAt

		generated, err := assignSecret(&resource, supplied, stored.ClientSecretDigest)

		return resource, generated, err
	}
}

// SetSecret gives a client that signs in with a secret a new one: the one the caller supplied, or a
// generated one.
func (s *Service) SetSecret(ctx context.Context, write Write, supplied string) (Result, error) {
	return s.run(ctx, operationSecret, write, func(write Write, rules *Rules, repository managedstore.Repository) (Result, error) {
		return s.change(ctx, rules, repository, write, func(stored *Resource) (Resource, string, error) {
			resource := stored.clone()
			if !resource.NeedsSecret() {
				return resource, "", invalid(FieldError{Field: fieldSecret, Detail: detailNoSecret})
			}

			generated, err := assignSecret(&resource, supplied, "")

			return resource, generated, err
		})
	})
}

// change reads the record of a client, lets alter build its successor, and stores that at the revision it
// read, with an entry in the history of the client. A caller that named no revision starts over when the
// record changed in between.
func (s *Service) change(
	ctx context.Context, rules *Rules, repository managedstore.Repository, write Write,
	alter func(stored *Resource) (Resource, string, error),
) (Result, error) {
	if _, owned := rules.FileClient(write.ClientID); owned {
		return Result{}, &Problem{Kind: ProblemOwned, Owner: config.OIDCClientSourceFile}
	}

	key := Key(rules.tenant, write.ClientID)

	for attempt := 1; ; attempt++ {
		existing, stored, err := readClient(ctx, repository, key, write.Revision)
		if err != nil {
			return Result{}, err
		}

		resource, generated, err := alter(stored)
		if err != nil {
			return Result{}, err
		}

		if found := rules.Check(write.ClientID, &resource); len(found) > 0 {
			return Result{}, invalid(found...)
		}

		prepared, err := s.prepare(key, write, &resource, &resource, stored.ClientSecretDigest, false)
		if err != nil {
			return Result{}, err
		}

		if write.DryRun {
			return Result{View: managedView(write.ClientID, &resource, existing.Revision)}, nil
		}

		record, err := repository.Replace(ctx, key, prepared.value, existing.Revision, prepared.history)
		if errors.Is(err, managedstore.ErrRevisionMismatch) && write.Revision == managedstore.AnyRevision && attempt < writeAttempts {
			continue
		}

		if err != nil {
			return Result{}, storeProblem(err)
		}

		return Result{View: managedView(write.ClientID, &resource, record.Revision), StoreRevision: record.Revision, GeneratedSecret: generated}, nil
	}
}

// readClient reads the record of a live client and holds it against the revision the caller named.
func readClient(
	ctx context.Context, repository managedstore.Repository, key managedstore.Key, revision int64,
) (managedstore.Record, *Resource, error) {
	existing, err := repository.Get(ctx, key)
	if err != nil {
		return existing, nil, storeProblem(err)
	}

	stored, readable := decodeStored(existing.Value)
	if readable && stored.IsTombstone() {
		return existing, nil, problem(ProblemNotFound)
	}

	if revision != managedstore.AnyRevision && revision != existing.Revision {
		return existing, nil, problem(ProblemStale)
	}

	if !readable {
		return existing, nil, &Problem{Kind: ProblemInvalid, Fields: []FieldError{{
			Field: fieldClientID, Detail: "the stored record is no client record; delete it and create the client again",
		}}}
	}

	return existing, stored, nil
}

// Delete removes a client. Its record becomes a tombstone that keeps the identifier unusable for the grace
// period, also when the file of this instance holds the identifier: another instance may have served the
// record meanwhile. Only a record that cannot be read is removed at once, because it was a client nowhere.
func (s *Service) Delete(ctx context.Context, write Write) (Result, error) {
	return s.run(ctx, operationDelete, write, func(write Write, rules *Rules, repository managedstore.Repository) (Result, error) {
		return s.remove(ctx, rules, repository, write)
	})
}

// remove performs a delete under the rules of its tenant.
func (s *Service) remove(ctx context.Context, rules *Rules, repository managedstore.Repository, write Write) (Result, error) {
	key := Key(rules.tenant, write.ClientID)
	_, shadowed := rules.FileClient(write.ClientID)

	existing, err := repository.Get(ctx, key)
	if errors.Is(err, managedstore.ErrNotFound) && shadowed {
		return Result{}, &Problem{Kind: ProblemOwned, Owner: config.OIDCClientSourceFile}
	}

	if err != nil {
		return Result{}, storeProblem(err)
	}

	stored, readable := decodeStored(existing.Value)

	switch {
	case readable && stored.IsTombstone():
		return Result{}, problem(ProblemNotFound)
	case write.Revision != managedstore.AnyRevision && write.Revision != existing.Revision:
		return Result{}, problem(ProblemStale)
	case !readable && write.DryRun:
		return Result{}, nil
	case !readable:
		revision, deleteErr := repository.Delete(ctx, key, existing.Revision)

		return Result{StoreRevision: revision}, storeProblem(deleteErr)
	}

	prepared, err := s.prepareRemoval(key, write)
	if err != nil || write.DryRun {
		return Result{}, err
	}

	record, err := repository.Replace(ctx, key, prepared.value, existing.Revision, prepared.history)

	return Result{StoreRevision: record.Revision}, storeProblem(err)
}

// run performs one write under the rules of its tenant: it refuses a tenant without managed clients and an
// instance without a store, records the outcome, and lets the copy of this instance catch up with a write
// that happened, so that the caller reads its own write from this instance. perform gets the write with its
// operation named for the history.
func (s *Service) run(
	ctx context.Context, operation string, write Write,
	perform func(write Write, rules *Rules, repository managedstore.Repository) (Result, error),
) (Result, error) {
	write.operation = operation

	ctx, span := s.tracer.Start(ctx, "managedclient."+operation)
	defer span.End()

	rules, _, repository, err := s.open(write.Tenant, false)
	if err != nil {
		return Result{}, err
	}

	result, err := perform(write, rules, repository)
	s.record(operation, write, result, err)

	if err == nil && result.StoreRevision > 0 {
		s.AwaitApplied(ctx, result.StoreRevision)
	}

	return result, err
}

// open returns what a write of a tenant works with: its rules, its copy and the store. It refuses a tenant
// without managed clients, and an instance without a store unless the caller reads the copy alone.
func (s *Service) open(tenant string, copyAlone bool) (*Rules, *Source, managedstore.Repository, error) {
	rules, source, err := s.scope(tenant)
	if err != nil {
		return nil, nil, nil, err
	}

	repository := s.store.Repository()
	if repository == nil && !copyAlone {
		return nil, nil, nil, problem(ProblemUnavailable)
	}

	return rules, source, repository, nil
}

// record counts a write and writes its audit line. The line names who changed which client and how it ended,
// and nothing a client holds.
func (s *Service) record(operation string, write Write, result Result, err error) {
	outcome := writeOutcome(err, write.DryRun)

	s.writes.WithLabelValues(operation, outcome).Inc()

	_ = level.Notice(s.logger).Log(
		definitions.LogKeyMsg, "Managed OIDC client write",
		"operation", operation,
		"outcome", outcome,
		definitions.LogKeyTenant, write.Tenant,
		"kind", KindPath,
		"client_id", auditClientID(write.ClientID),
		"actor", write.Actor,
		"expected_revision", write.Revision,
		"revision", result.StoreRevision,
	)
}

// writeOutcome names how a write ended, for the counter and the audit line: the kind of its problem, or that it
// was applied or only checked.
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

// auditClientID returns what the audit line names a client by: its identifier when it has the form of one, and a
// placeholder otherwise. What a caller sent in place of an identifier can be anything, and the line repeats no
// such text.
func auditClientID(clientID string) string {
	if Key(config.DefaultTenantName, clientID).Validate() != nil {
		return auditInvalidClientID
	}

	return clientID
}

// AwaitApplied waits a bounded time for the copy of this instance to reach a revision and reports whether it
// did. A write waits for its own revision this way, and a read for the revision its caller names, so that a
// caller reads its own write from any instance.
func (s *Service) AwaitApplied(ctx context.Context, revision int64) bool {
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

// resource returns the resource a caller asked for with the defaults filled in. What only the service sets,
// the digest and the times, is dropped.
func (i Input) resource() Resource {
	resource := i.Resource.clone()
	resource.ClientSecretDigest = ""
	resource.CreatedAt = time.Time{}
	resource.DeletedAt = time.Time{}

	if resource.TokenEndpointAuthMethod == "" {
		resource.TokenEndpointAuthMethod = config.AuthorityClientSecretBasicAuth
	}

	if len(resource.GrantTypes) == 0 {
		resource.GrantTypes = []string{definitions.OIDCFlowAuthorizationCode}
	}

	resource.RequirePKCE = !resource.NeedsSecret()
	if i.RequirePKCE != nil {
		resource.RequirePKCE = *i.RequirePKCE
	}

	return resource
}

// assignSecret settles the digest of a resource. A public client and a client that signs in with its key
// hold none. A client that signs in with a secret keeps the digest it has; without one it takes the supplied
// secret, or a generated one that is returned.
func assignSecret(resource *Resource, supplied, kept string) (string, error) {
	switch {
	case !resource.NeedsSecret() && supplied != "":
		return "", invalid(FieldError{Field: fieldSecret, Detail: detailNoSecret})
	case !resource.NeedsSecret():
		return "", nil
	case kept != "" && supplied != "":
		return "", invalid(FieldError{Field: fieldSecret, Detail: detailSecretOperation})
	case kept != "":
		resource.ClientSecretDigest = kept

		return "", nil
	case supplied != "" && utf8.RuneCountInString(supplied) < MinimumSecretLength:
		return "", invalid(FieldError{Field: fieldSecret, Detail: fmt.Sprintf("must be at least %d characters", MinimumSecretLength)})
	}

	generated := ""

	if supplied == "" {
		random := make([]byte, generatedSecretBytes)
		if _, err := rand.Read(random); err != nil {
			return "", fmt.Errorf("generate client secret: %w", err)
		}

		generated = hex.EncodeToString(random)
		supplied = generated
	}

	// The digest type prints a placeholder; the record needs its text.
	resource.ClientSecretDigest = string(config.NewOIDCClientSecretDigest(supplied))

	return generated, nil
}

// decodeStored reads the resource of a stored record without judging it, and reports whether it is one.
func decodeStored(value []byte) (*Resource, bool) {
	var envelope managedstore.Envelope
	if err := json.Unmarshal(value, &envelope); err != nil || len(envelope.Resource) == 0 {
		return nil, false
	}

	var resource Resource
	if err := json.Unmarshal(envelope.Resource, &resource); err != nil {
		return nil, false
	}

	return &resource, resource.IsTombstone() || !resource.CreatedAt.IsZero()
}

// storeProblem turns an error of the store into the problem a caller acts on.
func storeProblem(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, managedstore.ErrNotFound), errors.Is(err, managedstore.ErrInvalidKey):
		// An identifier that fits no record key names no client; a create never gets here with one.
		return problem(ProblemNotFound)
	case errors.Is(err, managedstore.ErrExists):
		return problem(ProblemExists)
	case errors.Is(err, managedstore.ErrRevisionMismatch):
		return problem(ProblemStale)
	case errors.Is(err, managedstore.ErrValueTooLarge):
		return invalid(FieldError{Field: fieldRedirectURIs, Detail: "the client is too large to store"})
	}

	return &Problem{Kind: ProblemUnavailable, Err: err}
}
