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
	"fmt"
	"log/slog"
	"time"
	"unicode/utf8"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// MinimumSecretLength is the shortest secret a caller may supply. Only a digest is kept, and a plain digest
	// is only as strong as the secret behind it.
	MinimumSecretLength = 32

	// generatedSecretBytes is the entropy of a generated secret: 256 bits, written as hexadecimal digits so
	// that a sender that does not encode its credentials still transmits it unchanged.
	generatedSecretBytes = 32

	detailSecretOperation = "is set through the secret operation once the client holds one"
)

type (
	// Store is what the service needs of the copy of the managed resource store this process holds.
	Store = managedresource.Store

	// Write names one change: who makes it, on which client of which tenant, at which revision of its record
	// (managedstore.AnyRevision for none), and whether it is only checked.
	Write = managedresource.Write

	// View is a client as the service reports it. For a client of the configuration file it carries the
	// identifier and the owner alone.
	View = managedresource.View[Resource]

	// Result is the outcome of a write: the client as stored, the store revision of the change, and the secret
	// when the service generated one. The secret exists nowhere else afterwards.
	Result = managedresource.Result[Resource]

	// Option changes how a service is built.
	Option = managedresource.Option

	// lifecycleRules are the rules of a tenant as the lifecycle of managed resources takes them.
	lifecycleRules = managedresource.Rules[Resource, *config.OIDCClient]
)

// Input is what a caller sets on a client: the settable fields of a Resource, whether PKCE is required (absent
// means yes for a client without a secret), and optionally the secret.
type Input struct {
	RequirePKCE  *bool
	ClientSecret string
	Resource     Resource
}

// Service reads and writes the managed clients of every tenant. The lifecycle every managed resource shares
// comes from managedresource; what is the client's own is its secret.
type Service struct {
	*managedresource.Service[Resource, *config.OIDCClient]

	sources map[string]*Source
}

// WithClock replaces the clock of a service, for tests that move through a grace period.
func WithClock(now func() time.Time) Option {
	return managedresource.WithClock(now)
}

// WithImportBudget replaces the time one import may take, for tests that run out of it.
func WithImportBudget(budget time.Duration) Option {
	return managedresource.WithImportBudget(budget)
}

// NewService returns the service over the rules of the configuration and the copy of the store.
func NewService(rules RuleSet, store Store, logger *slog.Logger, options ...Option) *Service {
	lifecycle := managedresource.NewService[Resource, *config.OIDCClient](clientSpec{}, rules.lifecycle(), store, logger, options...)
	service := &Service{Service: lifecycle, sources: make(map[string]*Source, len(rules))}

	for tenant := range rules {
		service.sources[tenant] = newSource(lifecycle.TenantSource(tenant))
	}

	return service
}

// Enabled reports whether any tenant has managed clients on.
func (s *Service) Enabled() bool {
	return s != nil && s.Service.Enabled()
}

// Source returns the owner of the managed clients of a tenant for the client registry, or nil when managed
// clients are off for it. tenant is the effective tenant name.
func (s *Service) Source(tenant string) *Source {
	if s == nil {
		return nil
	}

	return s.sources[tenant]
}

// Create stores a new client. A client that signs in with a secret gets the one the caller supplied or a
// generated one.
func (s *Service) Create(ctx context.Context, write Write, input Input) (Result, error) {
	return s.Run(ctx, managedresource.OperationCreate, write, func(write Write, rules lifecycleRules, repository managedstore.Repository) (Result, error) {
		resource := input.resource()

		generated, err := assignSecret(&resource, input.ClientSecret, "")
		if err != nil {
			return Result{}, err
		}

		result, err := s.CreateRecord(ctx, rules, repository, write, &resource)
		if err == nil && !write.DryRun {
			result.Generated = generated
		}

		return result, err
	})
}

// Replace stores new settings for a client. The secret and the creation time stay as they are.
func (s *Service) Replace(ctx context.Context, write Write, input Input) (Result, error) {
	return s.Run(ctx, managedresource.OperationReplace, write, func(write Write, rules lifecycleRules, repository managedstore.Repository) (Result, error) {
		return s.ChangeRecord(ctx, rules, repository, write, replacement(input.resource(), input.ClientSecret))
	})
}

// replacement returns how a replace builds the successor of a stored client from new settings: the client
// keeps its creation time, and its secret as assignSecret settles it.
func replacement(settings Resource, supplied string) managedresource.Alter[Resource] {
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
	return s.Run(ctx, operationSecret, write, func(write Write, rules lifecycleRules, repository managedstore.Repository) (Result, error) {
		return s.ChangeRecord(ctx, rules, repository, write, func(stored *Resource) (Resource, string, error) {
			resource := stored.clone()
			if !resource.NeedsSecret() {
				return resource, "", managedresource.Invalid(FieldError{Field: fieldSecret, Detail: detailNoSecret})
			}

			generated, err := assignSecret(&resource, supplied, "")

			return resource, generated, err
		})
	})
}

// Delete removes a client. Its record becomes a tombstone that keeps the identifier unusable for the grace
// period, also when the file of this instance holds the identifier: another instance may have served the
// record meanwhile. Only a record that cannot be read is removed at once, because it was a client nowhere.
func (s *Service) Delete(ctx context.Context, write Write) (Result, error) {
	return s.Run(ctx, managedresource.OperationDelete, write, func(write Write, rules lifecycleRules, repository managedstore.Repository) (Result, error) {
		return s.RemoveRecord(ctx, rules, repository, write)
	})
}

// resource returns the resource a caller asked for with the defaults filled in. What only the service sets,
// the digest and the times, is dropped.
func (i Input) resource() Resource {
	resource := i.Resource.clone()
	resource.ClientSecretDigest = ""
	resource.Lifecycle = managedresource.Lifecycle{}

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
		return "", managedresource.Invalid(FieldError{Field: fieldSecret, Detail: detailNoSecret})
	case !resource.NeedsSecret():
		return "", nil
	case kept != "" && supplied != "":
		return "", managedresource.Invalid(FieldError{Field: fieldSecret, Detail: detailSecretOperation})
	case kept != "":
		resource.ClientSecretDigest = kept

		return "", nil
	case supplied != "" && utf8.RuneCountInString(supplied) < MinimumSecretLength:
		return "", managedresource.Invalid(FieldError{Field: fieldSecret, Detail: fmt.Sprintf("must be at least %d characters", MinimumSecretLength)})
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
