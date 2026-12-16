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

package managedsp

import (
	"log/slog"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

// Kind is the resource kind of managed SAML service providers. An instance registers it so that its copy of the
// store keeps the records of the kind, checked with the rules of the tenant each record belongs to.
type Kind = managedresource.Kind[Resource, *config.SAML2ServiceProvider]

// NewKind returns the kind over the rules of a configuration. A record of a tenant that has managed service
// providers off is refused, and so is a record whose entity ID a service provider of the file has: the file
// wins, and the record is reported as shadowed instead of failing the start.
func NewKind(rules RuleSet) *Kind {
	return managedresource.NewKind[Resource, *config.SAML2ServiceProvider](spSpec{}, rules.lifecycle())
}

// Source answers for the managed service providers of one tenant from the copy of the store in memory.
type Source = managedresource.Source[Resource, *config.SAML2ServiceProvider]

// Service reads and writes the managed service providers of every tenant. Every operation is the one of the
// lifecycle of managed resources; a service provider adds no input beyond its record.
type Service struct {
	*managedresource.Service[Resource, *config.SAML2ServiceProvider]

	rules RuleSet
}

// NewService returns the service over the rules of the configuration and the copy of the store.
func NewService(rules RuleSet, store managedresource.Store, logger *slog.Logger, options ...managedresource.Option) *Service {
	return &Service{
		Service: managedresource.NewService[Resource, *config.SAML2ServiceProvider](spSpec{}, rules.lifecycle(), store, logger, options...),
		rules:   rules,
	}
}

// Enabled reports whether any tenant has managed service providers on.
func (s *Service) Enabled() bool {
	return s != nil && s.Service.Enabled()
}

// Source returns the managed service providers of a tenant, or nil when they are off for it. tenant is the
// effective tenant name.
func (s *Service) Source(tenant string) *Source {
	if s == nil {
		return nil
	}

	return s.TenantSource(tenant)
}

// EntityID returns the entity ID a record identifier of a tenant stands for: that of the managed service
// provider stored under it, or that of the service provider of the file. It returns "" when neither holds it.
func (s *Service) EntityID(tenant, id string) string {
	if source := s.Source(tenant); source != nil {
		if entry, found := source.Lookup(id); found && !entry.IsTombstone() {
			return entry.Resource.EntityID
		}
	}

	if rules := s.rules[tenant]; rules != nil {
		return rules.FileEntityID(id)
	}

	return ""
}

// Find returns the live managed service provider of a tenant that an entity ID names, compared the way a login
// compares it.
func (s *Service) Find(tenant, entityID string) (*config.SAML2ServiceProvider, bool) {
	source := s.Source(tenant)
	if source == nil {
		return nil, false
	}

	return source.Live(ID(entityID))
}
