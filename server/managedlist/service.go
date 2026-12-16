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

package managedlist

import (
	"context"
	"log/slog"

	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/prometheus/client_golang/prometheus"
)

// Kind is the resource kind of managed lists. An instance registers it so that its copy of the store keeps the
// records of the kind, checked with the rules of the configuration.
type Kind = managedresource.Kind[Resource, *List]

// NewKind returns the kind over the rules of a configuration. A record written while lists are off is refused
// with that reason.
func NewKind(rules RuleSet) *Kind {
	return managedresource.NewKind[Resource, *List](listSpec{}, rules.lifecycle())
}

// Source answers for the managed lists from the copy of the store in memory.
type Source = managedresource.Source[Resource, *List]

// Service reads and writes the managed lists. Every operation is the one of the lifecycle of managed resources;
// a list adds no input beyond its record.
type Service struct {
	*managedresource.Service[Resource, *List]

	unresolved *prometheus.CounterVec
}

// NewService returns the service over the rules of the configuration and the copy of the store.
func NewService(rules RuleSet, store managedresource.Store, logger *slog.Logger, options ...managedresource.Option) *Service {
	return &Service{
		Service:    managedresource.NewService[Resource, *List](listSpec{}, rules.lifecycle(), store, logger, options...),
		unresolved: newUnresolvedCounter(),
	}
}

// Replace stores new settings for a list. A resource that names no type takes the type of the stored list, read
// in the same write, so that a caller that changes the elements need not repeat the type.
func (s *Service) Replace(ctx context.Context, write managedresource.Write, resource Resource) (managedresource.Result[Resource], error) {
	return s.Run(ctx, managedresource.OperationReplace, write, func(
		write managedresource.Write, rules managedresource.Rules[Resource, *List], repository managedstore.Repository,
	) (managedresource.Result[Resource], error) {
		return s.ChangeRecord(ctx, rules, repository, write, func(stored *Resource) (Resource, string, error) {
			successor := resource.clone()
			if successor.Type == "" {
				successor = NewResource(Settings{
					Name: successor.Name, Type: stored.Type, Description: successor.Description, Elements: successor.Elements,
				})
			}

			return successor, "", nil
		})
	})
}

// Enabled reports whether managed lists are on.
func (s *Service) Enabled() bool {
	return s != nil && s.Service.Enabled()
}

// Lookup returns the live list of a name from the copy of the store. It reports false when lists are off, when
// no list has the name and while a deleted list's name is in its grace period: a consumer then stays on the
// safe side.
func (s *Service) Lookup(name string) (*List, bool) {
	if s == nil {
		return nil, false
	}

	source := s.TenantSource(Tenant)
	if source == nil {
		return nil, false
	}

	return source.Live(name)
}
