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
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

// errNotManaged answers for an identifier no managed client of the tenant carries.
var errNotManaged = fmt.Errorf("%w: no managed client", clientregistry.ErrNotFound)

// Source is the owner of the managed clients of one tenant in the client registry. It answers from the copy
// of the store in memory and never asks the store itself, so an outage of the store costs no request, and an
// identifier that is not its own costs a map lookup.
type Source struct {
	*managedresource.Source[Resource, *config.OIDCClient]

	derived atomic.Pointer[derivedViews]
}

// derivedViews is what the source computed from one state of the index.
type derivedViews struct {
	formActionSources []string
	version           uint64
}

var _ clientregistry.ClientResolver = (*Source)(nil)

// newSource returns the client registry owner over the copy of the managed clients of one tenant.
func newSource(records *managedresource.Source[Resource, *config.OIDCClient]) *Source {
	return &Source{Source: records}
}

// ResourceOwner returns the managed client that owns a resource indicator. The claim record names the owner, and
// the owner has to claim the indicator still: a claim another write is about to take over answers for nobody.
func (s *Source) ResourceOwner(resource string) (*config.OIDCClient, bool) {
	owner, found := managedresource.ClaimOwner(s.Index(), s.Tenant(), ResourceClaimsPath, resource)
	if !found {
		return nil, false
	}

	client, live := s.Live(owner)
	if !live || !slices.Contains(client.TokenIntrospection.Resources, resource) {
		return nil, false
	}

	return client, true
}

// Resolve returns the managed client with an identifier. A deleted client and an identifier nobody holds
// answer alike.
func (s *Source) Resolve(_ context.Context, clientID string) (*config.OIDCClient, error) {
	client, found := s.Live(clientID)
	if !found {
		return nil, errNotManaged
	}

	return client, nil
}

// FormActionSources returns the CSP form-action sources the loopback redirect URIs of the managed clients ask
// for. A native application receives its answer on a port it picks at run time, which a browser only lets a
// form reach when the policy names the loopback host with any port. The list is computed once per state of
// the index. Callers must not modify it.
func (s *Source) FormActionSources() []string {
	index := s.Index()
	if index == nil {
		return nil
	}

	version := index.Version()
	if derived := s.derived.Load(); derived != nil && derived.version == version {
		return derived.formActionSources
	}

	var sources []string

	s.Each(func(_ string, _ int64, entry *Entry) {
		if !entry.IsTombstone() {
			sources = config.AppendNativeLoopbackFormActionSources(sources, entry.Value.RedirectURIs)
		}
	})

	s.derived.Store(&derivedViews{formActionSources: sources, version: version})

	return sources
}
