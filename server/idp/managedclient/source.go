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
	"sync/atomic"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// errNotManaged answers for an identifier no managed client of the tenant carries.
var errNotManaged = fmt.Errorf("%w: no managed client", clientregistry.ErrNotFound)

// IndexSource supplies the copy of the store an instance holds, or nil while there is none.
type IndexSource func() *managedstore.Index

// Source is the owner of the managed clients of one tenant in the client registry. It answers from the copy
// of the store in memory and never asks the store itself, so an outage of the store costs no request, and an
// identifier that is not its own costs a map lookup.
type Source struct {
	index   IndexSource
	derived atomic.Pointer[derivedViews]
	tenant  string
}

// derivedViews is what the source computed from one state of the index.
type derivedViews struct {
	formActionSources []string
	version           uint64
}

var _ clientregistry.ClientResolver = (*Source)(nil)

// NewSource returns the source of a tenant. tenant is the effective tenant name.
func NewSource(tenant string, index IndexSource) *Source {
	return &Source{index: index, tenant: tenant}
}

// Resolve returns the managed client with an identifier. A deleted client and an identifier nobody holds
// answer alike.
func (s *Source) Resolve(_ context.Context, clientID string) (*config.OIDCClient, error) {
	entry, found := s.Lookup(clientID)
	if !found || entry.IsTombstone() {
		return nil, errNotManaged
	}

	return entry.Client, nil
}

// Lookup returns the entry of an identifier, which may be a tombstone, with the store revision of its record.
func (s *Source) Lookup(clientID string) (*Entry, bool) {
	entry, _, found := s.lookup(clientID)

	return entry, found
}

// lookup returns the entry of an identifier and the revision of its record.
func (s *Source) lookup(clientID string) (*Entry, int64, bool) {
	index := s.index()
	if index == nil {
		return nil, 0, false
	}

	stored, found := index.Lookup(Key(s.tenant, clientID))
	if !found {
		return nil, 0, false
	}

	entry, ok := stored.Resource.(*Entry)

	return entry, stored.Revision, ok
}

// each calls visit for every entry of the tenant in the order of the identifiers.
func (s *Source) each(visit func(clientID string, revision int64, entry *Entry)) {
	index := s.index()
	if index == nil {
		return
	}

	for _, stored := range index.List(s.tenant, KindPath) {
		if entry, ok := stored.Resource.(*Entry); ok {
			visit(stored.Key.ID, stored.Revision, entry)
		}
	}
}

// FormActionSources returns the CSP form-action sources the loopback redirect URIs of the managed clients ask
// for. A native application receives its answer on a port it picks at run time, which a browser only lets a
// form reach when the policy names the loopback host with any port. The list is computed once per state of
// the index. Callers must not modify it.
func (s *Source) FormActionSources() []string {
	index := s.index()
	if index == nil {
		return nil
	}

	version := index.Version()
	if derived := s.derived.Load(); derived != nil && derived.version == version {
		return derived.formActionSources
	}

	var sources []string

	s.each(func(_ string, _ int64, entry *Entry) {
		if !entry.IsTombstone() {
			sources = config.AppendNativeLoopbackFormActionSources(sources, entry.Client.RedirectURIs)
		}
	})

	s.derived.Store(&derivedViews{formActionSources: sources, version: version})

	return sources
}
