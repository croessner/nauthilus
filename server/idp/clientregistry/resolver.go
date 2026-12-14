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

package clientregistry

import (
	"context"
	"errors"

	"github.com/croessner/nauthilus/v4/server/config"
)

// ErrNotFound reports that no owner knows a client ID. An owner returns it, or an error that matches it, for an
// ID it does not own; any other error means that the owner could not answer.
var ErrNotFound = errors.New("oidc client not found")

// ClientResolver resolves a client of one tenant by its ID. The resolved client names its owner through
// GetSource.
type ClientResolver interface {
	// Resolve returns the client with the given ID, or an error that matches ErrNotFound when there is none.
	Resolve(ctx context.Context, clientID string) (*config.OIDCClient, error)
}

// ResolverFunc adapts a function to ClientResolver.
type ResolverFunc func(ctx context.Context, clientID string) (*config.OIDCClient, error)

// Resolve returns the answer of the function.
func (f ResolverFunc) Resolve(ctx context.Context, clientID string) (*config.OIDCClient, error) {
	return f(ctx, clientID)
}

// LookupFunc adapts a lookup function to StaticClients.
type LookupFunc func(clientID string) (*config.OIDCClient, bool)

// Lookup returns the file client the function finds.
func (f LookupFunc) Lookup(clientID string) (*config.OIDCClient, bool) {
	return f(clientID)
}

// resolver asks the file clients first and the other owners in their order.
type resolver struct {
	file   StaticClients
	owners []ClientResolver
}

// NewResolver returns the resolver over the file clients and the other owners. The file wins: an owner is not
// asked for an ID a file client carries. An owner must answer ErrNotFound for an ID that cannot be its own
// without consulting its store, because the first owner that cannot answer ends the resolution. Neither the
// file clients nor an owner may be nil.
func NewResolver(file StaticClients, owners ...ClientResolver) ClientResolver {
	return &resolver{file: file, owners: owners}
}

// Resolve returns the file client with the ID, else the client of the first owner that knows it. When no owner
// does, the error is the one of the owner asked last, so its detail is kept; it matches ErrNotFound.
func (r *resolver) Resolve(ctx context.Context, clientID string) (*config.OIDCClient, error) {
	if client, ok := r.file.Lookup(clientID); ok {
		return client, nil
	}

	notFound := ErrNotFound

	for _, owner := range r.owners {
		client, err := owner.Resolve(ctx, clientID)
		if err == nil && client != nil {
			return client, nil
		}

		if err == nil {
			continue
		}

		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}

		notFound = err
	}

	return nil, notFound
}
