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

// Package clientregistry holds the views of the OIDC clients an identity section configures. Readers look
// clients up through these views instead of walking the configured list themselves, so the place a client comes
// from stays the concern of one package.
package clientregistry

import (
	"github.com/croessner/nauthilus/v4/server/config"
)

// StaticClients is the synchronous, snapshot-bound view of the file-owned OIDC clients of one identity
// section. It serves the call sites that must only ever see file clients, and every reader that needs no
// store access.
type StaticClients interface {
	// Lookup returns the file client with the given ID. The pointer stays valid for the configuration snapshot.
	Lookup(clientID string) (*config.OIDCClient, bool)
}

// staticClients indexes the clients of one section by ID.
type staticClients struct {
	byID map[string]*config.OIDCClient
}

// NewStaticClients indexes clients by ID with pointers into the given slice. The index is valid for as long as
// the slice is not changed, so it belongs to an immutable configuration snapshot. Configuration validation
// keeps the IDs unique; of two clients that share an ID anyway, the first one stays the one a lookup returns.
func NewStaticClients(clients []config.OIDCClient) StaticClients {
	index := &staticClients{byID: make(map[string]*config.OIDCClient, len(clients))}

	for position := range clients {
		client := &clients[position]

		if _, taken := index.byID[client.ClientID]; !taken {
			index.byID[client.ClientID] = client
		}
	}

	return index
}

// Lookup returns the file client with the given ID.
func (s *staticClients) Lookup(clientID string) (*config.OIDCClient, bool) {
	client, ok := s.byID[clientID]

	return client, ok
}

// Find returns the first client of the list with the given ID by scanning it. It serves a reader that has no
// index for the configuration snapshot it looks at; the result is the one an index of the same list returns.
func Find(clients []config.OIDCClient, clientID string) (*config.OIDCClient, bool) {
	for position := range clients {
		if clients[position].ClientID == clientID {
			return &clients[position], true
		}
	}

	return nil, false
}
