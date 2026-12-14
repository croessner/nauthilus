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

package core

import (
	"slices"

	"github.com/croessner/nauthilus/v4/server/config"
)

// OIDCClientFacts are the facts about the OIDC client of a request that policy scripts and plugins may read. The
// protocol path that resolved the client hands them to the auth pipeline, which looks clients up without store
// I/O and so sees only those of the configuration file on its own.
type OIDCClientFacts struct {
	AllowedScopes     []string
	AllowedGrantTypes []string
	ClientID          string
	Name              string
	// Source names the owner of the client: the configuration file, the managed store, or dynamic registration.
	Source string
}

// NewOIDCClientFacts describes a resolved client; no client has no facts.
func NewOIDCClientFacts(client *config.OIDCClient) *OIDCClientFacts {
	if client == nil {
		return nil
	}

	return &OIDCClientFacts{
		AllowedScopes:     slices.Clone(client.GetAllowedScopes()),
		AllowedGrantTypes: slices.Clone(client.GetGrantTypes()),
		ClientID:          client.ClientID,
		Name:              client.Name,
		Source:            string(client.GetSource()),
	}
}

// Clone returns a detached copy; no facts stay no facts.
func (f *OIDCClientFacts) Clone() *OIDCClientFacts {
	if f == nil {
		return nil
	}

	clone := *f
	clone.AllowedScopes = slices.Clone(f.AllowedScopes)
	clone.AllowedGrantTypes = slices.Clone(f.AllowedGrantTypes)

	return &clone
}

// OIDCClientFacts returns the facts of the client the request names, as a copy the caller owns: those of a file
// client of the request tenant, and for a client the file does not know those that the protocol path or an edge
// handed over for exactly that client. The file comes first, so that no peer replaces what this instance knows
// about one of its own clients. Facts about another client are never used, and a request without a client has
// none.
func (a *AuthState) OIDCClientFacts() *OIDCClientFacts {
	if a == nil || a.Request.OIDCCID == "" {
		return nil
	}

	if client := a.findOIDCClient(a.Request.OIDCCID); client != nil {
		return NewOIDCClientFacts(client)
	}

	if handed := a.Runtime.OIDCClient; handed != nil && handed.ClientID == a.Request.OIDCCID {
		return handed.Clone()
	}

	return nil
}
