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

package authdto

import "slices"

// OIDCClientFacts are the facts about the OIDC client of a request that policy scripts and plugins may read. The
// side that resolved the client hands them on: the IdP protocol path to the auth pipeline, and an edge to its
// authority, which both look clients up without store I/O and so see only those of their configuration file.
type OIDCClientFacts struct {
	AllowedScopes     []string
	AllowedGrantTypes []string
	ClientID          string
	Name              string
	// Source names the owner of the client: the configuration file, the managed store, or dynamic registration.
	Source string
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
