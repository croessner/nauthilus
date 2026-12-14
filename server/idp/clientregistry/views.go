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
	"github.com/croessner/nauthilus/v4/server/config"
)

// FileViews holds what request paths derive from the file-owned clients of one identity section. It is built
// once for an immutable configuration snapshot and never follows a later change of that section; an owner whose
// configuration can change must not keep one.
type FileViews struct {
	clients           StaticClients
	formActionSources []string
}

// NewFileViews derives the views from an identity section. A nil section yields the views of an empty one.
func NewFileViews(section *config.IDPSection) *FileViews {
	if section == nil {
		section = &config.IDPSection{}
	}

	return &FileViews{
		clients:           NewStaticClients(section.OIDC.Clients),
		formActionSources: section.NativeLoopbackFormActionSources(),
	}
}

// Clients returns the index of the file clients.
func (v *FileViews) Clients() StaticClients {
	return v.clients
}

// FormActionSources returns the extra CSP form-action sources the redirect URIs of the file clients and the
// dynamic registration switch ask for. Callers must not modify the returned slice.
func (v *FileViews) FormActionSources() []string {
	return v.formActionSources
}
