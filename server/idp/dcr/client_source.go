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

package dcr

import (
	"context"
	"strings"

	"github.com/croessner/nauthilus/v4/server/config"
)

// ClientSource is the owner of dynamically registered clients in the client registry: it resolves a client ID
// of the registration prefix from the repository under the registration policy in force.
type ClientSource struct {
	repository *Repository
	section    func() *config.IDPSection
}

// NewClientSource returns the source over a repository. section supplies the identity section whose
// registration policy and MFA levels apply; it is asked on every resolution, so the source follows a
// configuration that its owner reads per call.
func NewClientSource(repository *Repository, section func() *config.IDPSection) *ClientSource {
	return &ClientSource{repository: repository, section: section}
}

// Resolve returns the client of a registration record. An ID outside the registration prefix, and every ID
// while registration is switched off, is not owned here and costs no store access.
func (s *ClientSource) Resolve(ctx context.Context, clientID string) (*config.OIDCClient, error) {
	section := s.section()
	registration := section.OIDC.DynamicClientRegistration

	if !registration.Enabled || !strings.HasPrefix(clientID, ClientIDPrefix) {
		return nil, ErrNotFound
	}

	record, err := s.repository.Get(ctx, clientID)
	if err != nil {
		return nil, err
	}

	return NewRuntimePolicy(registration, section.GetMFAPolicyLevels()).Resolve(record)
}
