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
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

// Kind is the resource kind of managed OIDC clients. An instance registers it so that its copy of the store
// keeps the records of the kind, checked with the rules of the tenant each record belongs to.
type Kind = managedresource.Kind[Resource, *config.OIDCClient]

// NewKind returns the kind over the rules of a configuration. A record of a tenant that has managed clients off
// is refused, and so is a record whose identifier a client of the file holds: the file wins, and the record is
// reported as shadowed instead of failing the start.
func NewKind(rules RuleSet) *Kind {
	return managedresource.NewKind[Resource, *config.OIDCClient](clientSpec{}, rules.lifecycle())
}

// NewResourceClaimKind returns the store kind of the claim records of resource indicators. An instance registers
// it beside the kind of the clients, so that its copy of the store knows who owns an indicator.
func NewResourceClaimKind() managedresource.ClaimKind {
	return managedresource.NewClaimKind(ResourceClaimsPath)
}
