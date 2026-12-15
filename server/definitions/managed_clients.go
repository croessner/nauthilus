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

package definitions

import "time"

const (
	// ScopeNauthilusPrefix starts every scope of Nauthilus itself, which guard its own API.
	ScopeNauthilusPrefix = "nauthilus:"

	// MetricLabelManagedClients is the client label value that all managed OIDC clients share, so that clients
	// created through the management API do not grow the label set.
	MetricLabelManagedClients = "managed"

	// OIDCAuthorizationCodeLifetime is how long a stored authorization code can be redeemed.
	OIDCAuthorizationCodeLifetime = 10 * time.Minute

	// ManagedClientClockTolerance is how far the clocks of two instances may differ before a token that one
	// instance issued right after a client was created looks older than the client to the other.
	ManagedClientClockTolerance = time.Minute

	// ManagedClientMinimumDeletionGrace is the shortest time the identifier of a deleted managed client stays
	// unusable. It outlasts an authorization code and the clock tolerance: whatever a deleted client was given
	// shortly before its end has expired, or lies further before the creation of a new client than the tolerance
	// of the creation time check admits.
	ManagedClientMinimumDeletionGrace = OIDCAuthorizationCodeLifetime + ManagedClientClockTolerance
)
