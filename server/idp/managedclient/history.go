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

import "github.com/croessner/nauthilus/v4/server/idp/managedresource"

// SecretChange says what a write did to the secret of a client. The history keeps no digest, only this.
type SecretChange = managedresource.CredentialChange

const (
	// SecretSet reports that the write gave the client a new secret.
	SecretSet = managedresource.CredentialSet

	// SecretKept reports that the client kept the secret it held.
	SecretKept = managedresource.CredentialKept

	// SecretNone reports that the client holds no secret after the write.
	SecretNone = managedresource.CredentialNone
)

// HistoryEntry is one version in the history of a client: when and by whom it was written, by which operation,
// what the write did to the secret, and the settings it stored. The settings carry no digest; the entry of a
// deletion carries none at all. A rollback stores the settings of a version as a replace would, so the client
// keeps its secret and its creation time, a version without a secret drops the secret, and a version that needs
// one while the client holds none gets a generated one, returned once.
type HistoryEntry = managedresource.HistoryEntry[Resource]
