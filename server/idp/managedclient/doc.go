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

// Package managedclient keeps OIDC clients as managed resources: created, changed and removed through the
// management API, stored in the managed resource store, and resolved from the copy every instance holds in
// memory.
//
// A managed client is a restricted client. Its record carries only what the API may set; everything that
// grants a privilege or makes the server read a file or release a backend attribute stays with the
// configuration file, either as a setting of the file's own clients or as a bound in
// identity.oidc.managed_clients. A record is checked with the same rules when the API writes it and when an
// instance reads it from the store, because store content is not trusted input.
//
// Deleting a client leaves a tombstone for a grace period. The identifier cannot be used again during that
// time, and a client created under it later carries a creation time: nothing issued before that time belongs
// to the new client (config.OIDCClient.OwnsStateFrom). That rule, and not a sweep through the runtime state,
// is what ends the tokens and consents of a deleted client.
package managedclient
