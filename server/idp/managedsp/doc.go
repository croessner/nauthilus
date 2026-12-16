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

// Package managedsp keeps the managed SAML service providers: service providers an operator creates, changes
// and deletes through the management API while the process runs, stored as managed resources. They follow the
// lifecycle of every managed resource; see managedresource.
//
// A service provider is named by its entity ID, which is a URL or a URN and does not fit a record key. Its
// record is kept under the SHA-256 of the canonical entity ID, so that two spellings that name one service
// provider for a login also name one record. A new entity ID is a new service provider.
//
// A managed service provider stays within the bounds of identity.saml.managed_service_providers: its URLs lie
// within the patterns of the file, it releases no attribute beyond the list of the file, and its certificate is
// stored inline. It never names a file of the server.
package managedsp
