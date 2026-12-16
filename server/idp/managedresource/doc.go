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

// Package managedresource is the lifecycle every kind of managed resource shares: records in the managed
// resource store that the management API creates, replaces and deletes, with a tombstone for a grace period
// after a delete, a history of the versions a record had, a rollback to one of them, an export and an import of
// all records of a tenant, and a copy of the store that every instance answers from.
//
// A kind supplies what is its own through Spec and Rules: the record type, the rules a record keeps, the object
// the protocol paths use, and how a credential the record holds is kept out of views and histories. The kind's
// own package wraps Service with the operations only it has, such as setting a secret.
package managedresource
