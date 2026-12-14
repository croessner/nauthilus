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

// Package managedstore keeps the resources that administrators manage through the management API: records in a
// revisioned store, read through a repository that hides the store, validated by the kind they belong to and
// held in an in-memory index that a synchronizer keeps current. Nothing in this package knows etcd; the store
// behind the repository lives in a package of its own, and tests use the in-memory repository.
package managedstore
