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

// Package managedlist keeps the managed lists: named lists of strings, networks or domains that an operator
// creates, changes and deletes through the management API while the process runs, stored as managed resources.
// They follow the lifecycle of every managed resource; see managedresource.
//
// A list is global, like the controls that read it, so it belongs to the default tenant. The policy references
// a list as @list.<name>, the brute-force allowlists and the relay domains by its name; the file keeps the
// reference and the store the content, which changes without a reload. A consumer that finds no list under a
// name, or one of another type, stays on the safe side: the policy cannot decide, an allowlist admits nothing
// and the relay domains know no domain.
package managedlist
