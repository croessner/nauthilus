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

// The problems of managed clients are those of every managed resource.
type (
	// ProblemKind says why an operation on a managed client did not happen.
	ProblemKind = managedresource.ProblemKind

	// Problem is the error of every operation of the service.
	Problem = managedresource.Problem

	// FieldError names one field of a client that breaks a rule.
	FieldError = managedresource.FieldError
)

// The kinds of problems, as every managed resource reports them.
const (
	ProblemDisabled    = managedresource.ProblemDisabled
	ProblemInvalid     = managedresource.ProblemInvalid
	ProblemOwned       = managedresource.ProblemOwned
	ProblemExists      = managedresource.ProblemExists
	ProblemDeleted     = managedresource.ProblemDeleted
	ProblemNotFound    = managedresource.ProblemNotFound
	ProblemStale       = managedresource.ProblemStale
	ProblemUnavailable = managedresource.ProblemUnavailable
	ProblemForbidden   = managedresource.ProblemForbidden
	ProblemClaimed     = managedresource.ProblemClaimed
)
