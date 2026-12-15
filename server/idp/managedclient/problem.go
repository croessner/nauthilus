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
	"fmt"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
)

// ProblemKind says why an operation on a managed client did not happen.
type ProblemKind string

const (
	// ProblemDisabled reports that managed clients are off for the tenant, or that the tenant does not exist.
	ProblemDisabled ProblemKind = "disabled"

	// ProblemInvalid reports a client that breaks rules; Fields lists them.
	ProblemInvalid ProblemKind = "invalid"

	// ProblemOwned reports an identifier that another owner holds; Owner names it. Only its owner changes a
	// client.
	ProblemOwned ProblemKind = "owned"

	// ProblemExists reports a managed client that is already there.
	ProblemExists ProblemKind = "exists"

	// ProblemDeleted reports an identifier of a deleted client that is not free before FreeAt.
	ProblemDeleted ProblemKind = "deleted"

	// ProblemNotFound reports that no client carries the identifier.
	ProblemNotFound ProblemKind = "not_found"

	// ProblemStale reports that the record changed since the revision the caller named.
	ProblemStale ProblemKind = "stale"

	// ProblemUnavailable reports that the store could not answer. A write may or may not have happened.
	ProblemUnavailable ProblemKind = "unavailable"
)

// Problem is the error of every operation of the service.
type Problem struct {
	FreeAt time.Time
	Err    error
	Kind   ProblemKind
	Owner  config.OIDCClientSource
	Fields []FieldError
}

// Error describes the problem without any value of a client.
func (p *Problem) Error() string {
	switch {
	case p.Err != nil:
		return fmt.Sprintf("managed client: %s: %v", p.Kind, p.Err)
	case len(p.Fields) > 0:
		return fmt.Sprintf("managed client: %s: %s", p.Kind, p.Fields[0].Error())
	}

	return "managed client: " + string(p.Kind)
}

// Unwrap returns the error of the store behind the problem.
func (p *Problem) Unwrap() error {
	return p.Err
}

// problem returns a problem of a kind.
func problem(kind ProblemKind) *Problem {
	return &Problem{Kind: kind}
}

// invalid returns the problem of a client that breaks rules.
func invalid(fields ...FieldError) *Problem {
	return &Problem{Kind: ProblemInvalid, Fields: fields}
}
