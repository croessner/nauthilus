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

package managedresource

import (
	"errors"
	"fmt"
	"time"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// ProblemKind says why an operation on a managed resource did not happen.
type ProblemKind string

const (
	// ProblemDisabled reports that the kind is off for the tenant, or that the tenant does not exist.
	ProblemDisabled ProblemKind = "disabled"

	// ProblemInvalid reports a resource that breaks rules; Fields lists them.
	ProblemInvalid ProblemKind = "invalid"

	// ProblemOwned reports an identifier that another owner holds; Owner names it. Only its owner changes a
	// resource.
	ProblemOwned ProblemKind = "owned"

	// ProblemExists reports a managed resource that is already there.
	ProblemExists ProblemKind = "exists"

	// ProblemDeleted reports an identifier of a deleted resource that is not free before FreeAt.
	ProblemDeleted ProblemKind = "deleted"

	// ProblemNotFound reports that no resource carries the identifier.
	ProblemNotFound ProblemKind = "not_found"

	// ProblemStale reports that the record changed since the revision the caller named.
	ProblemStale ProblemKind = "stale"

	// ProblemUnavailable reports that the store could not answer. A write may or may not have happened.
	ProblemUnavailable ProblemKind = "unavailable"

	// ProblemClaimed reports a resource that claims a name the configuration file or another resource holds;
	// Fields lists the claims.
	ProblemClaimed ProblemKind = "claimed"

	// ProblemForbidden reports a resource that would carry a right the caller does not hold; Fields lists
	// where.
	ProblemForbidden ProblemKind = "forbidden"
)

// Problem is the error of every operation of the lifecycle.
type Problem struct {
	FreeAt time.Time
	Err    error
	Kind   ProblemKind
	Owner  Owner
	Fields []FieldError
}

// Error describes the problem without any value of a resource.
func (p *Problem) Error() string {
	switch {
	case p.Err != nil:
		return fmt.Sprintf("managed resource: %s: %v", p.Kind, p.Err)
	case len(p.Fields) > 0:
		return fmt.Sprintf("managed resource: %s: %s", p.Kind, p.Fields[0].Error())
	}

	return "managed resource: " + string(p.Kind)
}

// Unwrap returns the error of the store behind the problem.
func (p *Problem) Unwrap() error {
	return p.Err
}

// NewProblem returns a problem of a kind.
func NewProblem(kind ProblemKind) *Problem {
	return &Problem{Kind: kind}
}

// Invalid returns the problem of a resource that breaks rules.
func Invalid(fields ...FieldError) *Problem {
	return &Problem{Kind: ProblemInvalid, Fields: fields}
}

// Forbidden returns the problem of a resource that would carry rights the caller does not hold.
func Forbidden(fields ...FieldError) *Problem {
	return &Problem{Kind: ProblemForbidden, Fields: fields}
}

// OwnedByFile returns the problem of an identifier a resource of the configuration file holds.
func OwnedByFile() *Problem {
	return &Problem{Kind: ProblemOwned, Owner: OwnerFile}
}

// IsProblem reports whether an error is a problem of a kind.
func IsProblem(err error, kind ProblemKind) bool {
	var failed *Problem

	return errors.As(err, &failed) && failed.Kind == kind
}

// FieldError names one field of a resource that breaks a rule. Detail describes the rule and never repeats a
// value of the resource: it ends up in logs and in the status of every instance.
type FieldError struct {
	Field  string
	Detail string
}

// Error returns the field and the rule it breaks.
func (e FieldError) Error() string {
	return e.Field + ": " + e.Detail
}

// Findings collects the field errors of one check.
type Findings []FieldError

// Add records a broken rule for a field.
func (f *Findings) Add(field, detail string) {
	*f = append(*f, FieldError{Field: field, Detail: detail})
}

// storeProblem turns an error of the store into the problem a caller acts on. tooLarge is the finding of a
// record the store cannot take.
func storeProblem(err error, tooLarge FieldError) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, managedstore.ErrNotFound), errors.Is(err, managedstore.ErrInvalidKey):
		// An identifier that fits no record key names no resource; a create never gets here with one.
		return NewProblem(ProblemNotFound)
	case errors.Is(err, managedstore.ErrExists):
		return NewProblem(ProblemExists)
	case errors.Is(err, managedstore.ErrRevisionMismatch), errors.Is(err, managedstore.ErrLinkedChanged):
		// A linked record that kept changing over every attempt is a change in between like any other.
		return NewProblem(ProblemStale)
	case errors.Is(err, managedstore.ErrValueTooLarge):
		return Invalid(tooLarge)
	}

	return &Problem{Kind: ProblemUnavailable, Err: err}
}
