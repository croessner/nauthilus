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

package registry

import (
	"errors"
	"slices"

	"github.com/croessner/nauthilus/v4/server/policy/internal/identifier"
)

// ErrInvalidNamedCondition identifies incomplete namespace-owned named condition metadata.
var ErrInvalidNamedCondition = errors.New("invalid policy named condition")

// NamedConditionDefinitionInput carries one namespace-owned named condition into its constructor.
type NamedConditionDefinitionInput struct {
	Expression PolicyExpression
	Path       string
	Namespace  string
	Name       string
}

// NamedConditionDefinition is one immutable namespace-owned condition that a host evaluates by name.
// It uses the scheduler-guard condition language, so record quantifiers are excluded and evaluation is tri-state.
type NamedConditionDefinition struct {
	expression PolicyExpression
	factIDs    []string
	path       string
	namespace  string
	name       string
}

// NewNamedConditionDefinition validates and owns one named condition.
func NewNamedConditionDefinition(input NamedConditionDefinitionInput) (NamedConditionDefinition, error) {
	if input.Path == "" || !identifier.Namespace(input.Namespace) || !identifier.Action(input.Name) ||
		!input.Expression.Valid() || !schedulerExpressionSupported(input.Expression) {
		return NamedConditionDefinition{}, newValidationError(
			ErrInvalidNamedCondition,
			input.Path,
			input.Name,
			"must declare an exact source path, namespace, local name, and a condition without record quantifiers",
		)
	}

	expression := input.Expression.clone()

	return NamedConditionDefinition{
		expression: expression, factIDs: expressionFactIDs(expression),
		path: input.Path, namespace: input.Namespace, name: input.Name,
	}, nil
}

// Path returns the configuration-owned condition source path.
func (d NamedConditionDefinition) Path() string {
	return d.path
}

// Namespace returns the exact owning policy namespace.
func (d NamedConditionDefinition) Namespace() string {
	return d.namespace
}

// Name returns the exact namespace-local condition identity.
func (d NamedConditionDefinition) Name() string {
	return d.name
}

// Expression returns the detached immutable condition.
func (d NamedConditionDefinition) Expression() PolicyExpression {
	return d.expression.clone()
}

// FactIDs returns the sorted unique fact identities the condition reads, so a host can prove at build time
// that each one is produced before it evaluates the condition.
func (d NamedConditionDefinition) FactIDs() []string {
	return slices.Clone(d.factIDs)
}

// Equal reports exact immutable named-condition equality.
func (d NamedConditionDefinition) Equal(other NamedConditionDefinition) bool {
	return d.path == other.path && d.namespace == other.namespace && d.name == other.name &&
		d.expression.Equal(other.expression)
}

// expressionFactIDs collects the sorted unique fact identities read by attribute leaves.
func expressionFactIDs(expression PolicyExpression) []string {
	var result []string

	var collect func(PolicyExpression)

	collect = func(current PolicyExpression) {
		if current.Kind() == ExpressionKindAttribute {
			result = append(result, current.FactID())

			return
		}

		for _, child := range current.Children() {
			collect(child)
		}
	}

	collect(expression)
	slices.Sort(result)

	return slices.Compact(result)
}
