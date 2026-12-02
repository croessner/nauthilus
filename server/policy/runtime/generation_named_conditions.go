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

package runtime

import (
	"fmt"
	"maps"
	"slices"

	"github.com/croessner/nauthilus/v4/server/policy/registry"
)

// NamedConditionKey returns the generation-wide identity of one namespace-owned named condition.
// It returns an empty string for an invalid namespace or name.
func NamedConditionKey(namespace string, name string) string {
	return ConditionMaterialKey(namespace, name)
}

// NamedConditions returns the detached namespace-owned named conditions keyed by NamedConditionKey.
func (s *BindingSet) NamedConditions() map[string]registry.NamedConditionDefinition {
	if s == nil {
		return nil
	}

	return cloneMapValues(s.namedConditions)
}

// NamedCondition resolves one named condition of a namespace in this generation. Hosts use it at build time to
// learn whether a referenced name exists and, through FactIDs, which facts it reads.
func (s *BindingSet) NamedCondition(namespace string, name string) (registry.NamedConditionDefinition, bool) {
	if s == nil {
		return registry.NamedConditionDefinition{}, false
	}

	condition, found := s.namedConditions[NamedConditionKey(namespace, name)]

	return condition, found
}

// validateNamedConditionKeys proves every prepared condition is stored under its own exact identity.
func validateNamedConditionKeys(conditions map[string]registry.NamedConditionDefinition) error {
	for key, condition := range conditions {
		if key == "" || key != NamedConditionKey(condition.Namespace(), condition.Name()) {
			return fmt.Errorf("%w: named condition %q is incomplete", ErrInvalidGenerationBinding, key)
		}
	}

	return nil
}

// validateNamedConditionMaterial resolves every condition-set and time-window reference of the named conditions.
func (s *BindingSet) validateNamedConditionMaterial() error {
	for _, key := range slices.Sorted(maps.Keys(s.namedConditions)) {
		condition := s.namedConditions[key]
		if err := s.validateConditionExpression(condition.Namespace(), condition.Expression()); err != nil {
			return fmt.Errorf(
				"%w: named condition %s/%s: %v",
				ErrInvalidGenerationBinding,
				condition.Namespace(),
				condition.Name(),
				err,
			)
		}
	}

	return nil
}
