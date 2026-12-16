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
	"strings"

	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
)

// ValidateConditionReference proves that the condition material one authored reference names is available in
// its namespace and carries the kind the predicate reads. A managed list reference names no material: its list
// lives in the managed resource store and is read while a decision is evaluated.
func ValidateConditionReference(
	namespace string,
	reference string,
	kind decision.ValueKind,
	conditionSets map[string][]decision.Value,
	timeWindows map[string]CompiledTimeWindow,
) error {
	if registry.IsListReference(reference) {
		return nil
	}

	key := ConditionMaterialKey(namespace, reference)
	if key == "" {
		return fmt.Errorf("condition reference %s has an invalid namespace", reference)
	}

	if strings.HasPrefix(reference, registry.TimeWindowReferencePrefix) {
		if _, exists := timeWindows[key]; !exists {
			return fmt.Errorf("time-window reference %s is unavailable", reference)
		}

		return nil
	}

	values, exists := conditionSets[key]
	if !exists || len(values) == 0 {
		return fmt.Errorf("condition-set reference %s is unavailable", reference)
	}

	for _, value := range values {
		if value.Kind() != kind {
			return fmt.Errorf("condition-set reference %s has value kind %s, want %s", reference, value.Kind(), kind)
		}
	}

	return nil
}
