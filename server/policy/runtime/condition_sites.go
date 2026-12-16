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

// conditionSite is one condition expression of a generation with its namespace and the place it is authored,
// which errors name.
type conditionSite struct {
	expression registry.PolicyExpression
	namespace  string
	place      string
}

// targetConditionSites returns every scheduler guard and every rule of the policy sets the checkpoints of a
// target reach, each policy set once.
func targetConditionSites(target CompiledTarget) ([]conditionSite, error) {
	namespace := target.Target().Namespace()
	sites := make([]conditionSite, 0)

	for _, guard := range target.DomainPlan().SchedulerGuards() {
		sites = append(sites, conditionSite{
			expression: guard.Expression(), namespace: namespace,
			place: fmt.Sprintf("target %s scheduler guard %s", target.Target().String(), guard.Name()),
		})
	}

	visited := make(map[string]struct{})

	for _, checkpoint := range target.DomainPlan().Checkpoints() {
		for _, setName := range checkpoint.PolicySetIDs() {
			if _, exists := visited[setName]; exists {
				continue
			}

			visited[setName] = struct{}{}

			ruleSites, err := policySetConditionSites(target, setName)
			if err != nil {
				return nil, err
			}

			sites = append(sites, ruleSites...)
		}
	}

	return sites, nil
}

// policySetConditionSites returns the rule conditions of one policy set of a target.
func policySetConditionSites(target CompiledTarget, setName string) ([]conditionSite, error) {
	setID, err := registry.ParsePolicySetID("compiled policy set", setName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidGenerationBinding, err)
	}

	set, exists := target.LookupPolicySet(setID)
	if !exists {
		return nil, fmt.Errorf("%w: target %s lost policy set %s", ErrInvalidGenerationBinding, target.Target().String(), setName)
	}

	rules := set.Rules()
	sites := make([]conditionSite, 0, len(rules))

	for _, rule := range rules {
		sites = append(sites, conditionSite{
			expression: rule.Expression(), namespace: target.Target().Namespace(),
			place: fmt.Sprintf("target %s policy rule %s/%s", target.Target().String(), setName, rule.Name()),
		})
	}

	return sites, nil
}

// namedConditionSites returns the named conditions of the bindings in key order.
func (s *BindingSet) namedConditionSites() []conditionSite {
	sites := make([]conditionSite, 0, len(s.namedConditions))

	for _, key := range slices.Sorted(maps.Keys(s.namedConditions)) {
		condition := s.namedConditions[key]
		sites = append(sites, conditionSite{
			expression: condition.Expression(), namespace: condition.Namespace(),
			place: fmt.Sprintf("named condition %s/%s", condition.Namespace(), condition.Name()),
		})
	}

	return sites
}

// ManagedListReferences returns the sorted names of the managed lists that the rules, scheduler guards and
// named conditions of a catalog over these bindings reference.
func (s *BindingSet) ManagedListReferences(catalog *TargetCatalog) ([]string, error) {
	if s == nil || catalog == nil {
		return nil, fmt.Errorf("%w: bindings and target catalog are required", ErrInvalidGenerationBinding)
	}

	sites := s.namedConditionSites()

	for _, target := range catalog.Targets() {
		targetSites, err := targetConditionSites(target)
		if err != nil {
			return nil, err
		}

		sites = append(sites, targetSites...)
	}

	names := make(map[string]struct{})
	for _, site := range sites {
		collectListReferences(site.expression, names)
	}

	return slices.Sorted(maps.Keys(names)), nil
}

// collectListReferences adds the names of the managed lists an expression tree references.
func collectListReferences(expression registry.PolicyExpression, names map[string]struct{}) {
	for reference := range expression.AllListReferences() {
		names[reference.Name] = struct{}{}
	}
}
