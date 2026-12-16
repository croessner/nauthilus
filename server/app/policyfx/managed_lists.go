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

package policyfx

import (
	"context"
	"fmt"

	"github.com/croessner/nauthilus/v4/server/managedlist"
	decisionservice "github.com/croessner/nauthilus/v4/server/policy/decision/service"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// policyListTypes maps the content a policy operator reads to the type of managed list that holds it.
var policyListTypes = map[decisionservice.ManagedListKind]managedlist.Type{
	decisionservice.ManagedListStrings:  managedlist.TypeStrings,
	decisionservice.ManagedListNetworks: managedlist.TypeNetworks,
}

// policyListSource answers the @list references of the policy from the managed lists.
type policyListSource struct {
	lists managedlist.Resolver
}

// ManagedList returns the live list of a name when it holds the content the operator reads.
func (s policyListSource) ManagedList(name string, kind decisionservice.ManagedListKind) (decisionservice.ManagedListMembers, bool) {
	listType, known := policyListTypes[kind]
	if !known {
		return nil, false
	}

	list, found := s.lists.Resolve(managedlist.ConsumerPolicy, name, listType)
	if !found {
		return nil, false
	}

	return list, true
}

// managedListGenerationValidator rejects a generation whose conditions reference managed lists while the
// configuration has them off: every such rule would leave its decision indeterminate.
type managedListGenerationValidator struct{}

// Validate checks the managed list references of the rules, scheduler guards and named conditions.
func (managedListGenerationValidator) Validate(_ context.Context, generation *policyruntime.Generation) error {
	if generation == nil {
		return policyruntime.ErrInvalidGeneration
	}

	if managedlist.EnabledIn(generation.Config()) {
		return nil
	}

	names, err := generation.Bindings().ManagedListReferences(generation.TargetCatalog())
	if err != nil {
		return err
	}

	if len(names) > 0 {
		return fmt.Errorf("%w: the policy references the managed list %q, but auth.controls.managed_lists is off",
			policyruntime.ErrInvalidGeneration, names[0])
	}

	return nil
}

// WithManagedLists lets the policy read its @list references from the managed lists. Without it, a rule over a
// managed list leaves its decision indeterminate.
func WithManagedLists(lists managedlist.Resolver) CoordinatorOption {
	return func(coordinator *Coordinator) {
		if lists != nil {
			coordinator.lists = policyListSource{lists: lists}
		}
	}
}

// managedListPolicyReference is the place the status names for the references of the policy.
const managedListPolicyReference = "policy"

// ManagedListStatus returns the status of the managed lists for the configuration status: the references of the
// active generation, in its auth controls and its policy, to lists that do not exist. It is nil when the process
// has managed lists off.
func ManagedListStatus(store *policyruntime.GenerationStore, lists *managedlist.Service) managedlist.StatusSource {
	if store == nil || !lists.Enabled() {
		return nil
	}

	return func() (managedlist.Status, bool) {
		active := store.Active()
		if active == nil {
			return managedlist.Status{}, false
		}

		return lists.Status(activeManagedListReferences(active)), true
	}
}

// activeManagedListReferences returns the names of the lists a generation references, by place: the paths of
// its auth controls and the policy.
func activeManagedListReferences(generation *policyruntime.Generation) map[string][]string {
	references := make(map[string][]string)
	if configured, ok := generation.Config().(interface{ ManagedListReferences() map[string][]string }); ok {
		references = configured.ManagedListReferences()
	}

	// A published generation passed this traversal during its validation, so it cannot fail here.
	if names, err := generation.Bindings().ManagedListReferences(generation.TargetCatalog()); err == nil && len(names) > 0 {
		references[managedListPolicyReference] = names
	}

	return references
}
