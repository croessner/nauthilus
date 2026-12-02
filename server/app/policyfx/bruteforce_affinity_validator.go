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
	"slices"

	"github.com/croessner/nauthilus/v4/server/config"
	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// affinityFactsConfigPath names the configuration the affinity validation reports on.
const affinityFactsConfigPath = "auth.controls.brute_force.affinity.facts"

// affinityBackendProviders are the providers that verify credentials. Each of them decides a ban hit that still waits
// for its facts before any credential work, so the first one is the latest point of every affinity decision.
var affinityBackendProviders = []string{
	policy.AuthnProviderBackend,
	policy.AuthnProviderLDAPBackend,
	policy.AuthnProviderLuaBackend,
	policy.AuthnProviderPluginBackendOrder,
}

// bruteForceAffinityGenerationValidator rejects a generation whose policy cannot serve the configured affinity facts.
// A ban hit with known fact values waits until the gate or, at the latest, the first backend decides it, so every fact
// must be visible by the earliest of the two; a fact a client can choose would let an attacker pass the ban.
type bruteForceAffinityGenerationValidator struct{}

// Validate checks every configured affinity fact against every target that schedules the brute-force check.
func (bruteForceAffinityGenerationValidator) Validate(_ context.Context, generation *policyruntime.Generation) error {
	if generation == nil {
		return policyruntime.ErrInvalidGeneration
	}

	section := generation.Config().GetBruteForce()
	if !section.IsAffinityEnabled() || len(section.GetAffinityFacts()) == 0 {
		return nil
	}

	check := affinityFactCheck{facts: section.GetAffinityFacts(), bindings: generation.Bindings()}

	if err := check.validateConditions(); err != nil {
		return fmt.Errorf("%w: %s: %v", policyruntime.ErrInvalidGeneration, affinityFactsConfigPath, err)
	}

	for _, target := range generation.TargetCatalog().Targets() {
		if err := check.validateTarget(target); err != nil {
			return fmt.Errorf("%w: %s: target %s: %v",
				policyruntime.ErrInvalidGeneration, affinityFactsConfigPath, target.Target(), err)
		}
	}

	return nil
}

// affinityFactCheck validates the configured affinity facts against one generation.
type affinityFactCheck struct {
	bindings *policyruntime.BindingSet
	facts    []config.BruteForceAffinityFact
}

// validateConditions proves that every referenced named condition exists in the authn namespace.
func (c affinityFactCheck) validateConditions() error {
	for _, fact := range c.facts {
		if fact.When == "" {
			continue
		}

		if _, found := c.bindings.NamedCondition(policy.AuthnNamespace, fact.When); !found {
			return fmt.Errorf("fact %s: named condition %q is not defined in namespace %s",
				fact.Fact, fact.When, policy.AuthnNamespace)
		}
	}

	return nil
}

// validateTarget checks every fact of one target that runs the brute-force check against its earliest affinity
// decision point.
func (c affinityFactCheck) validateTarget(target policyruntime.CompiledTarget) error {
	order := newAffinityScheduleOrder(target)

	bruteForce, scheduled := order.slot(policy.AuthnProviderBruteForce)
	if !scheduled {
		return nil
	}

	decisionPoint, found, err := order.decisionPoint(bruteForce)
	if err != nil || !found {
		return err
	}

	for _, fact := range c.facts {
		if err = c.validateFact(target, order, decisionPoint, fact); err != nil {
			return err
		}
	}

	return nil
}

// validateFact checks that one fact is a declared, server-observed scalar that a provider produces before the decision
// point, and that the facts of its condition are not produced only after it.
func (c affinityFactCheck) validateFact(
	target policyruntime.CompiledTarget,
	order affinityScheduleOrder,
	decisionPoint affinityScheduleSlot,
	fact config.BruteForceAffinityFact,
) error {
	schema, declared := target.Schema().LookupFact(fact.Fact)
	if !declared {
		return fmt.Errorf("fact %s is not declared", fact.Fact)
	}

	if kind := schema.Kind(); kind != decision.ValueKindInteger && kind != decision.ValueKindString {
		return fmt.Errorf("fact %s has kind %s; only integer and string facts are supported", fact.Fact, kind)
	}

	if provenance := schema.Provenance(); provenance != registry.FactProvenanceServerObserved {
		return fmt.Errorf("fact %s has provenance %q; only %q facts are supported",
			fact.Fact, provenance, registry.FactProvenanceServerObserved)
	}

	if producers := order.producers(fact.Fact); !order.anyBefore(producers, decisionPoint) {
		return fmt.Errorf("fact %s is not produced by a provider scheduled before %s, where the affinity is decided",
			fact.Fact, decisionPoint.provider)
	}

	if fact.When == "" {
		return nil
	}

	condition, _ := c.bindings.NamedCondition(policy.AuthnNamespace, fact.When)

	for _, conditionFact := range condition.FactIDs() {
		if producers := order.producers(conditionFact); len(producers) > 0 && !order.anyBefore(producers, decisionPoint) {
			return fmt.Errorf("fact %s: condition %q reads %s, which is produced only after %s, where the affinity is decided",
				fact.Fact, fact.When, conditionFact, decisionPoint.provider)
		}
	}

	return nil
}

// affinityScheduleSlot is the first scheduled position of one provider in a target's domain plan.
type affinityScheduleSlot struct {
	provider       string
	checkpointRank int
	position       int
}

// affinityScheduleOrder is the flattened provider order of one target's domain plan as the scheduler runs it.
type affinityScheduleOrder struct {
	target policyruntime.CompiledTarget
	slots  map[string]affinityScheduleSlot
}

// newAffinityScheduleOrder records the first slot of every provider in checkpoint order and, within a checkpoint, in
// the scheduler's dependency-level order, which keeps independent instances in declaration order.
func newAffinityScheduleOrder(target policyruntime.CompiledTarget) affinityScheduleOrder {
	order := affinityScheduleOrder{target: target, slots: make(map[string]affinityScheduleSlot)}
	position := 0

	for rank, checkpoint := range target.DomainPlan().Checkpoints() {
		for index := range checkpoint.ScheduledProviderInstanceCount() {
			instance, _ := checkpoint.ScheduledProviderInstance(index)
			if _, seen := order.slots[instance.Use()]; !seen {
				order.slots[instance.Use()] = affinityScheduleSlot{
					provider: instance.Use(), checkpointRank: rank, position: position,
				}
			}

			position++
		}
	}

	return order
}

// slot returns the first scheduled position of one provider.
func (o affinityScheduleOrder) slot(providerID string) (affinityScheduleSlot, bool) {
	slot, found := o.slots[providerID]

	return slot, found
}

// decisionPoint returns the earliest slot that decides a deferred ban hit: the affinity gate or the first backend,
// whichever the scheduler runs first. A gate scheduled before the brute-force check could never see a deferred ban hit.
func (o affinityScheduleOrder) decisionPoint(bruteForce affinityScheduleSlot) (affinityScheduleSlot, bool, error) {
	earliest, found := o.slot(policy.AuthnProviderBruteForceAffinity)
	if found && earliest.position < bruteForce.position {
		return earliest, true, fmt.Errorf("the %s provider runs before %s", policy.AuthnProviderBruteForceAffinity,
			policy.AuthnProviderBruteForce)
	}

	for _, backend := range affinityBackendProviders {
		if slot, scheduled := o.slot(backend); scheduled && (!found || slot.position < earliest.position) {
			earliest, found = slot, true
		}
	}

	return earliest, found, nil
}

// producers returns the scheduled slots of every provider of the target that declares the fact as output.
func (o affinityScheduleOrder) producers(factID string) map[string]affinityScheduleSlot {
	result := make(map[string]affinityScheduleSlot)

	for _, providerID := range o.target.ProviderIDs() {
		slot, scheduled := o.slots[providerID]
		if !scheduled {
			continue
		}

		provider, found := o.target.LookupProvider(providerID)
		if found && providerProduces(provider, factID) {
			result[providerID] = slot
		}
	}

	return result
}

// anyBefore reports whether one producer's facts are visible at the decision point: a host-prepared source writes
// request attributes that later providers read, while evaluator output is visible only from the next checkpoint on.
func (o affinityScheduleOrder) anyBefore(producers map[string]affinityScheduleSlot, decisionPoint affinityScheduleSlot) bool {
	for providerID, slot := range producers {
		if o.target.HostPreparesProvider(providerID) {
			if slot.position < decisionPoint.position {
				return true
			}

			continue
		}

		if slot.checkpointRank < decisionPoint.checkpointRank {
			return true
		}
	}

	return false
}

// providerProduces reports whether a provider declares the fact among its produced facts or typed outputs.
func providerProduces(provider registry.ProviderDefinition, factID string) bool {
	if slices.Contains(provider.ProducedFacts(), factID) {
		return true
	}

	return slices.ContainsFunc(provider.Outputs(), func(output registry.ProviderFactOutput) bool {
		return output.ID() == factID
	})
}
