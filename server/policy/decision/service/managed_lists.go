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

package service

import (
	"sync"

	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
)

// ManagedListKind is the content a policy operator reads from a managed list.
type ManagedListKind uint8

const (
	// ManagedListStrings is the content in and not_in read: exact strings.
	ManagedListStrings ManagedListKind = iota + 1

	// ManagedListNetworks is the content cidr_contains reads: addresses and networks.
	ManagedListNetworks
)

// ManagedListMembers answers whether a fact value is a member of one managed list.
type ManagedListMembers interface {
	Contains(value string) bool
}

// ManagedListSource resolves the live managed list of a name while a decision is evaluated. It reports false
// when no list has the name or the list holds another kind of content.
type ManagedListSource interface {
	ManagedList(name string, kind ManagedListKind) (ManagedListMembers, bool)
}

// RuntimeApplicationOption adjusts the evaluator that the application preparation slot builds.
type RuntimeApplicationOption func(*runtimeApplicationPreparationSlot)

// WithManagedLists lets the evaluator read the @list references of the policy from a source. Without it, every
// predicate over a managed list stays undecided.
func WithManagedLists(source ManagedListSource) RuntimeApplicationOption {
	return func(slot *runtimeApplicationPreparationSlot) {
		slot.managedLists = source
	}
}

// managedListKey names one list in the content an operator reads.
type managedListKey struct {
	name string
	kind ManagedListKind
}

// managedListRead is what one read of a list gave: its members, or that it does not resolve.
type managedListRead struct {
	members ManagedListMembers
	found   bool
}

// managedListSnapshot keeps the lists one decision has read, so that every predicate of the decision reads one
// revision of a list and a list that did not resolve stays unresolved. Providers may evaluate guards while the
// decision runs, so the reads are guarded.
type managedListSnapshot struct {
	source ManagedListSource
	reads  map[managedListKey]managedListRead
	mu     sync.Mutex
}

// ManagedList answers from the first read of the list in this decision.
func (s *managedListSnapshot) ManagedList(name string, kind ManagedListKind) (ManagedListMembers, bool) {
	key := managedListKey{name: name, kind: kind}

	s.mu.Lock()
	defer s.mu.Unlock()

	read, done := s.reads[key]
	if !done {
		read.members, read.found = s.source.ManagedList(name, kind)

		if s.reads == nil {
			s.reads = make(map[managedListKey]managedListRead)
		}

		s.reads[key] = read
	}

	return read.members, read.found
}

// forDecision returns the runtime one decision evaluates with: a copy that reads the managed lists through a
// snapshot of its own. A runtime without lists is returned as it is.
func (r *checkpointRuntime) forDecision() *checkpointRuntime {
	if r.managedLists == nil {
		return r
	}

	decisionRuntime := *r
	decisionRuntime.managedLists = &managedListSnapshot{source: r.managedLists}

	return &decisionRuntime
}

// listKind returns the content an operator reads from a managed list.
func listKind(operator registry.ExpressionOperator) ManagedListKind {
	if operator == registry.ExpressionOperatorCIDRContains {
		return ManagedListNetworks
	}

	return ManagedListStrings
}

// listReferencesResolve reports whether every managed list a condition tree references resolves to the content
// its operator reads. A tree with an unresolved list is undecided as a whole, so that neither the order of its
// conditions nor an absent fact can decide it.
func (r *checkpointRuntime) listReferencesResolve(expression registry.PolicyExpression) bool {
	for reference := range expression.AllListReferences() {
		if _, found := r.listMembers(reference.Name, listKind(reference.Operator)); !found {
			return false
		}
	}

	return true
}

// listMembers reads one managed list. It reports false when the runtime has no lists or the list is missing or
// holds another kind of content.
func (r *checkpointRuntime) listMembers(name string, kind ManagedListKind) (ManagedListMembers, bool) {
	if r.managedLists == nil {
		return nil, false
	}

	return r.managedLists.ManagedList(name, kind)
}

// listOperands resolves the managed list one predicate reads.
func (r *checkpointRuntime) listOperands(expression registry.PolicyExpression) (conditionOperands, bool) {
	name, _ := registry.ListReferenceName(expression.Reference())

	list, found := r.listMembers(name, listKind(expression.Operator()))
	if !found {
		return conditionOperands{}, false
	}

	return conditionOperands{list: list}, true
}

// matchListOperator applies in, not_in and cidr_contains to the members of a managed list. A network list
// answers for an address that one of its networks contains.
func matchListOperator(operator registry.ExpressionOperator, fact decision.Value, list ManagedListMembers) bool {
	text, ok := fact.StringValue()
	if !ok {
		return false
	}

	matched := list.Contains(text)
	if operator == registry.ExpressionOperatorNotIn {
		return !matched
	}

	return matched
}
