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
	"testing"

	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

const (
	listTestStrings  = "@list.vip_users"
	listTestNetworks = "@list.office_networks"
	listTestMissing  = "@list.missing"
)

// fakeManagedList holds the exact members of one managed list of a kind.
type fakeManagedList struct {
	members map[string]struct{}
	kind    ManagedListKind
}

// Contains reports whether a value is a member.
func (l fakeManagedList) Contains(value string) bool {
	_, found := l.members[value]

	return found
}

// fakeManagedLists resolves lists by name and refuses a list of another kind.
type fakeManagedLists map[string]fakeManagedList

// ManagedList returns the list of a name when it has the kind asked for.
func (f fakeManagedLists) ManagedList(name string, kind ManagedListKind) (ManagedListMembers, bool) {
	list, found := f[name]
	if !found || list.kind != kind {
		return nil, false
	}

	return list, true
}

// TestListReferencesDecideOnlyWithTheirList proves that an @list predicate matches by the members of the live list
// and that a missing list, a list of another kind or a runtime without lists leaves the predicate undecided, so
// that neither not_in nor not turns it true.
func TestListReferencesDecideOnlyWithTheirList(t *testing.T) {
	lists := fakeManagedLists{
		"vip_users":       {kind: ManagedListStrings, members: map[string]struct{}{"admin-42": {}}},
		"office_networks": {kind: ManagedListNetworks, members: map[string]struct{}{"10.1.1.1": {}}},
	}
	runtime := newListTestRuntime(t, lists)

	for _, test := range []struct {
		name       string
		expression registry.PolicyExpression
		fact       string
		matched    bool
		decided    bool
	}{
		{name: "in a member", expression: listPredicate(t, registry.ExpressionOperatorIn, listTestStrings), fact: "admin-42", matched: true, decided: true},
		{name: "in no member", expression: listPredicate(t, registry.ExpressionOperatorIn, listTestStrings), fact: "guest", decided: true},
		{name: "not_in a member", expression: listPredicate(t, registry.ExpressionOperatorNotIn, listTestStrings), fact: "admin-42", decided: true},
		{name: "not_in no member", expression: listPredicate(t, registry.ExpressionOperatorNotIn, listTestStrings), fact: "guest", matched: true, decided: true},
		{name: "cidr_contains a member", expression: listPredicate(t, registry.ExpressionOperatorCIDRContains, listTestNetworks), fact: "10.1.1.1", matched: true, decided: true},
		{name: "not_in a missing list", expression: listPredicate(t, registry.ExpressionOperatorNotIn, listTestMissing), fact: "guest"},
		{name: "not over a missing list", expression: negated(t, listPredicate(t, registry.ExpressionOperatorIn, listTestMissing)), fact: "guest"},
		{name: "in a network list", expression: listPredicate(t, registry.ExpressionOperatorIn, listTestNetworks), fact: "10.1.1.1"},
		{name: "cidr_contains a strings list", expression: listPredicate(t, registry.ExpressionOperatorCIDRContains, listTestStrings), fact: "10.1.1.1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			matched, decided := runtime.evaluateExpression(operandTestNamespace, test.expression, mustOperandStringFacts(t, test.fact))
			if matched != test.matched || decided != test.decided {
				t.Fatalf("evaluateExpression() = %t/%t, want %t/%t", matched, decided, test.matched, test.decided)
			}
		})
	}

	withoutLists := newListTestRuntime(t, nil)
	if _, decided := withoutLists.evaluateExpression(operandTestNamespace, listPredicate(t, registry.ExpressionOperatorNotIn, listTestStrings), mustOperandStringFacts(t, "guest")); decided {
		t.Fatal("a runtime without managed lists decided a list predicate")
	}

	if got := runtime.guardAttributeMatch(operandTestNamespace, listPredicate(t, registry.ExpressionOperatorNotIn, listTestMissing), mustOperandStringFacts(t, "guest")); got != guardUnknown {
		t.Fatalf("guard over a missing list = %v, want unknown", got)
	}
}

// newListTestRuntime builds one evaluator over an empty catalog that reads the given managed lists.
func newListTestRuntime(tb testing.TB, lists ManagedListSource) *checkpointRuntime {
	tb.Helper()

	catalog, err := policyruntime.NewTargetCatalog(nil)
	if err != nil {
		tb.Fatalf("NewTargetCatalog() error = %v", err)
	}

	runtime, err := newCheckpointRuntime(checkpointRuntimeConfig{catalog: catalog, managedLists: lists})
	if err != nil {
		tb.Fatalf("newCheckpointRuntime() error = %v", err)
	}

	return runtime
}

// listPredicate builds a string-fact predicate whose operand is a managed list reference.
func listPredicate(tb testing.TB, operator registry.ExpressionOperator, reference string) registry.PolicyExpression {
	tb.Helper()

	return mustOperandExpression(tb, registry.PolicyExpressionInput{
		FactID: operandTestFactID, FactKind: decision.ValueKindString, Operator: operator, Reference: reference,
	})
}

// negated wraps one expression in not.
func negated(tb testing.TB, child registry.PolicyExpression) registry.PolicyExpression {
	tb.Helper()

	return mustOperandExpression(tb, registry.PolicyExpressionInput{
		Kind: registry.ExpressionKindNot, Children: []registry.PolicyExpression{child},
	})
}

// TestARuleOverAMissingListIsUndecidedInEveryOrder proves that a rule that references a missing list is undecided
// whatever the order of its conditions and whatever facts are present: short-circuiting never decides it.
func TestARuleOverAMissingListIsUndecidedInEveryOrder(t *testing.T) {
	runtime := newListTestRuntime(t, fakeManagedLists{})
	equal := mustOperandExpression(t, registry.PolicyExpressionInput{
		FactID: operandTestFactID, FactKind: decision.ValueKindString, Operator: registry.ExpressionOperatorEQ,
		Values: []decision.Value{mustOperandString(t, "DE")},
	})
	missing := listPredicate(t, registry.ExpressionOperatorIn, listTestMissing)

	for name, expression := range map[string]registry.PolicyExpression{
		"any, the list last":  logical(t, registry.ExpressionKindAny, equal, missing),
		"any, the list first": logical(t, registry.ExpressionKindAny, missing, equal),
		"all, the list last":  logical(t, registry.ExpressionKindAll, negated(t, equal), missing),
	} {
		t.Run(name, func(t *testing.T) {
			if matched, decided := runtime.evaluateExpression(operandTestNamespace, expression, mustOperandStringFacts(t, "DE")); matched || decided {
				t.Fatalf("evaluateExpression() = %t/%t, want undecided", matched, decided)
			}
		})
	}

	if matched, decided := runtime.evaluateExpression(operandTestNamespace, negated(t, missing), decision.FactSet{}); matched || decided {
		t.Fatalf("not over a missing list without its fact = %t/%t, want undecided", matched, decided)
	}
}

// countingManagedLists counts the reads of a source and answers with the list it holds at the time.
type countingManagedLists struct {
	lists fakeManagedLists
	reads int
}

// ManagedList counts the read and answers from the lists held now.
func (c *countingManagedLists) ManagedList(name string, kind ManagedListKind) (ManagedListMembers, bool) {
	c.reads++

	return c.lists.ManagedList(name, kind)
}

// TestADecisionReadsEveryListOnce proves that the rules of one decision read one revision of a list: a change of
// the list in the middle of a decision reaches only the next decision.
func TestADecisionReadsEveryListOnce(t *testing.T) {
	source := &countingManagedLists{lists: fakeManagedLists{
		"vip_users": {kind: ManagedListStrings, members: map[string]struct{}{"admin-42": {}}},
	}}
	runtime := newListTestRuntime(t, source)
	decisionRuntime := runtime.forDecision()
	in := listPredicate(t, registry.ExpressionOperatorIn, listTestStrings)
	facts := mustOperandStringFacts(t, "admin-42")

	if matched, _ := decisionRuntime.evaluateExpression(operandTestNamespace, in, facts); !matched {
		t.Fatal("the member did not match")
	}

	source.lists = fakeManagedLists{}

	if matched, decided := decisionRuntime.evaluateExpression(operandTestNamespace, in, facts); !matched || !decided || source.reads != 1 {
		t.Fatalf("the same decision = %t/%t after %d reads, want the first revision after one read", matched, decided, source.reads)
	}

	if _, decided := runtime.forDecision().evaluateExpression(operandTestNamespace, in, facts); decided {
		t.Fatal("the next decision did not read the change of the list")
	}
}

// logical joins expressions under all or any.
func logical(tb testing.TB, kind registry.ExpressionKind, children ...registry.PolicyExpression) registry.PolicyExpression {
	tb.Helper()

	return mustOperandExpression(tb, registry.PolicyExpressionInput{Kind: kind, Children: children})
}

// TestAGuardOverAMissingListIsUnknownInEveryOrder proves that a scheduler guard or named condition tree that
// references a missing list is unknown as a whole, also when another branch of any matches.
func TestAGuardOverAMissingListIsUnknownInEveryOrder(t *testing.T) {
	runtime := newListTestRuntime(t, fakeManagedLists{})
	equal := mustOperandExpression(t, registry.PolicyExpressionInput{
		FactID: operandTestFactID, FactKind: decision.ValueKindString, Operator: registry.ExpressionOperatorEQ,
		Values: []decision.Value{mustOperandString(t, "DE")},
	})
	missing := listPredicate(t, registry.ExpressionOperatorIn, listTestMissing)

	for name, expression := range map[string]registry.PolicyExpression{
		"any, the list last":  logical(t, registry.ExpressionKindAny, equal, missing),
		"any, the list first": logical(t, registry.ExpressionKindAny, missing, equal),
		"not over all":        negated(t, logical(t, registry.ExpressionKindAll, negated(t, equal), missing)),
	} {
		t.Run(name, func(t *testing.T) {
			if got := runtime.guardTreeMatch(operandTestNamespace, expression, mustOperandStringFacts(t, "DE")); got != guardUnknown {
				t.Fatalf("guardTreeMatch() = %v, want unknown", got)
			}
		})
	}
}

// TestASnapshotServesConcurrentReaders proves that the readers of one decision may read its lists at the same
// time and all read the first answer, a missing list included.
func TestASnapshotServesConcurrentReaders(t *testing.T) {
	source := &lockedCountingLists{lists: fakeManagedLists{
		"vip_users": {kind: ManagedListStrings, members: map[string]struct{}{"admin-42": {}}},
	}}
	snapshot := &managedListSnapshot{source: source}

	var group sync.WaitGroup

	for range 16 {
		group.Go(func() {
			if _, found := snapshot.ManagedList("vip_users", ManagedListStrings); !found {
				t.Error("the list was not found")
			}

			if _, found := snapshot.ManagedList("missing", ManagedListStrings); found {
				t.Error("a missing list was found")
			}
		})
	}

	group.Wait()

	if reads := source.count(); reads != 2 {
		t.Fatalf("the source was read %d times, want once per list", reads)
	}
}

// lockedCountingLists counts reads from several goroutines.
type lockedCountingLists struct {
	lists fakeManagedLists
	reads int
	mu    sync.Mutex
}

// ManagedList counts the read and answers from the lists held.
func (c *lockedCountingLists) ManagedList(name string, kind ManagedListKind) (ManagedListMembers, bool) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()

	return c.lists.ManagedList(name, kind)
}

// count returns the number of reads.
func (c *lockedCountingLists) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.reads
}
