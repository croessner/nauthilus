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
	"math/big"
	"net/netip"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// conditionOperands holds one predicate's inline or referenced operands with their precompiled networks, or the
// managed list it reads.
type conditionOperands struct {
	list     ManagedListMembers
	values   []decision.Value
	networks registry.NetworkSet
}

// selectedRule is the outcome of rule selection. undecided marks a rule whose condition read a reference that
// could not be resolved: selection stops there, because a later rule must not win over an undecided one.
type selectedRule struct {
	rule      policyruntime.CompiledRule
	controls  []policyruntime.CompiledRule
	policySet string
	matched   bool
	undecided bool
}

// expressionEvaluation evaluates condition trees against one fact set and remembers whether a predicate read a
// reference it could not resolve. Such a tree is undecided whatever its logic says, so that neither not nor
// not_in turns a missing managed list into a match.
type expressionEvaluation struct {
	runtime   *checkpointRuntime
	facts     decision.FactSet
	namespace string
	undecided bool
}

// selectRule evaluates production policy sets in compiled deterministic order.
func (r *checkpointRuntime) selectRule(
	target policyruntime.CompiledTarget,
	checkpoint policyruntime.CompiledCheckpoint,
	facts decision.FactSet,
	providers []providerRecord,
) selectedRule {
	selected := r.selectRuleFromPolicySets(
		target,
		checkpoint.Name(),
		checkpoint.ProductionPolicySetIDs(),
		facts,
		providers,
	)
	if selected.matched || selected.undecided || target.Target().Namespace() != policy.AuthnNamespace ||
		!checkpoint.ContainsPolicySet(registry.BuiltinStandardAuthPolicySet) {
		return selected
	}

	return r.selectRuleFromPolicySets(
		target,
		checkpoint.Name(),
		[]string{registry.BuiltinStandardAuthPolicySet},
		facts,
		providers,
	)
}

// selectComparisonRule evaluates observe-only sets without selecting their effects.
func (r *checkpointRuntime) selectComparisonRule(
	target policyruntime.CompiledTarget,
	checkpoint policyruntime.CompiledCheckpoint,
	facts decision.FactSet,
	providers []providerRecord,
) selectedRule {
	return r.selectRuleFromPolicySets(
		target,
		checkpoint.Name(),
		checkpoint.ComparisonPolicySetIDs(),
		facts,
		providers,
	)
}

// selectRuleFromPolicySets applies one deterministic set order for production or comparison.
func (r *checkpointRuntime) selectRuleFromPolicySets(
	target policyruntime.CompiledTarget,
	checkpoint string,
	policySetIDs []string,
	facts decision.FactSet,
	providers []providerRecord,
) selectedRule {
	controls := make([]policyruntime.CompiledRule, 0)

	for _, policySetID := range policySetIDs {
		setID, err := registry.ParsePolicySetID("runtime.policy_set", policySetID)
		if err != nil {
			continue
		}

		set, ok := target.LookupPolicySet(setID)
		if !ok {
			continue
		}

		for rule := range set.AllRules() {
			if rule.Checkpoint() != checkpoint || !requiredProvidersCompleted(rule, providers) {
				continue
			}

			matched, decided := r.evaluateExpression(target.Target().Namespace(), rule.Expression(), facts)
			if !decided {
				return selectedRule{rule: rule, controls: controls, policySet: policySetID, undecided: true}
			}

			if !matched {
				continue
			}

			if authnNonterminalCheckpointControl(target, checkpoint, set, rule) {
				controls = append(controls, rule)

				continue
			}

			return selectedRule{rule: rule, controls: controls, policySet: policySetID, matched: true}
		}
	}

	return selectedRule{controls: controls}
}

// authnNonterminalCheckpointControl keeps final-checkpoint host controls as evidence while selection continues.
func authnNonterminalCheckpointControl(
	target policyruntime.CompiledTarget,
	checkpoint string,
	set policyruntime.CompiledPolicySet,
	rule policyruntime.CompiledRule,
) bool {
	return target.Target().Namespace() == policy.AuthnNamespace &&
		checkpoint == string(policy.StageAuthDecision) &&
		set.IsBuiltinStandardAuth() &&
		rule.Decision() == decision.EffectNotApplicable &&
		rule.SkipRemainingCheckpointProviders()
}

// recordComparisonSelection stores observe evidence without preparing or executing effects.
func recordComparisonSelection(report *runtimeReport, selected selectedRule) {
	if report == nil || !selected.matched {
		return
	}

	report.comparisonPolicySet = selected.policySet
	report.comparisonRule = selected.rule.Name()
	report.comparisonEffect = selected.rule.Decision()
}

// requiredProvidersCompleted applies compiler-approved provider-dependent rule skipping.
func requiredProvidersCompleted(rule policyruntime.CompiledRule, providers []providerRecord) bool {
	for providerID := range rule.AllRequiredProviders() {
		if !selectedProviderCompleted(providers, providerID) {
			return false
		}
	}

	return true
}

// expressionMatches evaluates one immutable compiled condition tree; an undecided tree does not match.
func (r *checkpointRuntime) expressionMatches(
	namespace string,
	expression registry.PolicyExpression,
	facts decision.FactSet,
) bool {
	matched, _ := r.evaluateExpression(namespace, expression, facts)

	return matched
}

// evaluateExpression evaluates one immutable compiled condition tree and reports whether it could be decided:
// a tree that references a managed list that is missing or holds another kind of content cannot be.
func (r *checkpointRuntime) evaluateExpression(
	namespace string,
	expression registry.PolicyExpression,
	facts decision.FactSet,
) (bool, bool) {
	if !r.listReferencesResolve(expression) {
		return false, false
	}

	evaluation := expressionEvaluation{runtime: r, facts: facts, namespace: namespace}
	matched := evaluation.matches(expression)

	return matched && !evaluation.undecided, !evaluation.undecided
}

// matches evaluates one condition tree node.
func (e *expressionEvaluation) matches(expression registry.PolicyExpression) bool {
	switch expression.Kind() {
	case registry.ExpressionKindAlways:
		return true
	case registry.ExpressionKindAll:
		for _, child := range expression.Children() {
			if !e.matches(child) {
				return false
			}
		}

		return true
	case registry.ExpressionKindAny:
		for _, child := range expression.Children() {
			if e.matches(child) {
				return true
			}
		}

		return false
	case registry.ExpressionKindNot:
		children := expression.Children()

		return len(children) == 1 && !e.matches(children[0])
	case registry.ExpressionKindAttribute:
		return e.attribute(expression)
	case registry.ExpressionKindRecordQuantifier:
		return e.records(expression)
	default:
		return false
	}
}

// records applies one complete local tree with explicit missing and empty semantics.
func (e *expressionEvaluation) records(expression registry.PolicyExpression) bool {
	fact, exists := e.facts.Get(expression.FactID())
	if !exists || fact.Value().Kind() != decision.ValueKindRecords {
		return false
	}

	records, ok := fact.Value().Records()
	if !ok {
		return false
	}

	matched := 0
	allRecords := records.Records()
	where := expression.Children()[0]

	for _, record := range allRecords {
		if e.recordLocal(where, record) {
			matched++
		}
	}

	switch expression.Quantifier() {
	case registry.RecordQuantifierAny:
		return matched > 0
	case registry.RecordQuantifierAll:
		return matched == len(allRecords)
	case registry.RecordQuantifierNone:
		return matched == 0
	default:
		return false
	}
}

// recordLocal evaluates every logical child against the same immutable record.
func (e *expressionEvaluation) recordLocal(expression registry.PolicyExpression, record decision.Record) bool {
	switch expression.Kind() {
	case registry.ExpressionKindRecordField:
		return e.recordPredicate(expression, record)
	case registry.ExpressionKindNot:
		return !e.recordLocal(expression.Children()[0], record)
	case registry.ExpressionKindAll, registry.ExpressionKindAny:
		wantAll := expression.Kind() == registry.ExpressionKindAll
		for _, child := range expression.Children() {
			matched := e.recordLocal(child, record)
			if matched != wantAll {
				return matched
			}
		}

		return wantAll
	default:
		return false
	}
}

// recordPredicate evaluates one exact field without cross-record state.
func (e *expressionEvaluation) recordPredicate(expression registry.PolicyExpression, record decision.Record) bool {
	var fieldValue decision.RecordFieldValue

	found := false

	for _, field := range record.Fields() {
		if field.Name() == expression.RecordField() {
			fieldValue = field.Value()
			found = true

			break
		}
	}

	if expression.Operator() == registry.ExpressionOperatorExists {
		expected, _ := expression.Values()[0].Boolean()

		return found == expected
	}

	if !found || fieldValue.Kind() != expression.RecordFieldKind() {
		return false
	}

	return e.predicate(expression, fieldValue.Value())
}

// attribute evaluates one strict typed fact predicate.
func (e *expressionEvaluation) attribute(expression registry.PolicyExpression) bool {
	fact, exists := e.facts.Get(expression.FactID())
	if expression.Operator() == registry.ExpressionOperatorExists {
		expected, _ := expression.Values()[0].Boolean()

		return exists == expected
	}

	if !exists || fact.Value().Kind() != expression.FactKind() {
		return false
	}

	return e.predicate(expression, fact.Value())
}

// predicate applies the operator of one leaf to a present value of the right kind. An operand reference that
// cannot be resolved leaves the evaluation undecided.
func (e *expressionEvaluation) predicate(expression registry.PolicyExpression, value decision.Value) bool {
	if expression.Operator() == registry.ExpressionOperatorWithinTimeWindow {
		return e.runtime.runtimeWithinTimeWindow(e.namespace, value, expression.Reference())
	}

	operands, found := e.runtime.predicateOperands(e.namespace, expression)
	if !found {
		e.undecided = true

		return false
	}

	return matchAttributeOperator(expression, value, operands)
}

// predicateOperands resolves the operands one leaf predicate reads at evaluation time.
// Referenced sets are shared read-only generation state and are never copied; a managed list is read live from
// its source. An unavailable reference yields empty operands and false. Inline operands are resolved by
// inlineOperands.
func (r *checkpointRuntime) predicateOperands(
	namespace string,
	expression registry.PolicyExpression,
) (conditionOperands, bool) {
	if expression.Reference() == "" {
		return inlineOperands(expression), true
	}

	if registry.IsListReference(expression.Reference()) {
		return r.listOperands(expression)
	}

	operands, found := r.conditionSets[policyruntime.ConditionMaterialKey(namespace, expression.Reference())]

	return operands, found
}

// inlineOperands returns only the inline operand form the operator reads.
// matches reads the constructor-compiled pattern from the expression and cidr_contains reads the
// precompiled networks, so neither pays for the detached copy that Values() allocates.
func inlineOperands(expression registry.PolicyExpression) conditionOperands {
	switch expression.Operator() {
	case registry.ExpressionOperatorMatches:
		return conditionOperands{}
	case registry.ExpressionOperatorCIDRContains:
		return conditionOperands{networks: expression.Networks()}
	default:
		return conditionOperands{values: expression.Values()}
	}
}

// matchAttributeOperator applies the closed expression operator matrix.
// Operand slices are shared read-only generation state and must not be mutated.
func matchAttributeOperator(
	expression registry.PolicyExpression,
	fact decision.Value,
	operands conditionOperands,
) bool {
	if operands.list != nil {
		return matchListOperator(expression.Operator(), fact, operands.list)
	}

	switch operator := expression.Operator(); operator {
	case registry.ExpressionOperatorIs, registry.ExpressionOperatorEqual, registry.ExpressionOperatorEQ,
		registry.ExpressionOperatorNotEqual, registry.ExpressionOperatorIn, registry.ExpressionOperatorNotIn:
		return matchRuntimeSetOperator(operator, fact, operands.values)
	case registry.ExpressionOperatorMatches:
		return matchesRuntimePattern(expression, fact)
	case registry.ExpressionOperatorContains, registry.ExpressionOperatorContainsAny,
		registry.ExpressionOperatorContainsAll, registry.ExpressionOperatorContainsNone:
		return matchRuntimeContainsOperator(operator, fact, operands.values)
	case registry.ExpressionOperatorGT, registry.ExpressionOperatorGTE,
		registry.ExpressionOperatorLT, registry.ExpressionOperatorLTE:
		return orderedRuntimeValue(operator, fact, operands.values)
	case registry.ExpressionOperatorCIDRContains:
		return runtimeCIDRContains(fact, operands.networks)
	default:
		return false
	}
}

// matchRuntimeSetOperator evaluates equality and exact membership operators.
func matchRuntimeSetOperator(
	operator registry.ExpressionOperator,
	fact decision.Value,
	operands []decision.Value,
) bool {
	matched := slices.ContainsFunc(operands, func(value decision.Value) bool {
		return equalRuntimeValue(fact, value)
	})

	switch operator {
	case registry.ExpressionOperatorIs, registry.ExpressionOperatorEqual, registry.ExpressionOperatorEQ:
		return len(operands) == 1 && matched
	case registry.ExpressionOperatorNotEqual:
		return len(operands) == 1 && !matched
	case registry.ExpressionOperatorIn:
		return matched
	default:
		return !matched
	}
}

// matchRuntimeContainsOperator maps exact containment operators to one list matcher.
func matchRuntimeContainsOperator(
	operator registry.ExpressionOperator,
	fact decision.Value,
	operands []decision.Value,
) bool {
	switch operator {
	case registry.ExpressionOperatorContains, registry.ExpressionOperatorContainsAny:
		return containsRuntimeStrings(fact, operands, "any")
	case registry.ExpressionOperatorContainsAll:
		return containsRuntimeStrings(fact, operands, "all")
	default:
		return containsRuntimeStrings(fact, operands, "none")
	}
}

// equalRuntimeValue compares exact constructed values by active member.
func equalRuntimeValue(left decision.Value, right decision.Value) bool {
	if left.Kind() != right.Kind() {
		comparison, ok := compareRuntimeValue(left, right)

		return ok && comparison == 0
	}

	switch left.Kind() {
	case decision.ValueKindString:
		leftValue, _ := left.StringValue()
		rightValue, _ := right.StringValue()

		return leftValue == rightValue
	case decision.ValueKindBoolean:
		leftValue, _ := left.Boolean()
		rightValue, _ := right.Boolean()

		return leftValue == rightValue
	case decision.ValueKindInteger:
		leftValue, _ := left.Integer()
		rightValue, _ := right.Integer()

		return leftValue == rightValue
	case decision.ValueKindDouble:
		leftValue, _ := left.Double()
		rightValue, _ := right.Double()

		return leftValue == rightValue
	case decision.ValueKindStrings:
		leftValue, _ := left.Strings()
		rightValue, _ := right.Strings()

		return slices.Equal(leftValue, rightValue)
	case decision.ValueKindBytes:
		leftValue, _ := left.Bytes()
		rightValue, _ := right.Bytes()

		return slices.Equal(leftValue, rightValue)
	case decision.ValueKindTimestamp:
		leftValue, _ := left.Timestamp()
		rightValue, _ := right.Timestamp()

		return leftValue.Equal(rightValue)
	default:
		return false
	}
}

// matchesRuntimePattern evaluates the regular expression precompiled by the expression constructor.
func matchesRuntimePattern(expression registry.PolicyExpression, fact decision.Value) bool {
	text, ok := fact.StringValue()

	return ok && expression.MatchPattern(text)
}

// containsRuntimeStrings evaluates exact string-list containment modes.
func containsRuntimeStrings(fact decision.Value, operands []decision.Value, mode string) bool {
	members, ok := fact.Strings()
	if !ok {
		return false
	}

	matches := 0

	for _, operand := range operands {
		value, stringOK := operand.StringValue()
		if stringOK && slices.Contains(members, value) {
			matches++
		}
	}

	switch mode {
	case "all":
		return matches == len(operands)
	case "none":
		return matches == 0
	default:
		return matches > 0
	}
}

// orderedRuntimeValue evaluates integer, double, and timestamp comparisons.
func orderedRuntimeValue(
	operator registry.ExpressionOperator,
	fact decision.Value,
	operands []decision.Value,
) bool {
	if len(operands) != 1 {
		return false
	}

	comparison, ok := compareRuntimeValue(fact, operands[0])
	if !ok {
		return false
	}

	switch operator {
	case registry.ExpressionOperatorGT:
		return comparison > 0
	case registry.ExpressionOperatorGTE:
		return comparison >= 0
	case registry.ExpressionOperatorLT:
		return comparison < 0
	case registry.ExpressionOperatorLTE:
		return comparison <= 0
	default:
		return false
	}
}

// compareRuntimeValue returns one strict ordered comparison.
func compareRuntimeValue(left decision.Value, right decision.Value) (int, bool) {
	if left.Kind() != right.Kind() {
		return compareMixedRuntimeNumbers(left, right)
	}

	switch left.Kind() {
	case decision.ValueKindInteger:
		leftValue, _ := left.Integer()
		rightValue, _ := right.Integer()

		return compareOrdered(leftValue, rightValue), true
	case decision.ValueKindDouble:
		leftValue, _ := left.Double()
		rightValue, _ := right.Double()

		return compareOrdered(leftValue, rightValue), true
	case decision.ValueKindTimestamp:
		leftValue, _ := left.Timestamp()
		rightValue, _ := right.Timestamp()

		return compareOrdered(leftValue.UnixNano(), rightValue.UnixNano()), true
	default:
		return 0, false
	}
}

// compareMixedRuntimeNumbers compares exact integer and IEEE-754 values without precision loss.
func compareMixedRuntimeNumbers(left decision.Value, right decision.Value) (int, bool) {
	if !decision.ValueKindsCompatible(left.Kind(), right.Kind()) {
		return 0, false
	}

	leftNumber, leftOK := runtimeNumber(left)

	rightNumber, rightOK := runtimeNumber(right)
	if !leftOK || !rightOK {
		return 0, false
	}

	return leftNumber.Cmp(rightNumber), true
}

// runtimeNumber projects either supported numeric value into an exact rational representation.
func runtimeNumber(value decision.Value) (*big.Rat, bool) {
	if integer, ok := value.Integer(); ok {
		return new(big.Rat).SetInt64(integer), true
	}

	if double, ok := value.Double(); ok {
		return new(big.Rat).SetFloat64(double), true
	}

	return nil, false
}

// compareOrdered normalizes one ordered primitive comparison.
func compareOrdered[T ~int64 | ~float64](left T, right T) int {
	if left < right {
		return -1
	}

	if left > right {
		return 1
	}

	return 0
}

// runtimeCIDRContains evaluates an address fact against precompiled exact address or prefix operands.
func runtimeCIDRContains(fact decision.Value, networks registry.NetworkSet) bool {
	text, ok := fact.StringValue()
	if !ok {
		return false
	}

	address, err := netip.ParseAddr(text)

	return err == nil && networks.Contains(address)
}

// runtimeWithinTimeWindow evaluates one source-owned recurring local-time schedule.
func (r *checkpointRuntime) runtimeWithinTimeWindow(
	namespace string,
	fact decision.Value,
	reference string,
) bool {
	instant, ok := fact.Timestamp()
	if !ok {
		return false
	}

	if _, ok := strings.CutPrefix(reference, registry.TimeWindowReferencePrefix); !ok {
		return false
	}

	window, ok := r.timeWindows[policyruntime.ConditionMaterialKey(namespace, reference)]

	return ok && window.Contains(instant)
}
