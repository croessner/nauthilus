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
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/policy/decision"
	"github.com/croessner/nauthilus/v4/server/policy/effectsupervisor"
	"github.com/croessner/nauthilus/v4/server/policy/registry"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

const (
	defaultEvaluationTimeout = 5 * time.Second
	defaultPostActionBudget  = 30 * time.Second
)

type correlationIDGenerator interface {
	Next(string) (string, error)
}

type factProvider interface {
	Collect(context.Context, factProviderInput) ([]providedFact, error)
}

type factProviderCallCapturer interface {
	captureFactProviderCall() (factProvider, error)
}

type factProviderInput struct {
	facts      decision.FactSet
	caller     decision.CallerContext
	target     decision.Target
	checkpoint string
}

type providedFact struct {
	id       string
	value    decision.Value
	category decision.FactCategory
}

type factProviderBinding struct {
	provider  factProvider
	source    decision.FactSource
	authority string
	component string
}

type checkpointRuntimeConfig struct {
	catalog           *policyruntime.TargetCatalog
	factProviders     map[string]factProviderBinding
	syncEffects       map[string]syncEffectBinding
	postActions       map[string]postActionBinding
	conditionSets     map[string][]decision.Value
	timeWindows       map[string]policyruntime.CompiledTimeWindow
	namedConditions   map[string]registry.NamedConditionDefinition
	ids               correlationIDGenerator
	managedLists      ManagedListSource
	evaluationTimeout time.Duration
	postActionBudget  time.Duration
}

type checkpointRuntime struct {
	catalog           *policyruntime.TargetCatalog
	factProviders     map[string]factProviderBinding
	syncEffects       map[string]syncEffectBinding
	postActions       map[string]postActionBinding
	conditionSets     map[string]conditionOperands
	timeWindows       map[string]policyruntime.CompiledTimeWindow
	namedConditions   map[string]registry.NamedConditionDefinition
	ids               correlationIDGenerator
	managedLists      ManagedListSource
	evaluationTimeout time.Duration
	postActionBudget  time.Duration
}

type providerState string

const (
	providerStateCompleted   providerState = "completed"
	providerStateSkipped     providerState = "skipped"
	providerStateUnavailable providerState = "unavailable"
	providerStateFailed      providerState = "failed"
	providerStateTimedOut    providerState = "timed_out"
)

type providerRecord struct {
	id     string
	use    string
	reason string
	state  providerState
}

type effectRecord struct {
	id       string
	provider string
	state    effectsupervisor.State
	ordinal  uint32
}

type runtimeReport struct {
	facts               decision.FactSet
	providerFacts       decision.FactSet
	providers           []providerRecord
	effects             []effectRecord
	policySet           string
	rule                string
	comparisonPolicySet string
	comparisonRule      string
	comparisonEffect    decision.Effect
	outcomeCode         decision.StatusCode
	failureCode         decision.StatusCode
	replayUnsafe        bool
}

// newCheckpointRuntime constructs the package-private catalog-bound evaluator.
func newCheckpointRuntime(config checkpointRuntimeConfig) (*checkpointRuntime, error) {
	if config.catalog == nil {
		return nil, fmt.Errorf("%w: target catalog is required", ErrDecisionServiceDependencyMissing)
	}

	if err := validateHostProviderDependencies(config.catalog); err != nil {
		return nil, err
	}

	timeout := config.evaluationTimeout
	if timeout == 0 {
		timeout = defaultEvaluationTimeout
	}

	budget := config.postActionBudget
	if budget == 0 {
		budget = defaultPostActionBudget
	}

	if timeout <= 0 || budget <= 0 {
		return nil, fmt.Errorf("%w: runtime timeouts must be positive", ErrDecisionServiceDependencyMissing)
	}

	ids := config.ids
	if ids == nil {
		ids = randomCorrelationIDGenerator{}
	}

	return &checkpointRuntime{
		catalog:           config.catalog.Clone(),
		factProviders:     cloneFactProviderBindings(config.factProviders),
		syncEffects:       cloneSyncEffectBindings(config.syncEffects),
		postActions:       clonePostActionBindings(config.postActions),
		conditionSets:     compileConditionSets(config.conditionSets),
		timeWindows:       cloneTimeWindows(config.timeWindows),
		namedConditions:   maps.Clone(config.namedConditions),
		ids:               ids,
		managedLists:      config.managedLists,
		evaluationTimeout: timeout,
		postActionBudget:  budget,
	}, nil
}

// validateHostProviderDependencies rejects schedules that require unavailable pre-evaluation state.
func validateHostProviderDependencies(catalog *policyruntime.TargetCatalog) error {
	for _, target := range catalog.Targets() {
		for _, checkpoint := range target.DomainPlan().Checkpoints() {
			for _, instance := range checkpoint.ProviderInstances() {
				if !target.HostPreparesProvider(instance.Use()) {
					continue
				}

				for _, dependencyName := range instance.Dependencies() {
					dependency, exists := checkpoint.LookupProviderInstance(dependencyName)
					if !exists || !target.HostPreparesProvider(dependency.Use()) {
						return fmt.Errorf(
							"%w: host provider %s depends on evaluator-owned provider %s",
							ErrDecisionServiceDependencyMissing,
							instance.Name(),
							dependencyName,
						)
					}
				}
			}
		}
	}

	return nil
}

// Checkpoints returns the compiled target and provider order owned by this runtime candidate.
func (r *checkpointRuntime) Checkpoints(target decision.Target) ([]CheckpointPlan, error) {
	if r == nil || r.catalog == nil {
		return nil, fmt.Errorf("%w: target catalog is unavailable", ErrDecisionEvaluation)
	}

	compiled, ok := r.catalog.Lookup(target)
	if !ok {
		return nil, fmt.Errorf("%w: admitted target is absent", ErrDecisionEvaluation)
	}

	checkpoints := compiled.DomainPlan().Checkpoints()

	result := make([]CheckpointPlan, 0, len(checkpoints))
	for _, checkpoint := range checkpoints {
		instances := make([]CheckpointProviderInstance, 0, checkpoint.ProviderInstanceCount())
		for instance := range checkpoint.AllProviderInstances() {
			instances = append(instances, checkpointProviderInstance(instance))
		}

		result = append(result, newCheckpointPlan(checkpoint.Name(), instances))
	}

	return result, nil
}

// checkpointProviderInstance projects exact compiled scheduling metadata into the session boundary.
func checkpointProviderInstance(input policyruntime.CompiledProviderInstance) CheckpointProviderInstance {
	return CheckpointProviderInstance{
		actions: input.Actions(), after: input.After(), dependencies: input.Dependencies(), skipIf: input.SkipIf(),
		name: input.Name(), use: input.Use(), runIfAuthState: input.RunIfAuthState(), output: input.Output(),
		observeSafe: input.ObserveSafe(), observeSafeAuthored: input.ObserveSafeAuthored(),
	}
}

// AuthorityMode returns the exact target mode owned by this compiled catalog.
func (r *checkpointRuntime) AuthorityMode(target decision.Target) (string, bool) {
	if r == nil || r.catalog == nil {
		return "", false
	}

	compiled, ok := r.catalog.Lookup(target)
	if !ok {
		return "", false
	}

	return string(compiled.AuthorityMode()), true
}

// Evaluate executes one complete checkpoint lifecycle on captured generation state.
func (r *checkpointRuntime) Evaluate(ctx context.Context, input checkpointEvaluation) (runtimeEvaluation, error) {
	if r == nil || !input.valid() {
		return runtimeEvaluation{}, fmt.Errorf("%w: invalid runtime input", ErrDecisionEvaluation)
	}

	target, ok := r.catalog.Lookup(input.request.Target())
	if !ok {
		return runtimeEvaluation{}, fmt.Errorf("%w: admitted target is absent", ErrDecisionEvaluation)
	}

	checkpoint, ok := target.DomainPlan().Checkpoint(input.checkpoint.Name())
	if !ok {
		return runtimeEvaluation{}, fmt.Errorf("%w: admitted checkpoint is absent", ErrDecisionEvaluation)
	}

	// Every rule and guard of this decision reads one revision of each managed list.
	r = r.forDecision()

	evaluationContext, cancel := context.WithTimeout(normalizeContext(ctx), r.evaluationTimeout)
	defer cancel()

	decisionID, requestID, err := r.correlationIDs(input.request)
	if err != nil {
		return runtimeEvaluation{}, fmt.Errorf("%w: correlation identity generation failed", ErrDecisionEvaluation)
	}

	checkpointFacts, err := collectAuthnSourceFacts(
		evaluationContext,
		target.Target(),
		checkpoint.Name(),
		input.checkpoint.Facts(),
	)
	if err != nil {
		return r.indeterminate(input, target, decisionID, requestID, decision.StatusCodeEvaluationFailed, runtimeReport{}), nil
	}

	retained := retainedCheckpointProviderFacts(input.providerFacts, target, checkpoint)

	facts, err := mergeAdmittedFacts(input.facts, checkpointFacts, retained)
	if err != nil {
		return r.indeterminate(input, target, decisionID, requestID, decision.StatusCodeEvaluationFailed, runtimeReport{}), nil
	}

	facts, err = target.Schema().NormalizeFacts(facts)
	if err != nil {
		return r.indeterminate(input, target, decisionID, requestID, decision.StatusCodeEvaluationFailed, runtimeReport{}), nil
	}

	if err = validateAdmittedFacts(facts, target, checkpoint); err != nil {
		return r.indeterminate(input, target, decisionID, requestID, decision.StatusCodeEvaluationFailed, runtimeReport{facts: facts}), nil
	}

	report := runtimeReport{facts: facts, providerFacts: retained}
	facts, providersReliable := r.runProviders(
		evaluationContext,
		target,
		checkpoint,
		facts,
		input.request.Caller(),
		input.hostStates,
		input.hostReasons,
		input.authenticated,
		&report,
	)
	report.facts = facts

	if !providersReliable || evaluationContext.Err() != nil {
		code := decision.StatusCodeProviderUnavailable
		if errors.Is(evaluationContext.Err(), context.Canceled) {
			code = decision.StatusCodeEvaluationFailed
		}

		return r.indeterminate(input, target, decisionID, requestID, code, report), nil
	}

	if err := target.Schema().ValidateFacts(facts); err != nil {
		return r.indeterminate(input, target, decisionID, requestID, decision.StatusCodeProviderUnavailable, report), nil
	}

	comparison := r.selectComparisonRule(target, checkpoint, facts, report.providers)
	recordComparisonSelection(&report, comparison)

	selected := r.selectRule(target, checkpoint, facts, report.providers)
	if selected.undecided {
		return r.indeterminate(input, target, decisionID, requestID, decision.StatusCodeEvaluationFailed, report), nil
	}

	selection, selectedFinal, selectedControls, err := resolveAuthnDecisionSelection(
		evaluationContext,
		target,
		checkpoint.Name(),
		facts,
		selected,
	)
	if err != nil {
		return r.indeterminate(input, target, decisionID, requestID, decision.StatusCodeEvaluationFailed, report), nil
	}

	for _, control := range selectedControls {
		captureAuthnDecisionSelection(evaluationContext, target.Target(), checkpoint.Name(), control)
	}

	captureAuthnDecisionSelection(evaluationContext, target.Target(), checkpoint.Name(), selectedFinal)

	response, report, _ := r.finalizeSelection(evaluationContext, input, target, selection, decisionID, requestID, report)

	return runtimeEvaluation{
		response: response,
		report: internalDecisionReport{
			checkpoint: input.checkpoint.Name(),
			generation: input.generation,
			runtime:    report,
		},
	}, nil
}

// validateAdmittedFacts rejects invalid supplied values and impossible required facts before providers run.
func validateAdmittedFacts(
	facts decision.FactSet,
	target policyruntime.CompiledTarget,
	checkpoint policyruntime.CompiledCheckpoint,
) error {
	schema := target.Schema()
	if err := schema.ValidatePresentFacts(facts); err != nil {
		return err
	}

	produced := make(map[string]struct{})

	for instance := range checkpoint.AllProviderInstances() {
		provider, exists := target.LookupProvider(instance.Use())
		if !exists {
			return fmt.Errorf("scheduled provider instance %s has no host provider %s", instance.Name(), instance.Use())
		}

		for factID := range declaredProviderOutputs(instance, provider) {
			produced[factID] = struct{}{}
		}
	}

	for definition := range schema.AllFacts() {
		if !definition.Required() {
			continue
		}

		if _, exists := facts.Get(definition.ID()); exists {
			continue
		}

		if _, exists := produced[definition.ID()]; !exists {
			return fmt.Errorf("required fact %s has no admitted value or scheduled producer", definition.ID())
		}
	}

	return nil
}

// correlationIDs creates fresh decision identity and fills an omitted request correlation value.
func (r *checkpointRuntime) correlationIDs(request decision.DecisionRequest) (string, string, error) {
	decisionID, err := r.ids.Next("decision")
	if err != nil {
		return "", "", err
	}

	requestID := request.RequestID().String()
	if requestID == "" {
		requestID, err = r.ids.Next("request")
	}

	return decisionID, requestID, err
}

// runProviders executes dependency levels and discards unreliable concurrent-level output.
func (r *checkpointRuntime) runProviders(
	ctx context.Context,
	target policyruntime.CompiledTarget,
	checkpoint policyruntime.CompiledCheckpoint,
	facts decision.FactSet,
	caller decision.CallerContext,
	hostStates map[string]providerState,
	hostReasons map[string]string,
	authenticated bool,
	report *runtimeReport,
) (decision.FactSet, bool) {
	states := cloneProviderStates(hostStates)

	for level := range checkpoint.AllProviderLevels() {
		levelFacts, reliable := r.runProviderLevel(
			ctx, target, checkpoint, level, facts, caller, states, hostReasons, authenticated, report,
		)
		if !reliable {
			return facts, false
		}

		owned, err := facts.With(levelFacts...)
		if err != nil {
			return facts, false
		}

		facts = owned

		report.providerFacts, err = report.providerFacts.With(levelFacts...)
		if err != nil {
			return facts, false
		}
	}

	return facts, true
}

// retainedCheckpointProviderFacts expires outputs whose owner is scheduled again.
// Fresh execution (including skips and failures) must never inherit stale evidence.
// The immutable previous set is returned unchanged when nothing expires.
func retainedCheckpointProviderFacts(
	previous decision.FactSet,
	target policyruntime.CompiledTarget,
	checkpoint policyruntime.CompiledCheckpoint,
) decision.FactSet {
	refreshed := make(map[string]struct{})

	for instance := range checkpoint.AllProviderInstances() {
		provider, exists := target.LookupProvider(instance.Use())
		if !exists {
			continue
		}

		for id := range declaredProviderOutputs(instance, provider) {
			refreshed[id] = struct{}{}
		}
	}

	expiring := 0

	for fact := range previous.All() {
		if _, expires := refreshed[fact.ID()]; expires {
			expiring++
		}
	}

	if expiring == 0 {
		return previous
	}

	facts := make([]decision.Fact, 0, previous.Len()-expiring)
	for fact := range previous.All() {
		if _, expires := refreshed[fact.ID()]; !expires {
			facts = append(facts, fact)
		}
	}

	retained, _ := decision.NewFactSet(facts)

	return retained
}

type providerLevelResult struct {
	id       string
	use      string
	reason   string
	facts    []decision.Fact
	state    providerState
	failure  registry.ProviderFailureBehavior
	reliable bool
}

// runProviderLevel executes one deterministic concurrent dependency level.
func (r *checkpointRuntime) runProviderLevel(
	ctx context.Context,
	target policyruntime.CompiledTarget,
	checkpoint policyruntime.CompiledCheckpoint,
	level []string,
	facts decision.FactSet,
	caller decision.CallerContext,
	states map[string]providerState,
	hostReasons map[string]string,
	authenticated bool,
	report *runtimeReport,
) ([]decision.Fact, bool) {
	levelContext, cancel := context.WithCancel(ctx)
	defer cancel()

	results, pending := r.startProviderLevel(
		levelContext, target, checkpoint, level, facts, caller, states, hostReasons, authenticated, report,
	)
	ordered := make([]providerLevelResult, 0, len(pending))

	for len(pending) > 0 {
		select {
		case result := <-results:
			delete(pending, result.id)
			ordered = append(ordered, result)

			if !result.reliable && result.failure == registry.ProviderFailureIndeterminate {
				cancel()

				ordered = append(ordered, canceledProviderResults(pending, providerStateFailed)...)

				return applyProviderResults(sortProviderResults(ordered), states, report)
			}
		case <-ctx.Done():
			cancel()

			state := providerStateFailed
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				state = providerStateTimedOut
			}

			ordered = append(ordered, canceledProviderResults(pending, state)...)

			return applyProviderResults(sortProviderResults(ordered), states, report)
		}
	}

	return applyProviderResults(sortProviderResults(ordered), states, report)
}

// startProviderLevel opens every runnable member before result processing begins.
func (r *checkpointRuntime) startProviderLevel(
	ctx context.Context,
	target policyruntime.CompiledTarget,
	checkpoint policyruntime.CompiledCheckpoint,
	level []string,
	facts decision.FactSet,
	caller decision.CallerContext,
	states map[string]providerState,
	hostReasons map[string]string,
	authenticated bool,
	report *runtimeReport,
) (<-chan providerLevelResult, map[string]struct{}) {
	results := make(chan providerLevelResult, len(level))
	pending := make(map[string]struct{}, len(level))
	started := make(chan struct{}, len(level))

	for _, instanceName := range level {
		r.startProviderInstance(
			ctx,
			target,
			checkpoint,
			instanceName,
			facts,
			caller,
			states,
			hostReasons,
			authenticated,
			report,
			results,
			pending,
			started,
		)
	}

	for range pending {
		<-started
	}

	return results, pending
}

// startProviderInstance resolves and opens one checkpoint-local scheduled provider instance.
func (r *checkpointRuntime) startProviderInstance(
	ctx context.Context,
	target policyruntime.CompiledTarget,
	checkpoint policyruntime.CompiledCheckpoint,
	instanceName string,
	facts decision.FactSet,
	caller decision.CallerContext,
	states map[string]providerState,
	hostReasons map[string]string,
	authenticated bool,
	report *runtimeReport,
	results chan<- providerLevelResult,
	pending map[string]struct{},
	started chan<- struct{},
) {
	instance, exists := checkpoint.LookupProviderInstance(instanceName)
	if !exists {
		queueProviderStartFailure(instanceName, registry.ProviderFailureIndeterminate, results, pending, started)

		return
	}

	if target.HostPreparesProvider(instance.Use()) {
		descriptor, found := target.LookupProvider(instance.Use())
		if !found {
			queueProviderStartFailure(instanceName, registry.ProviderFailureIndeterminate, results, pending, started)

			return
		}

		r.queueHostProviderReceipt(
			instance, descriptor, states, hostReasons, report, results, pending, started,
		)

		return
	}

	providerFacts, err := target.Schema().FactsForProvider(facts, instance.Use())
	if err != nil {
		queueProviderStartFailure(instanceName, registry.ProviderFailureIndeterminate, results, pending, started)

		return
	}

	disposition, reason, err := r.providerDisposition(target, instance, hostScheduleInput{
		facts: providerFacts, states: states, checkpoint: checkpoint.Name(), authenticated: authenticated,
	})
	if err != nil {
		queueProviderStartFailure(instanceName, registry.ProviderFailureIndeterminate, results, pending, started)

		return
	}

	if disposition == AuthnHostDispositionSkipped {
		state := providerStateSkipped
		if reason == AuthnHostReasonNotObserveSafe {
			state = providerStateUnavailable
		}

		states[instanceName] = state
		report.providers = append(report.providers, providerRecord{
			id: instanceName, use: instance.Use(), reason: reason, state: state,
		})

		return
	}

	descriptor, exists := target.LookupProvider(instance.Use())
	if !exists {
		queueProviderStartFailure(instanceName, registry.ProviderFailureIndeterminate, results, pending, started)

		return
	}

	binding, err := captureFactProviderBinding(r.factProviders[instance.Use()])
	if err != nil {
		queueProviderStartFailure(instanceName, descriptor.Failure(), results, pending, started)

		return
	}

	pending[instanceName] = struct{}{}

	go func() {
		started <- struct{}{}

		results <- r.collectProviderSafely(
			ctx,
			target,
			checkpoint.Name(),
			instance,
			descriptor,
			binding,
			providerFacts,
			caller,
		)
	}()
}

// queueHostProviderReceipt applies only the exact instance receipt admitted before evaluator entry.
func (r *checkpointRuntime) queueHostProviderReceipt(
	instance policyruntime.CompiledProviderInstance,
	descriptor registry.ProviderDefinition,
	states map[string]providerState,
	hostReasons map[string]string,
	report *runtimeReport,
	results chan<- providerLevelResult,
	pending map[string]struct{},
	started chan<- struct{},
) {
	instanceName := instance.Name()
	state, exists := states[instanceName]

	reason := hostReasons[instanceName]
	if !exists || !validHostReceiptStateReason(state, reason) {
		queueProviderStartFailure(instanceName, registry.ProviderFailureIndeterminate, results, pending, started)

		return
	}

	if state == providerStateSkipped || state == providerStateUnavailable {
		report.providers = append(report.providers, providerRecord{
			id: instanceName, use: instance.Use(), reason: reason, state: state,
		})

		return
	}

	if state == providerStateCompleted {
		report.providers = append(report.providers, providerRecord{
			id: instanceName, use: instance.Use(), reason: reason, state: state,
		})

		return
	}

	if state != providerStateFailed && state != providerStateTimedOut {
		queueProviderStartFailure(instanceName, registry.ProviderFailureIndeterminate, results, pending, started)

		return
	}

	pending[instanceName] = struct{}{}

	started <- struct{}{}

	results <- providerLevelResult{
		id: instanceName, use: instance.Use(), reason: reason, state: state, failure: descriptor.Failure(),
	}
}

// validHostReceiptStateReason ensures evaluator reconciliation uses the exact scheduler decision.
func validHostReceiptStateReason(state providerState, reason string) bool {
	switch state {
	case providerStateCompleted, providerStateFailed, providerStateTimedOut:
		return reason == AuthnHostReasonScheduled
	case providerStateUnavailable:
		return reason == AuthnHostReasonNotObserveSafe
	case providerStateSkipped:
		return reason == AuthnHostReasonAction ||
			reason == AuthnHostReasonAuthState ||
			reason == AuthnHostReasonDependency ||
			reason == AuthnHostReasonBackendUnavailable ||
			strings.HasPrefix(reason, AuthnHostReasonSchedulerGuardPrefix) ||
			reason == AuthnHostReasonTerminal
	default:
		return false
	}
}

// queueProviderStartFailure records one provider instance that could not enter its execution goroutine.
func queueProviderStartFailure(
	instanceName string,
	failure registry.ProviderFailureBehavior,
	results chan<- providerLevelResult,
	pending map[string]struct{},
	started chan<- struct{},
) {
	pending[instanceName] = struct{}{}

	started <- struct{}{}

	results <- providerLevelResult{
		id: instanceName, failure: failure, state: providerStateFailed,
	}
}

// captureFactProviderBinding reserves generation ownership before provider goroutines start.
func captureFactProviderBinding(binding factProviderBinding) (factProviderBinding, error) {
	capturer, ok := binding.provider.(factProviderCallCapturer)
	if !ok {
		return binding, nil
	}

	provider, err := capturer.captureFactProviderCall()
	if err != nil {
		return factProviderBinding{}, err
	}

	binding.provider = provider

	return binding, nil
}

// collectProviderSafely contains provider panics and returns a fail-closed level result.
func (r *checkpointRuntime) collectProviderSafely(
	ctx context.Context,
	target policyruntime.CompiledTarget,
	checkpoint string,
	instance policyruntime.CompiledProviderInstance,
	descriptor registry.ProviderDefinition,
	binding factProviderBinding,
	facts decision.FactSet,
	caller decision.CallerContext,
) (result providerLevelResult) {
	result = providerLevelResult{
		id: instance.Name(), failure: registry.ProviderFailureIndeterminate, state: providerStateFailed,
	}

	defer func() {
		if recover() != nil {
			result = providerLevelResult{
				id: instance.Name(), failure: registry.ProviderFailureIndeterminate, state: providerStateFailed,
			}
		}
	}()

	return r.collectProvider(ctx, target, checkpoint, instance, descriptor, binding, facts, caller)
}

// canceledProviderResults projects deterministic failure records for output that will be discarded.
func canceledProviderResults(pending map[string]struct{}, state providerState) []providerLevelResult {
	results := make([]providerLevelResult, 0, len(pending))

	for instanceName := range pending {
		results = append(results, providerLevelResult{
			id: instanceName, state: state, failure: registry.ProviderFailureIndeterminate,
		})
	}

	return results
}

// sortProviderResults orders one completed or canceled level by checkpoint-local instance identity.
func sortProviderResults(results []providerLevelResult) []providerLevelResult {
	sort.Slice(results, func(left int, right int) bool { return results[left].id < results[right].id })

	return results
}

// applyProviderResults records state and retains facts only from a reliable level.
func applyProviderResults(
	ordered []providerLevelResult,
	states map[string]providerState,
	report *runtimeReport,
) ([]decision.Fact, bool) {
	levelReliable := true

	for _, result := range ordered {
		states[result.id] = result.state
		report.providers = append(report.providers, providerRecord{
			id: result.id, use: result.use, reason: result.reason, state: result.state,
		})

		if !result.reliable && result.failure == registry.ProviderFailureIndeterminate {
			levelReliable = false
		}
	}

	if !levelReliable {
		return nil, false
	}

	collected := make([]decision.Fact, 0)

	for _, result := range ordered {
		if result.reliable {
			collected = append(collected, result.facts...)
		}
	}

	return collected, true
}

// collectProvider invokes one exact binding and assigns host-owned provenance.
func (r *checkpointRuntime) collectProvider(
	ctx context.Context,
	target policyruntime.CompiledTarget,
	checkpoint string,
	instance policyruntime.CompiledProviderInstance,
	descriptor registry.ProviderDefinition,
	binding factProviderBinding,
	facts decision.FactSet,
	caller decision.CallerContext,
) providerLevelResult {
	result := providerLevelResult{
		id: instance.Name(), use: instance.Use(), failure: descriptor.Failure(), state: providerStateFailed,
	}

	if nilDependency(binding.provider) {
		return result
	}

	providerContext, cancel := context.WithTimeout(ctx, descriptor.Timeout())
	defer cancel()

	provided, err := binding.provider.Collect(providerContext, factProviderInput{
		facts: facts, caller: caller, target: target.Target(), checkpoint: checkpoint,
	})
	if err != nil {
		if errors.Is(err, policyruntime.ErrProviderContractViolation) {
			result.failure = registry.ProviderFailureIndeterminate
		}

		if errors.Is(providerContext.Err(), context.DeadlineExceeded) ||
			errors.Is(err, context.DeadlineExceeded) {
			result.state = providerStateTimedOut
		}

		return result
	}

	provenance, err := decision.NewProvenance(binding.source, binding.authority, binding.component)
	if err != nil {
		result.failure = registry.ProviderFailureIndeterminate

		return result
	}

	declared := declaredProviderOutputs(instance, descriptor)
	result.facts = make([]decision.Fact, 0, len(provided))

	for _, output := range provided {
		if _, ok := declared[output.id]; !ok {
			result.failure = registry.ProviderFailureIndeterminate

			return result
		}

		normalized, normalizeErr := target.Schema().NormalizeValue(output.id, output.value)
		if normalizeErr != nil {
			result.failure = registry.ProviderFailureIndeterminate

			return result
		}

		fact, factErr := decision.NewFact(output.id, output.category, normalized, provenance)
		if factErr != nil {
			result.failure = registry.ProviderFailureIndeterminate

			return result
		}

		candidate, candidateErr := decision.NewFactSet([]decision.Fact{fact})
		if candidateErr != nil || target.Schema().ValidatePresentFacts(candidate) != nil {
			result.failure = registry.ProviderFailureIndeterminate

			return result
		}

		result.facts = append(result.facts, fact)
	}

	result.state = providerStateCompleted
	result.reliable = true

	return result
}

// declaredProviderOutputs unifies provider-wide and checkpoint-local fact output authority.
func declaredProviderOutputs(
	instance policyruntime.CompiledProviderInstance,
	descriptor registry.ProviderDefinition,
) map[string]struct{} {
	declared := stringSet(descriptor.ProducedFacts())

	if instance.Output() != "" {
		declared[instance.Output()] = struct{}{}
	}

	return declared
}

// providerDependencySkipped applies transitive safe skipping through compiled instance state.
func providerDependencySkipped(dependencies []string, states map[string]providerState) bool {
	for _, dependency := range dependencies {
		if states[dependency] != providerStateCompleted {
			return true
		}
	}

	return false
}

// indeterminate constructs one stable safe evaluation-failure projection.
func (r *checkpointRuntime) indeterminate(
	input checkpointEvaluation,
	target policyruntime.CompiledTarget,
	decisionID string,
	requestID string,
	code decision.StatusCode,
	report runtimeReport,
) runtimeEvaluation {
	report.failureCode = code

	status, _ := decision.NewStatus(code, "The admitted policy evaluation could not complete reliably.", nil)
	if report.replayUnsafe && status.Retryable() {
		code = decision.StatusCodeEffectReplayUnsafe
		status, _ = decision.NewStatus(code, "The admitted policy evaluation cannot be repeated safely.", nil)
	}

	report.outcomeCode = code

	metadata := policyMetadata(target, input.generation, report.policySet, report.rule)
	diagnostics := sanitizeDiagnostics(input.request, target, input.checkpoint.Name(), input.generation, code, report)
	response, _ := decision.NewDecisionResponse(decision.DecisionResponseInput{
		RequestID: requestID, DecisionID: decisionID, Effect: decision.EffectIndeterminate,
		Status: status, Policy: metadata, Diagnostics: diagnostics,
	})

	return runtimeEvaluation{
		response: response,
		report:   internalDecisionReport{checkpoint: input.checkpoint.Name(), generation: input.generation, runtime: report},
	}
}

// policyMetadata creates bounded metadata for selected rules and explicit no-match outcomes.
func policyMetadata(
	target policyruntime.CompiledTarget,
	generation uint64,
	policySet string,
	rule string,
) decision.PolicyMetadata {
	if policySet == "" {
		policySet = target.DefaultPolicySet().String()
	}

	if _, err := registry.ParsePolicySetID("runtime.policy", policySet); err != nil {
		policySet = target.Target().Namespace() + "/no_match"
	}

	metadata, _ := decision.NewPolicyMetadata(policySet, target.Schema().Identity().Version().String(), rule, generation)

	return metadata
}

// mergeAdmittedFacts adds checkpoint-local host facts without rebuilding caller authority.
func mergeAdmittedFacts(admitted decision.FactSet, checkpoint ...decision.FactSet) (decision.FactSet, error) {
	return decision.MergeFactSets(admitted, checkpoint...)
}

// stringSet indexes exact immutable identities.
func stringSet(values []string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}

	return result
}

// cloneFactProviderBindings copies one generation-owned binding map.
func cloneFactProviderBindings(input map[string]factProviderBinding) map[string]factProviderBinding {
	result := make(map[string]factProviderBinding, len(input))
	for id, binding := range input {
		result[id] = binding
	}

	return result
}

// compileConditionSets deeply owns referenced strict operands and precompiles network sets once per generation.
// Only registry.NetworkReferencePrefix sets are compiled as networks: the registry admits that reference
// family exclusively for cidr_contains, which reads nothing but the precompiled networks.
func compileConditionSets(input map[string][]decision.Value) map[string]conditionOperands {
	result := make(map[string]conditionOperands, len(input))
	for id, values := range input {
		operands := conditionOperands{values: append([]decision.Value(nil), values...)}

		if reference, ok := policyruntime.ConditionMaterialReference(id); ok &&
			strings.HasPrefix(reference, registry.NetworkReferencePrefix) {
			operands.networks = registry.NewNetworkSet(operands.values)
		}

		result[id] = operands
	}

	return result
}

// cloneTimeWindows deeply owns recurring time-window inputs from the captured generation.
func cloneTimeWindows(input map[string]policyruntime.CompiledTimeWindow) map[string]policyruntime.CompiledTimeWindow {
	result := make(map[string]policyruntime.CompiledTimeWindow, len(input))

	for id, window := range input {
		window.Days = append([]time.Weekday(nil), window.Days...)
		window.Intervals = append([]policyruntime.CompiledTimeInterval(nil), window.Intervals...)
		result[id] = window
	}

	return result
}

type randomCorrelationIDGenerator struct{}

// Next generates one fresh cryptographically random bounded identity.
func (randomCorrelationIDGenerator) Next(prefix string) (string, error) {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}

	return prefix + "-" + hex.EncodeToString(buffer), nil
}

// safeStatusMessage returns one stable public message for completed outcomes.
func safeStatusMessage(effect decision.Effect) string {
	switch effect {
	case decision.EffectPermit:
		return "The policy explicitly permitted the operation."
	case decision.EffectDeny:
		return "The policy denied the operation."
	case decision.EffectNotApplicable:
		return "No applicable policy rule selected a decision."
	default:
		return "The policy evaluation completed."
	}
}

// selectedProviderCompleted reports whether one required provider completed successfully.
func selectedProviderCompleted(records []providerRecord, id string) bool {
	for _, record := range records {
		if record.id == id {
			return record.state == providerStateCompleted
		}
	}

	return false
}

// providerAliasStatus maps internal provider state to the fixed public vocabulary.
func providerAliasStatus(state providerState) string {
	switch state {
	case providerStateCompleted:
		return "completed"
	case providerStateSkipped:
		return "skipped"
	case providerStateUnavailable:
		return "unavailable"
	case providerStateTimedOut:
		return "timed_out"
	default:
		return string(providerStateFailed)
	}
}
