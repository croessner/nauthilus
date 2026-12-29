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

package core

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/lualib/luaseal"
	"github.com/croessner/nauthilus/v4/server/lualib/vmpool"
	"github.com/croessner/nauthilus/v4/server/policy"
	policycollection "github.com/croessner/nauthilus/v4/server/policy/collection"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	decisionservice "github.com/croessner/nauthilus/v4/server/policy/decision/service"
	"github.com/croessner/nauthilus/v4/server/policy/effectsupervisor"
	"github.com/croessner/nauthilus/v4/server/policy/report"

	lua "github.com/croessner/gopher-lua-jit"
	"github.com/gin-gonic/gin"
)

const (
	authnCandidateRuntimeOwnerKey                = "authn_candidate_runtime_owner"
	authnCandidateOutcomeEffectAcceptanceFailure = "auth.outcome.effect_acceptance_failure"
	authnCandidateResponseSourceEffectAcceptance = "effect_acceptance"
)

type authnCandidateHost interface {
	prepareAuthnCandidateExecution(
		context.Context,
		AuthInput,
		policy.Operation,
	) (*authnCandidateExecution, context.Context, error)
}

type authnCandidateExecution struct {
	executeEffect  func(report.EffectRequest) effectsupervisor.Result
	auth           *AuthState
	backendResult  *PassDBResult
	backendOutcome pluginapi.BackendOutcomeView
	hostEvidence   authnHostEvidence
	ginCtx         *gin.Context
	capture        *CaptureResponseWriter
	selected       map[string]*report.FinalDecision
	// presented is the presentation the latest finalized checkpoint answered with.
	presented *report.FinalDecision
	// transport records how the client request of this run was answered.
	transport *PostActionTransportRecorder
	// outcome holds the terminal result of this run; detached post-actions keep only this cell, not the execution.
	outcome  *authnTerminalOutcomeCell
	accounts AccountList
	// backendSkipped lists the provider instances skipped because the backend settled without a result.
	backendSkipped []string
	backendPlan    backendExecutionPlan
	providerFacts  decision.FactSet
	// hostSession and hostCheckpoint are the session and checkpoint whose host providers run now; the affinity gate
	// evaluates named conditions and checkpoint facts through them.
	hostSession    decisionservice.DecisionSession
	hostCheckpoint string
	backendAccount string
	// environmentTrigger names the first environment source that triggered; it stays a fact until the policy
	// selects a pre-auth deny.
	environmentTrigger string
	nativeFailure      nativeEffectFailure
	operation          policy.Operation
	mu                 sync.Mutex
	authResult         definitions.AuthResult
	preAuthResult      definitions.AuthResult
	preAuthReady       bool
	finalReady         bool
	bruteForceRun      bool
	// bruteForceEnforced records that the affinity gate enforced a deferred ban hit; no backend may verify then.
	bruteForceEnforced bool
	environmentRun     bool
	backendReady       bool
	backendCached      bool
	subjectReady       bool

	// projectionMu guards projections, the per-request cache of projected standard auth attributes, and
	// standardFacts, the complete standard auth fact set per checkpoint.
	projectionMu      sync.Mutex
	projectionContext *policycollection.DecisionContext
	projections       map[string]authnAttributeProjection
	standardFacts     map[string]authnStandardFacts
}

// prepareAuthnCandidateExecution creates request-local host state after Decision Service admission.
func (s *authApplicationService) prepareAuthnCandidateExecution(
	ctx context.Context,
	input AuthInput,
	operation policy.Operation,
) (*authnCandidateExecution, context.Context, error) {
	hostCtx := ctx
	gate := PostActionFinalizationGateFromContext(hostCtx)

	if gate == nil || gate.Boundary() != authnCandidateFinalizationBoundary(input) {
		return nil, ctx, fmt.Errorf("%w: authn candidate finalization gate", ErrAuthApplicationDependencyMissing)
	}

	auth, ginCtx, capture, err := s.newAuthState(hostCtx, input)
	if err != nil {
		return nil, ctx, err
	}

	if operation == policy.OperationListAccounts && !auth.Request.ListAccounts {
		return nil, ctx, &AuthPermissionDeniedError{Reason: "missing required scope: " + definitions.ScopeListAccounts}
	}

	ginCtx.Set(authnCandidateRuntimeOwnerKey, true)

	// From here on the final authn log value follows host credential evidence only; it is false until a verdict is frozen.
	auth.Runtime.credentialVerdictOwned = true
	execution := &authnCandidateExecution{
		auth:      auth,
		ginCtx:    ginCtx,
		capture:   capture,
		selected:  make(map[string]*report.FinalDecision),
		operation: operation,
		transport: PostActionTransportRecorderFromContext(hostCtx),
		outcome:   &authnTerminalOutcomeCell{},
	}
	hostCtx = decisionservice.ContextWithAuthnDecisionSource(hostCtx, execution)
	hostCtx = contextWithAuthnPolicyEffectOwner(hostCtx, execution)
	hostCtx = contextWithAuthnLuaActionOwner(hostCtx, execution)
	hostCtx = decisionservice.ContextWithAuthnNativeEffectHost(hostCtx, execution)
	hostCtx = decisionservice.ContextWithRequestSession(hostCtx, auth.Runtime.GUID)

	return execution, hostCtx, nil
}

// installAuthnLuaFactDeclarations registers exact generation-owned script facts before any Lua callback runs.
func (e *authnCandidateExecution) installAuthnLuaFactDeclarations(
	session decisionservice.DecisionSession,
	required bool,
) error {
	policyCtx := e.auth.requestPolicyContext(e.ginCtx)
	if policyCtx == nil {
		return fmt.Errorf("authn Policy context is unavailable")
	}

	attributeSession, attributesOK := session.(decisionservice.AuthnPolicyAttributeSession)
	if !attributesOK {
		if required {
			return fmt.Errorf("authn Policy attribute session is unavailable")
		}
	} else if err := policyCtx.AddAuthnPolicyAttributes(attributeSession.AuthnPolicyAttributes()); err != nil {
		return err
	}

	factSession, ok := session.(decisionservice.AuthnLuaFactSession)
	if !ok {
		if required {
			return fmt.Errorf("authn Lua fact session is unavailable")
		}

		return nil
	}

	return policyCtx.AddAuthnLuaFactDeclarations(factSession.AuthnLuaFacts())
}

// prepareCheckpoint runs only the ordered host providers owned by one compiled checkpoint.
func (e *authnCandidateExecution) prepareCheckpoint(
	session decisionservice.DecisionSession,
	checkpoint decisionservice.CheckpointPlan,
) (authnApplicationResult, error) {
	if e == nil || e.auth == nil || e.ginCtx == nil {
		return authnApplicationResult{}, ErrAuthOutcomeMissing
	}

	hostSession, ok := session.(decisionservice.AuthnHostExecutionSession)
	if !ok {
		return authnApplicationResult{}, fmt.Errorf("authn host execution session is unavailable")
	}

	if facts, available := session.(decisionservice.AuthnProviderFactSession); available {
		e.providerFacts = facts.AuthnProviderFacts()
	}

	e.hostSession = session
	e.hostCheckpoint = checkpoint.Name()

	for {
		facts, err := e.authnHostScheduleFacts(checkpoint.Name())
		if err != nil {
			return authnApplicationResult{}, fmt.Errorf("build authn host schedule facts: %w", err)
		}

		directive, found, err := hostSession.NextAuthnHostProvider(decisionservice.AuthnHostScheduleInput{
			Checkpoint: checkpoint.Name(), Facts: facts, Authenticated: e.auth.Runtime.Authenticated,
			BackendUnavailable: e.backendSettledWithoutResult(),
		})
		if err != nil {
			return authnApplicationResult{}, fmt.Errorf("schedule authn checkpoint %q: %w", checkpoint.Name(), err)
		}

		if !found {
			break
		}

		if directive.Disposition() == decisionservice.AuthnHostDispositionSkipped {
			e.noteBackendSkippedProvider(directive)

			continue
		}

		if directive.Disposition() != decisionservice.AuthnHostDispositionRun {
			return authnApplicationResult{}, fmt.Errorf(
				"authn checkpoint %q returned unsupported host disposition %q",
				checkpoint.Name(),
				directive.Disposition(),
			)
		}

		instance := directive.Instance()
		terminal, state, executeErr := e.prepareProviderInstance(session, instance.Use())

		receiptErr := hostSession.RecordAuthnHostProvider(decisionservice.AuthnHostReceipt{
			Checkpoint: checkpoint.Name(), Instance: instance.Name(), State: state,
			Authenticated: e.auth.Runtime.Authenticated, Terminal: terminal,
		})
		if receiptErr != nil {
			return authnApplicationResult{}, fmt.Errorf("record authn host provider %q: %w", instance.Name(), receiptErr)
		}

		if executeErr != nil {
			return authnApplicationResult{}, fmt.Errorf("execute authn host provider %q: %w", instance.Name(), executeErr)
		}

		if terminal {
			if completeErr := hostSession.CompleteAuthnHostSchedule(checkpoint.Name()); completeErr != nil {
				return authnApplicationResult{}, fmt.Errorf(
					"complete terminal authn checkpoint %q: %w",
					checkpoint.Name(),
					completeErr,
				)
			}

			break
		}
	}

	if checkpoint.Name() == string(policy.StageSubjectAnalysis) {
		e.completeSubjectCheckpoint()
	}

	return e.currentResult(), nil
}

// noteBackendSkippedProvider remembers a provider the scheduler skipped for want of a backend result, so the
// terminal tempfail log line can name what the failed backend left unanswered.
func (e *authnCandidateExecution) noteBackendSkippedProvider(directive decisionservice.AuthnHostDirective) {
	if directive.Reason() != decisionservice.AuthnHostReasonBackendUnavailable {
		return
	}

	instance := directive.Instance()
	e.backendSkipped = append(e.backendSkipped, instance.Name()+":"+directive.Reason())
}

// authnHostScheduleFacts projects current request observations for the next plan-local guard.
func (e *authnCandidateExecution) authnHostScheduleFacts(checkpoint string) (decision.FactSet, error) {
	target, err := decision.NewTarget(policy.AuthnNamespace, string(e.operation))
	if err != nil {
		return decision.FactSet{}, err
	}

	return e.StandardAuthFacts(e.ginCtx.Request.Context(), target, checkpoint)
}

// prepareProviderInstance executes only the exact instance yielded by the captured scheduler.
func (e *authnCandidateExecution) prepareProviderInstance(
	session decisionservice.DecisionSession,
	providerID string,
) (bool, decisionservice.AuthnHostReceiptState, error) {
	receipt := decisionservice.AuthnHostReceiptCompleted

	var (
		terminal bool
		err      error
	)

	switch providerID {
	case policy.AuthnProviderBruteForce:
		terminal = e.prepareBruteForceProvider()
	case policy.AuthnProviderBruteForceAffinity:
		terminal = e.prepareBruteForceAffinityProvider()
	case policy.AuthnProviderEnvironment:
		terminal = e.prepareBuiltinEnvironmentProvider()
	case policy.AuthnProviderTLSEncryption:
		terminal = e.prepareEnvironmentProviders(authnEnvironmentProviderPlan{tls: true, policyScheduled: true})
	case policy.AuthnProviderRelayDomains:
		terminal = e.prepareEnvironmentProviders(authnEnvironmentProviderPlan{relay: true})
	case policy.AuthnProviderRBL:
		terminal = e.prepareEnvironmentProviders(authnEnvironmentProviderPlan{rbl: true, policyScheduled: true})
	case policy.AuthnProviderBackend:
		terminal, err = e.prepareBuiltinBackendProvider()
	case policy.AuthnProviderLDAPBackend, policy.AuthnProviderLuaBackend, policy.AuthnProviderPluginBackendOrder:
		terminal, err = e.prepareTypedBackendProvider(providerID)
	case policy.AuthnProviderSubject:
		terminal, err = e.prepareBuiltinSubjectProvider()
	case policy.AuthnProviderAccount:
		e.prepareAccountProvider()
	default:
		terminal, err = e.prepareConfiguredHostProvider(session, providerID)
	}

	if err != nil {
		receipt = decisionservice.AuthnHostReceiptFailed
		if e.ginCtx.Request.Context().Err() == context.DeadlineExceeded {
			receipt = decisionservice.AuthnHostReceiptTimedOut
		}
	}

	return terminal, receipt, err
}

// prepareBuiltinEnvironmentProvider completes the code-owned environment slot without selecting legacy scripts.
func (e *authnCandidateExecution) prepareBuiltinEnvironmentProvider() bool {
	e.environmentRun = true

	return false
}

type authnCompiledLuaSource interface {
	OpenCompiledLuaSource() (string, *lua.FunctionProto, error)
	LuaPoolKey() string
	LuaPoolManager() *vmpool.Manager
	SealedLuaModules() *luaseal.Modules
}

// prepareConfiguredHostProvider dispatches one exact generation-owned source binding.
func (e *authnCandidateExecution) prepareConfiguredHostProvider(
	session decisionservice.DecisionSession,
	providerID string,
) (bool, error) {
	provider, err := resolveConfiguredAuthnHostProvider(session, providerID)
	if err != nil {
		return false, err
	}

	if terminal, handled, nativeErr := e.prepareConfiguredNativeHostProvider(providerID, provider); handled {
		return terminal, nativeErr
	}

	return e.prepareConfiguredLuaHostProvider(providerID, provider)
}

// resolveConfiguredAuthnHostProvider selects one exact provider from the admitted generation session.
func resolveConfiguredAuthnHostProvider(
	session decisionservice.DecisionSession,
	providerID string,
) (decisionservice.AuthnHostProvider, error) {
	hostSession, ok := session.(decisionservice.AuthnHostProviderSession)
	if !ok {
		return nil, fmt.Errorf("authn host provider session is unavailable")
	}

	provider, found := hostSession.AuthnHostProvider(providerID)
	if !found || provider == nil || provider.ID() != providerID {
		return nil, fmt.Errorf("configured authn host provider %q is unavailable", providerID)
	}

	return provider, nil
}

// prepareConfiguredNativeHostProvider dispatches native source kinds and reports whether it handled the provider.
func (e *authnCandidateExecution) prepareConfiguredNativeHostProvider(
	providerID string,
	provider decisionservice.AuthnHostProvider,
) (bool, bool, error) {
	switch provider.Kind() {
	case decisionservice.AuthnHostProviderKindNativeEnvironment:
		native, ok := provider.(decisionservice.AuthnNativeEnvironmentProvider)
		if !ok {
			return false, true, fmt.Errorf("configured authn host provider %q has no native environment owner", providerID)
		}

		terminal, err := e.prepareNativeEnvironmentSource(providerID, native)

		return terminal, true, err
	case decisionservice.AuthnHostProviderKindNativeSubject:
		native, ok := provider.(decisionservice.AuthnNativeSubjectProvider)
		if !ok {
			return false, true, fmt.Errorf("configured authn host provider %q has no native subject owner", providerID)
		}

		terminal, err := e.prepareNativeSubjectSource(providerID, native)

		return terminal, true, err
	default:
		return false, false, nil
	}
}

// prepareConfiguredLuaHostProvider opens and dispatches one compiled Lua source owner.
func (e *authnCandidateExecution) prepareConfiguredLuaHostProvider(
	providerID string,
	provider decisionservice.AuthnHostProvider,
) (bool, error) {
	compiled, ok := provider.(authnCompiledLuaSource)
	if !ok {
		return false, fmt.Errorf("configured authn host provider %q has no compiled source", providerID)
	}

	name, prototype, err := compiled.OpenCompiledLuaSource()
	if err != nil {
		return false, fmt.Errorf("open configured authn host provider %q: %w", providerID, err)
	}

	poolKey := vmpool.PoolKey(compiled.LuaPoolKey())
	pools := compiled.LuaPoolManager()

	if name == "" || prototype == nil || poolKey == "" || pools == nil {
		return false, fmt.Errorf("configured authn host provider %q is incomplete", providerID)
	}

	switch provider.Kind() {
	case decisionservice.AuthnHostProviderKindLuaEnvironment:
		return e.prepareLuaEnvironmentSource(name, prototype, pools, poolKey, compiled.SealedLuaModules())
	case decisionservice.AuthnHostProviderKindLuaSubject:
		return e.prepareLuaSubjectSource(name, prototype, pools, poolKey, compiled.SealedLuaModules())
	default:
		return false, fmt.Errorf(
			"configured authn host provider %q has unsupported kind %q",
			providerID,
			provider.Kind(),
		)
	}
}

// prepareLuaEnvironmentSource applies one captured script result to request-local host state.
func (e *authnCandidateExecution) prepareLuaEnvironmentSource(
	name string,
	prototype *lua.FunctionProto,
	pools *vmpool.Manager,
	poolKey vmpool.PoolKey,
	modules *luaseal.Modules,
) (bool, error) {
	triggered, aborted, err := e.auth.EnvironmentLuaSource(e.ginCtx, name, prototype, pools, poolKey, modules)

	e.environmentRun = true
	if err != nil {
		e.preAuthResult = definitions.AuthResultTempFail

		return true, nil
	}

	if triggered {
		e.noteEnvironmentTrigger(definitions.ControlLua)

		return true, nil
	}

	if aborted {
		e.preAuthResult = definitions.AuthResultOK

		return false, nil
	}

	return false, nil
}

// prepareLuaSubjectSource applies one captured subject script after backend state exists.
func (e *authnCandidateExecution) prepareLuaSubjectSource(
	name string,
	prototype *lua.FunctionProto,
	pools *vmpool.Manager,
	poolKey vmpool.PoolKey,
	modules *luaseal.Modules,
) (bool, error) {
	if e.backendResult == nil || !e.backendReady {
		return false, fmt.Errorf("generation-owned Lua subject provider has no backend result")
	}

	subject := e.auth.deps.HostServices.subject
	if subject == nil {
		return false, fmt.Errorf("generation-owned Lua subject runner is unavailable")
	}

	e.settleSubjectResult(subject.AnalyzeSource(
		e.ginCtx,
		e.auth.View(),
		e.backendResult,
		name,
		prototype,
		pools,
		poolKey,
		modules,
	))
	e.enforceHostCredentialBound()

	return e.subjectEndsCheckpoint(), nil
}

// settleSubjectResult records one subject source result and reports whether it ends the subject checkpoint.
// A result other than success leaves the request unauthenticated for every source kind, so run_if=authenticated
// providers, post-actions, and request snapshots observe the failed outcome. The frozen host credential evidence,
// which the final authn log field reports, is not touched.
func (e *authnCandidateExecution) settleSubjectResult(result definitions.AuthResult) bool {
	e.authResult = result
	e.subjectReady = true

	if !e.subjectEndsCheckpoint() {
		return false
	}

	e.auth.Runtime.Authenticated = false

	return true
}

// subjectEndsCheckpoint reports whether the current subject result stops further subject providers.
func (e *authnCandidateExecution) subjectEndsCheckpoint() bool {
	return e.authResult != definitions.AuthResultOK && e.authResult != definitions.AuthResultUnset
}

// prepareBruteForceProvider executes the request-local brute-force owner once.
func (e *authnCandidateExecution) prepareBruteForceProvider() bool {
	if e.preAuthReady || e.bruteForceRun {
		return e.preAuthResult != definitions.AuthResultUnset && e.preAuthResult != definitions.AuthResultOK
	}

	e.bruteForceRun = true
	if !e.auth.CheckBruteForce(e.ginCtx) {
		return false
	}

	e.preAuthResult = definitions.AuthResultFail
	if e.auth.Runtime.BruteForceError {
		e.preAuthResult = definitions.AuthResultTempFail
	}

	return true
}

// prepareEnvironmentProviders executes the exact selected environment subplan once.
func (e *authnCandidateExecution) prepareEnvironmentProviders(plan authnEnvironmentProviderPlan) bool {
	if e.preAuthReady {
		return e.preAuthResult != definitions.AuthResultUnset && e.preAuthResult != definitions.AuthResultOK
	}

	e.environmentRun = true
	e.preAuthResult = e.auth.handleEnvironmentProviders(e.ginCtx, plan)

	return e.preAuthResult != definitions.AuthResultOK
}

// prepareBuiltinBackendProvider executes the configured backend order without selecting legacy subject scripts.
func (e *authnCandidateExecution) prepareBuiltinBackendProvider() (bool, error) {
	return e.prepareBackendPlan(e.auth.buildBackendExecutionPlan())
}

// prepareTypedBackendProvider executes one exact backend family without running subject work.
func (e *authnCandidateExecution) prepareTypedBackendProvider(providerID string) (bool, error) {
	plan, err := e.auth.buildAuthnTypedBackendExecutionPlan(providerID)
	if err != nil {
		return false, err
	}

	return e.prepareBackendPlan(plan)
}

// prepareBackendPlan stages one request-owned backend result for the separate subject checkpoint.
func (e *authnCandidateExecution) prepareBackendPlan(plan backendExecutionPlan) (bool, error) {
	if e.backendReady || e.backendResult != nil {
		return false, fmt.Errorf("authn backend provider already executed")
	}

	if e.bruteForceBlocksCredentialCheck() {
		return true, nil
	}

	if result := e.auth.usernamePasswordChecks(); result != definitions.AuthResultUnset {
		e.auth.recordPolicyBackendResult(e.ginCtx, result, nil, nil)
		e.settleCredential(result, false)

		return true, nil
	}

	if e.auth.submitsAppPassword() {
		adapted, proceed := e.appPasswordPlan(plan)
		if !proceed {
			return false, nil
		}

		plan = adapted
	} else if e.auth.probesAppPassword() && e.auth.Cfg().GetServer().GetAppPasswords().IsEnabled() {
		plan = plan.withoutPasswordCache().withAppPasswordProbe()

		return e.prepareVerifiedBackendResult(plan)
	} else if e.auth.Runtime.ownSearch {
		plan = plan.withoutPasswordCache()
	}

	if e.prepareCachedBackendResult(plan) {
		return false, nil
	}

	return e.prepareVerifiedBackendResult(plan)
}

// prepareCachedBackendResult installs a positive hit using its restored canonical identity, including attribute-backed accounts.
func (e *authnCandidateExecution) prepareCachedBackendResult(plan backendExecutionPlan) bool {
	result, found := e.auth.takePositiveBackendAuthenticationCache(e.ginCtx, plan)
	if !found {
		return false
	}

	e.auth.recordPolicyBackendResult(e.ginCtx, definitions.AuthResultOK, result, nil)
	account := e.auth.GetAccount()
	e.captureBackendOutcome(result, account)
	e.backendResult = result
	e.backendPlan = plan
	e.backendAccount = account
	e.backendReady = true
	e.backendCached = true
	e.settleCredential(definitions.AuthResultOK, result.UserFound)

	return true
}

// prepareVerifiedBackendResult executes the selected backend plan and captures its request-owned result.
func (e *authnCandidateExecution) prepareVerifiedBackendResult(plan backendExecutionPlan) (bool, error) {
	result, err := e.auth.processVerifyPassword(e.ginCtx, plan.passDBs)
	if err != nil {
		e.recordBackendFailure(result, err)

		return true, nil
	}

	if result == nil {
		e.recordBackendFailure(nil, nil)

		return true, nil
	}

	accountName, err := e.auth.processUserFound(result)
	if err != nil {
		PutPassDBResultToPool(result)

		e.recordBackendFailure(nil, err)

		return true, nil
	}

	e.installVerifiedBackendResult(plan, result, accountName)

	return false, nil
}

// recordBackendFailure projects one backend failure onto request-local auth and Policy state.
//
// Every backend error still answers TempFail, because answering anything else
// without knowing the cause would count technical faults as wrong credentials
// and lock users out of their own addresses. Errors that no backend classified
// are logged so the gap is visible instead of silent; see
// errors.IsBackendTechnicalFailure for the classes backends are expected to use.
func (e *authnCandidateExecution) recordBackendFailure(result *PassDBResult, err error) {
	if err != nil && !errors.IsBackendTechnicalFailure(err) {
		level.Warn(e.auth.Logger()).Log(
			definitions.LogKeyGUID, e.auth.Runtime.GUID,
			definitions.LogKeyMsg, "Unclassified backend error answered as a temporary failure",
			definitions.LogKeyError, err,
		)
	}

	e.auth.recordTempFailError(cmp.Or(err, error(errors.ErrNoPassDBResult)))

	e.auth.Runtime.Authenticated = false
	e.auth.recordPolicyBackendResult(e.ginCtx, definitions.AuthResultTempFail, result, err)
	e.settleCredential(definitions.AuthResultTempFail, result != nil && result.UserFound)
}

// installVerifiedBackendResult completes the staged backend state after identity normalization succeeds.
func (e *authnCandidateExecution) installVerifiedBackendResult(
	plan backendExecutionPlan,
	result *PassDBResult,
	accountName string,
) {
	e.captureBackendOutcome(result, accountName)
	e.auth.loadBruteForceHistories(e.ginCtx, accountName)
	e.auth.applyBackendResult(e.ginCtx, result)
	e.auth.storePositiveBackendAuthentication(e.ginCtx, result)
	e.backendResult = result
	e.backendPlan = plan
	e.backendAccount = accountName

	e.backendReady = true
	e.settleCredential(verifiedBackendVerdict(result, e.auth.Runtime.BruteForceError), result.UserFound)

	if e.authResult == definitions.AuthResultOK {
		e.recordBruteForceAffinity()
	}
}

// verifiedBackendVerdict classifies one verified backend result before subject processing can change it.
func verifiedBackendVerdict(result *PassDBResult, bruteForceError bool) definitions.AuthResult {
	switch {
	case result.Authenticated:
		return definitions.AuthResultOK
	case bruteForceError:
		// Brute-force accounting could not classify this failure. Answering a
		// credential rejection would both mislead the client and feed the very
		// counters that could not be read.
		return definitions.AuthResultTempFail
	default:
		return definitions.AuthResultFail
	}
}

// captureBackendOutcome freezes independent credential evidence before mutable subject processing.
// Missing host metadata disables learning without changing the authentication result.
func (e *authnCandidateExecution) captureBackendOutcome(result *PassDBResult, account string) {
	if e == nil || e.auth == nil || result == nil || e.backendOutcome.Observed() ||
		e.auth.Request.NoAuth || e.auth.Request.ListAccounts {
		return
	}

	status := pluginapi.BackendOutcomeBadCredentials
	if result.Authenticated {
		status = pluginapi.BackendOutcomeAuthenticated
	}

	outcome, err := pluginapi.NewBackendOutcomeView(e.auth.Runtime.GUID, account, status, time.Now())
	if err == nil {
		e.backendOutcome = outcome
	}
}

// backendSettledWithoutResult reports that backend work already ended the request with a failure or temporary
// failure but staged no backend result, for example when the backend was unreachable or the credentials were empty.
// Subject providers have nothing to analyze then and must be skipped instead of failing the whole request.
func (e *authnCandidateExecution) backendSettledWithoutResult() bool {
	return !e.backendReady && e.backendResult == nil &&
		e.authResult != definitions.AuthResultUnset && e.authResult != definitions.AuthResultOK
}

// prepareBuiltinSubjectProvider records exact backend subject state without selecting legacy scripts.
func (e *authnCandidateExecution) prepareBuiltinSubjectProvider() (bool, error) {
	if !e.backendReady || e.backendResult == nil {
		return false, fmt.Errorf("authn subject provider has no exact backend result")
	}

	e.subjectReady = true

	return e.subjectEndsCheckpoint(), nil
}

// completeSubjectCheckpoint finalizes backend ownership after every selected subject provider has run.
func (e *authnCandidateExecution) completeSubjectCheckpoint() {
	if !e.backendReady || e.backendResult == nil {
		return
	}

	e.subjectReady = true
	e.finalReady = true
	e.finishTypedBackendProvider()
}

// finishTypedBackendProvider applies cache/post-action projection and releases the request-owned backend result.
func (e *authnCandidateExecution) finishTypedBackendProvider() {
	if e.backendResult == nil {
		return
	}

	if !e.backendCached {
		if err := e.auth.processFinalAuthCache(
			e.ginCtx,
			e.backendResult,
			e.authResult,
			e.backendAccount,
			e.backendPlan,
		); err != nil {
			e.auth.Runtime.Authenticated = false
			e.auth.recordPolicyBackendResult(e.ginCtx, definitions.AuthResultTempFail, e.backendResult, err)
			e.authResult = definitions.AuthResultTempFail
			e.updateHostEvidence(func(evidence *authnHostEvidence) {
				evidence.lowerCredential(definitions.AuthResultTempFail)
			})
		}
	}

	e.auth.storePolicyPostActionResult(e.ginCtx, e.backendResult)
	PutPassDBResultToPool(e.backendResult)
	e.backendResult = nil
}

// release drops request-owned backend state when a terminal checkpoint prevents subject execution.
func (e *authnCandidateExecution) release() {
	if e == nil {
		return
	}

	if e.backendResult != nil {
		PutPassDBResultToPool(e.backendResult)
		e.backendResult = nil
	}

	if result, owned := takePolicyPostActionResult(e.ginCtx); owned {
		PutPassDBResultToPool(result)
	}
}

// prepareAccountProvider runs the existing account provider once and freezes its completion as host evidence.
func (e *authnCandidateExecution) prepareAccountProvider() {
	if e.finalReady {
		return
	}

	e.finalReady = true

	accounts, errSeen := e.auth.listUserAccounts()
	e.accounts = accounts

	verdict := definitions.AuthResultOK
	if errSeen {
		verdict = definitions.AuthResultTempFail
	}

	e.updateHostEvidence(func(evidence *authnHostEvidence) {
		evidence.freezeAccounts(verdict)
	})
}

// currentResult projects collected host state without publishing a terminal response.
func (e *authnCandidateExecution) currentResult() authnApplicationResult {
	if e.operation == policy.OperationListAccounts {
		return authnApplicationResult{accounts: listAccountsSuccessOutcome(e.auth, e.ginCtx, e.accounts)}
	}

	result := e.authResult
	if result == definitions.AuthResultUnset {
		result = e.preAuthResult
	}

	return authnApplicationResult{auth: authnCandidateOutcomeFromRuntime(e.auth, result)}
}

// authnCandidateOutcomeFromRuntime projects backend-owned payloads before final policy presentation.
func authnCandidateOutcomeFromRuntime(auth *AuthState, result definitions.AuthResult) *AuthOutcome {
	if auth == nil {
		return nil
	}

	decision := authnCandidateDecisionFromResult(auth.policyOperation(), result)
	status := auth.Runtime.StatusCodeOK

	switch decision {
	case AuthDecisionFail:
		status = auth.Runtime.StatusCodeFail
	case AuthDecisionTempFail:
		status = auth.Runtime.StatusCodeInternalError
	}

	ctx := auth.Request.HTTPClientContext

	return authOutcomeFromState(
		ctx,
		auth,
		decision,
		authTerminalState(decision),
		"",
		status,
		NewAuthResponseSettings(auth.Cfg()),
	)
}

// authnCandidateDecisionFromResult maps the existing backend result before policy selection.
func authnCandidateDecisionFromResult(operation policy.Operation, result definitions.AuthResult) AuthDecision {
	switch result {
	case definitions.AuthResultOK:
		return AuthDecisionOK
	case definitions.AuthResultFail, definitions.AuthResultEmptyPassword:
		return AuthDecisionFail
	case definitions.AuthResultEmptyUsername:
		if emptyUsernameDenied(operation) {
			return AuthDecisionFail
		}

		return AuthDecisionTempFail
	case definitions.AuthResultTempFail:
		return AuthDecisionTempFail
	default:
		return AuthDecisionUnset
	}
}

// emptyUsernameDenied reports whether an empty username settles as an ordinary failed login: authenticate denies it
// like a wrong password, while identity lookups keep the temporary failure.
func emptyUsernameDenied(operation policy.Operation) bool {
	return operation == policy.OperationAuthenticate
}

// StandardAuthEffectsEnabled reports the established request-local obligation gate.
func (e *authnCandidateExecution) StandardAuthEffectsEnabled(
	ctx context.Context,
	target decision.Target,
	checkpoint string,
) bool {
	if e == nil || e.ginCtx == nil || target.Action() != string(e.operation) {
		return false
	}

	if checkpoint != string(policy.StagePreAuth) && checkpoint != string(policy.StageAuthDecision) {
		return false
	}

	mode, ok := decisionservice.CapturedPolicyMode(ctx)
	if !ok {
		return false
	}

	return policyEffectsEnabled(mode)
}

// CaptureAuthnDecision retains presentation metadata before effect execution starts.
func (e *authnCandidateExecution) CaptureAuthnDecision(
	_ context.Context,
	_ decision.Target,
	checkpoint string,
	final *report.FinalDecision,
) {
	if e == nil || final == nil {
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.selected[checkpoint] = report.CloneFinalDecision(final)
	e.captureAuthnPolicyReport(checkpoint, final)
	e.applyEnvironmentRejection(final)
}

// captureAuthnPolicyReport records catalog selections in the established diagnostic vocabulary.
func (e *authnCandidateExecution) captureAuthnPolicyReport(
	checkpoint string,
	final *report.FinalDecision,
) {
	if e == nil || e.auth == nil || final == nil {
		return
	}

	policyCtx := existingPolicyContext(e.ginCtx)
	if policyCtx == nil {
		return
	}

	if e.deferAuthnPreAuthPassReport(checkpoint, final) {
		return
	}

	if checkpoint == string(policy.StageAuthDecision) && final.Stage != policy.StagePreAuth {
		e.appendDeferredAuthnPreAuthPass(policyCtx)
	}

	appendAuthnPolicyReportDecision(policyCtx, final)
}

// deferAuthnPreAuthPassReport waits until authenticate has completed its semantic pre-auth providers.
func (e *authnCandidateExecution) deferAuthnPreAuthPassReport(
	checkpoint string,
	final *report.FinalDecision,
) bool {
	return e.operation == policy.OperationAuthenticate &&
		checkpoint == string(policy.StagePreAuth) &&
		final.PolicyName == "implicit_pre_auth_pass"
}

// appendDeferredAuthnPreAuthPass restores the legacy report order before a final auth decision.
func (e *authnCandidateExecution) appendDeferredAuthnPreAuthPass(policyCtx *policycollection.DecisionContext) {
	for _, selected := range policyCtx.Report().Policies {
		if selected.Stage == policy.StagePreAuth {
			return
		}
	}

	preAuth := e.selected[string(policy.StagePreAuth)]
	if preAuth != nil {
		appendAuthnPolicyReportDecision(policyCtx, preAuth)
	}
}

// appendAuthnPolicyReportDecision appends one detached catalog selection to the legacy report shape.
func appendAuthnPolicyReportDecision(
	policyCtx *policycollection.DecisionContext,
	final *report.FinalDecision,
) {
	if policyCtx == nil || final == nil {
		return
	}

	policyReport := policyCtx.Report()
	cloned := report.CloneFinalDecision(final)
	markAuthnPolicyResponseDetail(policyCtx, cloned.ResponseMessage)
	policyReport.Policies = append(policyReport.Policies, report.PolicyDecision{
		Name: cloned.PolicyName, Reason: cloned.Reason, OutcomeMarker: cloned.OutcomeMarker,
		ResponseMarker: cloned.ResponseMarker, FSMEventMarker: cloned.FSMEventMarker,
		Stage: cloned.Stage, Effect: cloned.Effect, Control: cloned.Control,
		ResponseMessage: cloned.ResponseMessage, ResponseLanguage: cloned.ResponseLanguage,
		Obligations: cloned.Obligations, Advice: cloned.Advice,
	})

	policyReport.Stage = final.Stage
	if final.Effect != policy.DecisionNeutral {
		policyReport.Final = report.CloneFinalDecision(final)
	}
}

// markAuthnPolicyResponseDetail preserves legacy evidence that a public detail was selected. The decision context
// owns the attribute map, so the mark goes through it and advances the attribute revision.
func markAuthnPolicyResponseDetail(
	policyCtx *policycollection.DecisionContext,
	selection *report.ResponseMessageSelection,
) {
	if selection == nil || selection.Source != policy.ResponseSourceAttributeDetail || selection.FallbackUsed {
		return
	}

	policyCtx.MarkAttributeDetailSelected(selection.AttributeID, selection.Detail)
}

// selectedDecision returns a detached checkpoint-local selection.
func (e *authnCandidateExecution) selectedDecision(checkpoint string) *report.FinalDecision {
	if e == nil {
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	return report.CloneFinalDecision(e.selected[checkpoint])
}

// finalize applies captured presentation and FSM metadata after the shared runtime owns all effects. The auth FSM,
// driven by host evidence, decides whether a selected permit may answer ok before anything is published.
func (e *authnCandidateExecution) finalize(
	checkpoint string,
	response decision.DecisionResponse,
	current authnApplicationResult,
) (authnApplicationResult, error) {
	effect := response.Effect()
	final := e.selectedDecision(checkpoint)

	if effect == decision.EffectIndeterminate {
		e.auth.recordTempFailCause(e.policyTempFailCause(checkpoint, response))
	}

	if final == nil {
		e.recordPresentedDecision(nil)

		return e.finalizeUnselected(checkpoint, effect, current)
	}

	presentation, acceptanceFailure := e.authnCandidatePresentation(response, final)
	effect, presentation = e.guardAuthnPermit(checkpoint, effect, presentation)
	e.recordPresentedDecision(presentation)

	if effect == decision.EffectIndeterminate {
		e.auth.recordTempFailCause(e.auth.Runtime.tempFailCause.withPresentation(presentation))
	}

	if err := e.auth.applyAuthFSMMarkers(e.authnHostFSMEventPath(presentation)); err != nil {
		return authnApplicationResult{}, err
	}

	e.auth.applyPolicyResponseMessage(presentation)
	e.clearAuthnCandidateTempFailLocalization(effect, presentation)

	if acceptanceFailure {
		e.auth.AuthTempFail(e.ginCtx, definitions.TempFailDefault)
		e.ginCtx.Abort()

		return e.capturedResult(), nil
	}

	if e.operation == policy.OperationListAccounts && effect == decision.EffectPermit {
		return e.permittedListResult(current), nil
	}

	return e.applySelectedAuthEffect(effect, presentation, current)
}

// policyTempFailCause describes an indeterminate checkpoint and blames the backend when it settled without a result:
// the checkpoint then only failed because its providers had nothing to analyze.
func (e *authnCandidateExecution) policyTempFailCause(
	checkpoint string,
	response decision.DecisionResponse,
) authTempFailCause {
	cause := newPolicyTempFailCause(checkpoint, response)
	if e.backendSettledWithoutResult() {
		return cause.withBackendFailure(e.backendSkipped)
	}

	return cause
}

// clearAuthnCandidateTempFailLocalization removes language state not selected by the replacement response.
func (e *authnCandidateExecution) clearAuthnCandidateTempFailLocalization(
	effect decision.Effect,
	presentation *report.FinalDecision,
) {
	if e == nil || e.auth == nil || effect != decision.EffectIndeterminate {
		return
	}

	if presentation == nil || presentation.ResponseMessage == nil || presentation.ResponseMessage.I18NKey == "" {
		e.auth.Runtime.StatusMessageI18NKey = ""
		e.auth.Runtime.ResponseLanguage = ""

		return
	}

	if presentation.ResponseLanguage == nil || presentation.ResponseLanguage.Language == "" {
		e.auth.Runtime.ResponseLanguage = ""
	}
}

// finalizeUnselected maps a checkpoint result when no application presentation was selected. An ok result still
// needs the host evidence a selected permit needs and fails closed without it, and the host auth FSM records the
// enforced decision like a selected one.
func (e *authnCandidateExecution) finalizeUnselected(
	checkpoint string,
	effect decision.Effect,
	current authnApplicationResult,
) (authnApplicationResult, error) {
	result, err := e.unselectedResult(checkpoint, effect, current)
	if err != nil {
		return authnApplicationResult{}, err
	}

	result, err = e.recordUnselectedAuthnFSM(checkpoint, result)
	if err == nil && result.currentDecision() == AuthDecisionTempFail {
		e.logUnselectedTempFail()
	}

	return result, err
}

// logUnselectedTempFail writes the terminal tempfail log line for a temporary failure decided without a selected
// presentation. No response writer runs on this path, so without it the request would end silently.
func (e *authnCandidateExecution) logUnselectedTempFail() {
	if e == nil || e.auth == nil {
		return
	}

	e.auth.prepareAuthTempFail(definitions.TempFailDefault)
	e.auth.logAuthTempFail(e.ginCtx, nil)
}

// unselectedResult maps the effect onto the host result and guards an ok result without host evidence.
func (e *authnCandidateExecution) unselectedResult(
	checkpoint string,
	effect decision.Effect,
	current authnApplicationResult,
) (authnApplicationResult, error) {
	if !current.validFor(e.operation) {
		return newAuthnTerminalResult(e.operation, effect)
	}

	result, err := current.mapEffect(effect)
	if err != nil || result.currentDecision() != AuthDecisionOK || e.hostEvidenceSnapshot().permits(e.operation) {
		return result, err
	}

	e.recordAuthnFSMGuardViolation(checkpoint, "")

	return current.mapEffect(decision.EffectIndeterminate)
}

// authnCandidatePresentation projects runtime failures onto the final response.
func (e *authnCandidateExecution) authnCandidatePresentation(
	response decision.DecisionResponse,
	final *report.FinalDecision,
) (*report.FinalDecision, bool) {
	return authnCandidateRuntimePresentation(response, final)
}

// authnCandidateRuntimePresentation maps only runtime failures onto truthful tempfail metadata.
func authnCandidateRuntimePresentation(
	response decision.DecisionResponse,
	final *report.FinalDecision,
) (*report.FinalDecision, bool) {
	if response.Effect() != decision.EffectIndeterminate || final == nil {
		return final, false
	}

	code := response.Status().Code()
	if final.Effect == policy.DecisionTempFail && !authnCandidateDistinctRuntimeFailure(code) {
		return final, false
	}

	marker, source := authnCandidateRuntimeFailureMetadata(code)
	acceptanceFailure := code == decision.StatusCodeEffectAcceptanceRejected

	return authnCandidateTempFailDecision(final, marker, source), acceptanceFailure
}

// authnCandidateDistinctRuntimeFailure identifies causes that supersede a selected semantic tempfail.
func authnCandidateDistinctRuntimeFailure(code decision.StatusCode) bool {
	return code == decision.StatusCodeEffectAcceptanceRejected ||
		code == decision.StatusCodeEffectOutcomeUnknown ||
		code == decision.StatusCodeEffectOutcomeUnknownReplaySafe ||
		code == decision.StatusCodeProviderUnavailable
}

// authnCandidateRuntimeFailureMetadata distinguishes acceptance, ambiguity, and evaluation failures.
func authnCandidateRuntimeFailureMetadata(code decision.StatusCode) (string, string) {
	switch code {
	case decision.StatusCodeEffectAcceptanceRejected:
		return authnCandidateOutcomeEffectAcceptanceFailure, authnCandidateResponseSourceEffectAcceptance
	case decision.StatusCodeEffectOutcomeUnknown:
		return "auth.outcome.effect_outcome_unknown", "effect_outcome"
	case decision.StatusCodeEffectOutcomeUnknownReplaySafe:
		return "auth.outcome.effect_outcome_unknown_replay_safe", "effect_outcome"
	case decision.StatusCodeProviderUnavailable:
		return "auth.outcome.provider_unavailable", "decision_provider"
	default:
		return "auth.outcome.evaluation_failure", "decision_evaluation"
	}
}

// applySelectedAuthEffect publishes one non-acceptance terminal decision.
func (e *authnCandidateExecution) applySelectedAuthEffect(
	effect decision.Effect,
	final *report.FinalDecision,
	current authnApplicationResult,
) (authnApplicationResult, error) {
	switch effect {
	case decision.EffectPermit:
		e.auth.AuthOK(e.ginCtx)
	case decision.EffectDeny:
		e.auth.AuthFail(e.ginCtx)
		e.ginCtx.Abort()
	case decision.EffectIndeterminate:
		e.auth.AuthTempFail(e.ginCtx, tempFailReasonFromPolicy(final))
		e.ginCtx.Abort()
	default:
		return current.mapEffect(effect)
	}

	return e.capturedResult(), nil
}

// authnCandidateTempFailDecision replaces only terminal metadata after a runtime failure.
func authnCandidateTempFailDecision(
	input *report.FinalDecision,
	outcomeMarker string,
	responseSource string,
) *report.FinalDecision {
	output := report.CloneFinalDecision(input)
	output.Effect = policy.DecisionTempFail
	output.OutcomeMarker = outcomeMarker
	output.ResponseMarker = policy.ResponseMarkerTempFail

	output.ResponseMessage = &report.ResponseMessageSelection{
		Source:  responseSource,
		Message: definitions.TempFailDefault,
	}

	output.ResponseLanguage = nil
	if output.Stage == policy.StagePreAuth {
		output.FSMEventMarker = policy.FSMEventMarkerPreAuthTempFail
	} else {
		output.FSMEventMarker = policy.FSMEventMarkerAuthTempFail
	}

	return output
}

// capturedResult projects the terminal response writer outcome for the active operation.
func (e *authnCandidateExecution) capturedResult() authnApplicationResult {
	captured := e.capture.Outcome()
	if e.operation == policy.OperationListAccounts {
		return authnApplicationResult{accounts: listAccountsOutcomeFromCaptured(captured)}
	}

	outcome := authOutcomeFromCaptured(captured)
	selected := e.terminalDecision()

	if outcome != nil && selected != nil {
		outcome.PolicyTerminal = true
		outcome.DelayedResponseEligible = authOutcomeIsIDPPasswordFailure(e.auth, outcome.Decision) &&
			configuredPolicyAllowsIDPDelayedResponse(selected)
	}

	return authnApplicationResult{auth: outcome}
}

// terminalDecision returns the catalog-selected terminal presentation for the request.
func (e *authnCandidateExecution) terminalDecision() *report.FinalDecision {
	if e == nil {
		return nil
	}

	for _, checkpoint := range []string{string(policy.StageAuthDecision), string(policy.StagePreAuth)} {
		selected := e.selectedDecision(checkpoint)
		if selected != nil && (selected.Effect == policy.DecisionDeny || selected.Effect == policy.DecisionTempFail) {
			return selected
		}
	}

	return nil
}

// permittedListResult preserves account payloads while applying selected localization metadata.
func (e *authnCandidateExecution) permittedListResult(current authnApplicationResult) authnApplicationResult {
	result := cloneAuthnCandidateListOutcome(current.accounts)
	if result == nil {
		result = &ListAccountsOutcome{}
	}

	result.Decision = AuthDecisionOK
	result.TerminalState = e.auth.Runtime.AuthFSMTerminalState
	result.FSMEventPath = append([]string(nil), e.auth.Runtime.AuthFSMEventPath...)
	result.Session = e.auth.Runtime.GUID
	result.StatusMessage = e.auth.Runtime.StatusMessage
	result.StatusMessageI18NKey = e.auth.Runtime.StatusMessageI18NKey
	result.ResponseLanguage = e.auth.Runtime.ResponseLanguage
	result.HTTPStatus = http.StatusOK

	return authnApplicationResult{accounts: result}
}

// authnCandidateRuntimeOwnsPolicy reports whether the shared runtime owns selection and effects.
func authnCandidateRuntimeOwnsPolicy(ctx *gin.Context) bool {
	return ctx != nil && ctx.GetBool(authnCandidateRuntimeOwnerKey)
}
