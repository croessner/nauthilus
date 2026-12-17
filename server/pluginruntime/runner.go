// Copyright (C) 2026 Christian Roessner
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

// Package pluginruntime owns native plugin lifecycle execution.
package pluginruntime

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/conncause"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/croessner/nauthilus/v4/server/pluginloader"
	"github.com/croessner/nauthilus/v4/server/pluginregistry"
	"github.com/croessner/nauthilus/v4/server/reloadclass"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	oteltrace "go.opentelemetry.io/otel/trace"
)

var (
	// ErrNotReady is returned when request-time components are invoked before lifecycle readiness.
	ErrNotReady = errors.New("plugin runtime is not ready")

	// ErrPluginPanic is returned when a plugin method panics behind the host boundary.
	ErrPluginPanic = errors.New("plugin method panicked")

	// ErrLifecycleFailed wraps startup or shutdown lifecycle failures.
	ErrLifecycleFailed = errors.New("plugin lifecycle failed")

	// ErrComponentNotFound is returned when a qualified component is not registered.
	ErrComponentNotFound = errors.New("plugin component not found")

	// ErrComponentKindMismatch is returned when a component exists under another extension kind.
	ErrComponentKindMismatch = errors.New("plugin component kind mismatch")

	// ErrRestartRequired is returned when reload input changes restart-only plugin fields. It wraps the neutral
	// reloadclass.ErrRestartRequired, so the reload report classifies plugin causes like every other
	// restart-bound change while their text still names the plugin runtime.
	ErrRestartRequired = fmt.Errorf("plugin %w", reloadclass.ErrRestartRequired)
)

const extensionPointPlugin = "plugin"

// Option customizes a Runner.
type Option func(*Runner)

type debugRegistryHost interface {
	SetDebugRegistry(*pluginregistry.Registry)
}

// Runner coordinates plugin lifecycle and request-time readiness.
type Runner struct {
	host         pluginapi.Host
	observer     Observer
	registry     *pluginregistry.Registry
	pluginConfig *config.PluginsSection
	// authEvents holds the step-event lanes that deliver host step events to registered sinks while the runner is
	// ready. It is read without the runner lock, so emitting never waits for a lifecycle transition.
	authEvents atomic.Pointer[authEventLanes]
	// bruteForceEvents holds the brute-force event lanes, read without the runner lock like authEvents.
	bruteForceEvents atomic.Pointer[bruteForceEventLanes]
	modules          []moduleRuntime
	startedModules   []string
	startedInitTasks []pluginregistry.Component
	moduleIndex      map[string]int
	failedModules    map[string]error
	classifier       ReloadClassifier
	configVersion    uint64
	mu               sync.RWMutex
	stopMu           sync.Mutex
	reconfigureMu    sync.Mutex
	ready            bool
	stopping         bool
	stopped          bool
}

type moduleRuntime struct {
	instance pluginloader.ModuleInstance
}

type invokeSpec struct {
	moduleName     string
	componentName  string
	extensionPoint string
	method         string
}

// NewRunner returns a lifecycle runner for a loader state.
func NewRunner(state *pluginloader.State, options ...Option) *Runner {
	if state == nil {
		return NewRunnerFromInstances(pluginregistry.NewRegistry(), nil, options...)
	}

	return NewRunnerFromInstances(state.Registry(), state.Instances(), options...)
}

// NewRunnerFromInstances returns a lifecycle runner from explicit module instances.
func NewRunnerFromInstances(
	registry *pluginregistry.Registry,
	instances []pluginloader.ModuleInstance,
	options ...Option,
) *Runner {
	runner := &Runner{
		host:          NewHost(),
		observer:      noopObserver{},
		registry:      registry,
		moduleIndex:   make(map[string]int, len(instances)),
		failedModules: make(map[string]error),
		classifier:    NewReloadClassifier(instances),
	}
	if runner.registry == nil {
		runner.registry = pluginregistry.NewRegistry()
	}

	for _, instance := range instances {
		if !instance.IsRegistered() {
			continue
		}

		runner.moduleIndex[instance.ModuleName] = len(runner.modules)
		runner.modules = append(runner.modules, moduleRuntime{instance: instance})
	}

	runner.pluginConfig = pluginSectionFromModules(runner.modules)
	for _, option := range options {
		option(runner)
	}

	if host, ok := runner.host.(debugRegistryHost); ok {
		host.SetDebugRegistry(runner.registry)
	}

	if host, ok := runner.host.(*Host); ok {
		host.setModuleCompatibility(instances)
	}

	if runner.pluginConfig == nil {
		runner.pluginConfig = pluginSectionFromModules(runner.modules)
	}

	return runner
}

// WithHost configures the host facade passed to plugin lifecycle methods.
func WithHost(host pluginapi.Host) Option {
	return func(runner *Runner) {
		if host != nil {
			runner.host = host
		}
	}
}

// WithObserver configures automatic plugin call observation.
func WithObserver(observer Observer) Option {
	return func(runner *Runner) {
		if observer != nil {
			runner.observer = observer
		}
	}
}

// WithPluginConfig records the restart-only baseline used by later config reloads.
func WithPluginConfig(plugins *config.PluginsSection) Option {
	return func(runner *Runner) {
		runner.pluginConfig = clonePluginSection(plugins)
	}
}

// Start runs plugin Start, registered init tasks, and finally marks request-time execution ready.
func (r *Runner) Start(ctx context.Context) error {
	if r == nil {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.ready {
		return nil
	}

	if r.stopping || r.stopped {
		return ErrNotReady
	}

	for index := range r.modules {
		if err := r.startModule(ctx, index); err != nil {
			return err
		}
	}

	for _, component := range r.registry.InitTasks() {
		if err := r.startInitTask(ctx, component); err != nil {
			return err
		}
	}

	r.ready = true
	lanes := newAuthEventLanes(r)
	lanes.start()
	r.authEvents.Store(lanes)
	r.bruteForceEvents.Store(newBruteForceEventLanes(r))

	return nil
}

// EmitAuthEvent hands one host step event to the registered sinks without blocking the caller. It is a no-op when no
// sink is registered or the runner is not started.
func (r *Runner) EmitAuthEvent(ctx context.Context, event pluginapi.AuthEvent) {
	if r == nil {
		return
	}

	r.authEvents.Load().route(event.Type).EmitAuthEvent(ctx, event)
}

// drainAuthEvents stops step-event intake and delivers queued events while sinks are still ready.
func (r *Runner) drainAuthEvents(ctx context.Context) error {
	return errors.Join(r.authEvents.Swap(nil).stop(ctx), r.bruteForceEvents.Swap(nil).stop(ctx))
}

// Stop stops init tasks before plugin runtime instances.
func (r *Runner) Stop(ctx context.Context) error {
	if r == nil {
		return nil
	}

	r.stopMu.Lock()
	defer r.stopMu.Unlock()

	// Queued step events are delivered before sinks lose readiness; an expired drain only loses those events.
	_ = r.drainAuthEvents(ctx)

	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()

		return nil
	}

	r.ready = false
	r.stopping = true
	r.mu.Unlock()

	r.mu.Lock()
	defer r.mu.Unlock()

	var errs []error

	for index := len(r.startedInitTasks) - 1; index >= 0; index-- {
		if err := r.stopInitTask(ctx, r.startedInitTasks[index]); err != nil {
			errs = append(errs, err)
		}
	}

	for index := len(r.startedModules) - 1; index >= 0; index-- {
		if err := r.stopModule(ctx, r.startedModules[index]); err != nil {
			errs = append(errs, err)
		}
	}

	if err := r.waitHostWorkers(ctx); err != nil {
		errs = append(errs, err)
	}

	r.startedInitTasks = nil
	r.startedModules = nil
	r.stopping = false
	r.stopped = true

	return errors.Join(errs...)
}

// Ready reports whether request-time plugin component invocation is enabled.
func (r *Runner) Ready() bool {
	if r == nil {
		return false
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.ready
}

// ModuleConfig returns the current host-owned plugin config view for a module.
func (r *Runner) ModuleConfig(moduleName string) pluginapi.ConfigView {
	if r == nil {
		return pluginregistry.NewConfigView(nil)
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	index, ok := r.moduleIndex[moduleName]
	if !ok {
		return pluginregistry.NewConfigView(nil)
	}

	return pluginregistry.NewConfigView(r.modules[index].instance.Module.Config)
}

// ModuleCapabilities returns a copy of the capabilities granted to one module.
func (r *Runner) ModuleCapabilities(moduleName string) []pluginapi.Capability {
	if r == nil {
		return nil
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.moduleCapabilitiesLocked(moduleName)
}

// moduleCapabilitiesLocked clones capabilities while the caller owns the runner lock.
func (r *Runner) moduleCapabilitiesLocked(moduleName string) []pluginapi.Capability {
	index, ok := r.moduleIndex[moduleName]
	if !ok {
		return nil
	}

	return slices.Clone(r.modules[index].instance.Capabilities)
}

// ServeHook invokes one ready hook behind the host panic boundary.
func (r *Runner) ServeHook(
	ctx context.Context,
	qualifiedName string,
	request pluginapi.HookRequest,
) (pluginapi.HookResponse, error) {
	ctx = withPluginCallSession(ctx, request.Snapshot.Session)

	return invokeTypedComponent(ctx, r, qualifiedName, pluginregistry.ComponentKindHook, "Serve", func(callCtx context.Context, hook pluginapi.Hook) (pluginapi.HookResponse, error) {
		return hook.Serve(callCtx, request)
	})
}

// VerifyPassword invokes one ready backend password check behind the host panic boundary.
func (r *Runner) VerifyPassword(
	ctx context.Context,
	qualifiedName string,
	request pluginapi.BackendAuthRequest,
) (pluginapi.BackendResult, error) {
	return invokeTypedComponent(ctx, r, qualifiedName, pluginregistry.ComponentKindBackend, "VerifyPassword", func(callCtx context.Context, backend pluginapi.Backend) (pluginapi.BackendResult, error) {
		return backend.VerifyPassword(callCtx, request)
	})
}

// ListAccounts invokes one ready backend account listing behind the host panic boundary.
func (r *Runner) ListAccounts(
	ctx context.Context,
	qualifiedName string,
	request pluginapi.AccountListRequest,
) (pluginapi.AccountListResult, error) {
	return invokeTypedComponent(ctx, r, qualifiedName, pluginregistry.ComponentKindBackend, "ListAccounts", func(callCtx context.Context, backend pluginapi.Backend) (pluginapi.AccountListResult, error) {
		return backend.ListAccounts(callCtx, request)
	})
}

// invokeTypedComponent fetches a ready component and invokes one typed component method.
func invokeTypedComponent[T any, R any](
	ctx context.Context,
	r *Runner,
	qualifiedName string,
	kind pluginregistry.ComponentKind,
	method string,
	call func(context.Context, T) (R, error),
) (result R, err error) {
	component, err := r.readyComponent(qualifiedName, kind)
	if err != nil {
		return result, err
	}

	value, ok := component.Value.(T)
	if !ok {
		return result, fmt.Errorf("%w: %s", ErrComponentKindMismatch, qualifiedName)
	}

	err = r.invoke(ctx, componentInvokeSpec(component, method), func(callCtx context.Context) error {
		nextResult, callErr := call(callCtx, value)
		result = nextResult

		return callErr
	})

	return result, err
}

// startModule runs one plugin Start method when implemented.
func (r *Runner) startModule(ctx context.Context, index int) error {
	instance := r.modules[index].instance

	runtimePlugin, ok := instance.Plugin.(pluginapi.RuntimePlugin)
	if !ok {
		return nil
	}

	if err := r.invoke(ctx, moduleInvokeSpec(instance.ModuleName, "Start"), func(callCtx context.Context) error {
		return runtimePlugin.Start(callCtx, r.moduleHost(instance.ModuleName))
	}); err != nil {
		return r.handleLifecycleError(instance, "Start", err)
	}

	r.startedModules = append(r.startedModules, instance.ModuleName)

	return nil
}

// stopModule runs one plugin Stop method when it was started.
func (r *Runner) stopModule(ctx context.Context, moduleName string) error {
	index, ok := r.moduleIndex[moduleName]
	if !ok {
		return nil
	}

	instance := r.modules[index].instance

	runtimePlugin, ok := instance.Plugin.(pluginapi.RuntimePlugin)
	if !ok {
		return nil
	}

	stopCtx, cancel := moduleStopContext(ctx, instance.Module.StopTimeout)

	defer cancel()

	if err := r.invoke(stopCtx, moduleInvokeSpec(instance.ModuleName, "Stop"), func(callCtx context.Context) error {
		return runtimePlugin.Stop(callCtx)
	}); err != nil {
		return fmt.Errorf("%w: module %q Stop failed: %w", ErrLifecycleFailed, instance.ModuleName, err)
	}

	return nil
}

// moduleStopContext applies the optional module shutdown budget within the outer shutdown context.
func moduleStopContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}

	if timeout <= 0 {
		return ctx, func() {}
	}

	return context.WithTimeout(ctx, timeout)
}

type hostWorkerWaiter interface {
	WaitWorkersContext(context.Context) error
}

type hostWorkerCanceler interface {
	CancelWorkers()
}

// waitHostWorkers coordinates host-supervised workers during plugin runtime shutdown.
func (r *Runner) waitHostWorkers(ctx context.Context) error {
	if canceler, ok := r.host.(hostWorkerCanceler); ok {
		canceler.CancelWorkers()
	}

	waiter, ok := r.host.(hostWorkerWaiter)
	if !ok {
		return nil
	}

	if err := waiter.WaitWorkersContext(ctx); err != nil {
		return fmt.Errorf("%w: host worker shutdown failed: %w", ErrLifecycleFailed, err)
	}

	return nil
}

// startInitTask runs one registered init task after plugin Start completed.
func (r *Runner) startInitTask(ctx context.Context, component pluginregistry.Component) error {
	if _, failed := r.failedModules[component.ModuleName]; failed {
		return nil
	}

	task, ok := component.Value.(pluginapi.InitTask)
	if !ok {
		return fmt.Errorf("%w: %s", ErrComponentKindMismatch, component.QualifiedName)
	}

	initContext := pluginapi.InitContext{
		Host:   r.moduleHost(component.ModuleName),
		Config: r.moduleConfigLocked(component.ModuleName),
	}
	if err := r.invoke(ctx, componentInvokeSpec(component, "Start"), func(callCtx context.Context) error {
		return task.Start(callCtx, initContext)
	}); err != nil {
		return fmt.Errorf("%w: module %q component %q init task Start failed: %w", ErrLifecycleFailed, component.ModuleName, component.LocalName, err)
	}

	r.startedInitTasks = append(r.startedInitTasks, component)

	return nil
}

// stopInitTask runs one registered init task Stop method.
func (r *Runner) stopInitTask(ctx context.Context, component pluginregistry.Component) error {
	task, ok := component.Value.(pluginapi.InitTask)
	if !ok {
		return fmt.Errorf("%w: %s", ErrComponentKindMismatch, component.QualifiedName)
	}

	if err := r.invoke(ctx, componentInvokeSpec(component, "Stop"), func(callCtx context.Context) error {
		return task.Stop(callCtx)
	}); err != nil {
		return fmt.Errorf("%w: module %q component %q init task Stop failed: %w", ErrLifecycleFailed, component.ModuleName, component.LocalName, err)
	}

	return nil
}

// handleLifecycleError applies optional module failure rules.
func (r *Runner) handleLifecycleError(instance pluginloader.ModuleInstance, method string, err error) error {
	if instance.Optional {
		r.failedModules[instance.ModuleName] = err

		return nil
	}

	return fmt.Errorf("%w: module %q %s failed: %w", ErrLifecycleFailed, instance.ModuleName, method, err)
}

// readyComponent fetches a component only after request-time readiness is enabled.
func (r *Runner) readyComponent(qualifiedName string, kind pluginregistry.ComponentKind) (pluginregistry.Component, error) {
	if r == nil {
		return pluginregistry.Component{}, ErrNotReady
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	if !r.ready {
		return pluginregistry.Component{}, ErrNotReady
	}

	component, ok := r.registry.Lookup(qualifiedName)
	if !ok {
		return pluginregistry.Component{}, fmt.Errorf("%w: %s", ErrComponentNotFound, qualifiedName)
	}

	if component.Kind != kind {
		return pluginregistry.Component{}, fmt.Errorf("%w: %s is %s, want %s", ErrComponentKindMismatch, qualifiedName, component.Kind, kind)
	}

	if err, failed := r.failedModules[component.ModuleName]; failed {
		return pluginregistry.Component{}, fmt.Errorf("%w: module %q unavailable: %w", ErrLifecycleFailed, component.ModuleName, err)
	}

	return component, nil
}

// moduleHost returns a host facade bound to one configured plugin module when supported.
func (r *Runner) moduleHost(moduleName string) pluginapi.Host {
	if binder, ok := r.host.(interface {
		moduleHostWithCapabilities(string, []pluginapi.Capability) pluginapi.Host
	}); ok {
		return binder.moduleHostWithCapabilities(moduleName, r.moduleCapabilitiesLocked(moduleName))
	}

	return r.host
}

// moduleConfigLocked returns a config view while the caller holds the runner lock.
func (r *Runner) moduleConfigLocked(moduleName string) pluginapi.ConfigView {
	index, ok := r.moduleIndex[moduleName]
	if !ok {
		return pluginregistry.NewConfigView(nil)
	}

	return pluginregistry.NewConfigView(r.modules[index].instance.Module.Config)
}

// invoke runs one host-invoked plugin method with panic recovery and call observation.
func (r *Runner) invoke(ctx context.Context, spec invokeSpec, fn func(context.Context) error) error {
	return invokePluginCall(ctx, r.observer, spec, fn)
}

// invokePluginCall runs one captured native method through the shared panic and observability boundary.
func invokePluginCall(ctx context.Context, observer Observer, spec invokeSpec, fn func(context.Context) error) (err error) {
	if ctx == nil {
		ctx = context.Background()
	}

	start := time.Now()
	panicked := false
	ctx, span := startPluginCallSpan(ctx, spec)

	defer func() {
		if recovered := recover(); recovered != nil {
			panicked = true
			err = fmt.Errorf(
				"%w: module %q component %q method %s",
				ErrPluginPanic,
				spec.moduleName,
				spec.componentName,
				spec.method,
			)
		}

		finishPluginCallSpan(span, err, panicked)
		observePluginCall(observer, CallRecord{
			Err:            err,
			Cancellation:   pluginCallCancellation(ctx, err),
			Duration:       time.Since(start),
			ModuleName:     spec.moduleName,
			ComponentName:  spec.componentName,
			ExtensionPoint: spec.extensionPoint,
			Method:         spec.method,
			Session:        pluginCallSession(ctx),
			Panicked:       panicked,
		})
	}()

	if err := ctx.Err(); err != nil {
		return err
	}

	return fn(ctx)
}

// pluginCallCancellation classifies a failed call against its anchored request context. Successful, unanchored, and
// detached calls return nil, so only failure logs pay for the classification.
func pluginCallCancellation(ctx context.Context, err error) *conncause.CancelDiagnostics {
	if err == nil {
		return nil
	}

	diagnostics, ok := conncause.DiagnoseCallCancel(ctx, err)
	if !ok {
		return nil
	}

	return &diagnostics
}

// startPluginCallSpan creates a low-cardinality host span for one plugin method.
func startPluginCallSpan(ctx context.Context, spec invokeSpec) (context.Context, oteltrace.Span) {
	tracer := monittrace.New("nauthilus/plugin/runtime")

	return tracer.Start(ctx, pluginCallSpanName(spec),
		attribute.String("plugin.module", spec.moduleName),
		attribute.String("plugin.component", spec.componentName),
		attribute.String("plugin.extension_point", spec.extensionPoint),
		attribute.String("plugin.method", spec.method),
	)
}

// finishPluginCallSpan marks the plugin span with a bounded result and ends it.
func finishPluginCallSpan(span oteltrace.Span, err error, panicked bool) {
	if span == nil {
		return
	}

	result := pluginCallResult(CallRecord{Err: err, Panicked: panicked})
	span.SetAttributes(attribute.String("plugin.result", result))

	if err != nil || panicked {
		span.SetStatus(codes.Error, "plugin call failed")
	}

	span.End()
}

// pluginCallSpanName returns a stable span name for one plugin method.
func pluginCallSpanName(spec invokeSpec) string {
	if spec.extensionPoint == "" {
		return "plugin." + spec.method
	}

	return "plugin." + spec.extensionPoint + "." + spec.method
}

// observePluginCall emits one bounded call record without allowing observer panics to escape.
func observePluginCall(observer Observer, record CallRecord) {
	if observer == nil {
		return
	}

	defer func() {
		_ = recover()
	}()

	observer.ObservePluginCall(record)
}

// componentInvokeSpec builds a stable observation scope from a component.
func componentInvokeSpec(component pluginregistry.Component, method string) invokeSpec {
	return invokeSpec{
		moduleName:     component.ModuleName,
		componentName:  component.LocalName,
		extensionPoint: string(component.Kind),
		method:         method,
	}
}

// pluginSectionFromModules creates a reload baseline from module runtime state.
func pluginSectionFromModules(modules []moduleRuntime) *config.PluginsSection {
	if len(modules) == 0 {
		return &config.PluginsSection{}
	}

	plugins := &config.PluginsSection{
		Modules: make([]config.PluginModule, 0, len(modules)),
	}
	for _, module := range modules {
		plugins.Modules = append(plugins.Modules, clonePluginModule(module.instance.Module))
	}

	return plugins
}

// clonePluginSection returns a detached copy of plugin loader configuration.
func clonePluginSection(plugins *config.PluginsSection) *config.PluginsSection {
	if plugins == nil {
		return &config.PluginsSection{}
	}

	cloned := &config.PluginsSection{
		OpaqueIdentifierTagger: plugins.OpaqueIdentifierTagger.Clone(),
		Trust: config.PluginTrustSection{
			Signers: append([]config.PluginTrustSigner(nil), plugins.Trust.Signers...),
		},
		AllowedDirs:              append([]string(nil), plugins.AllowedDirs...),
		Modules:                  make([]config.PluginModule, 0, len(plugins.Modules)),
		RequiredSignatureFormats: slices.Clone(plugins.RequiredSignatureFormats),
		VerificationPolicy:       plugins.VerificationPolicy,
	}
	for _, module := range plugins.Modules {
		cloned.Modules = append(cloned.Modules, clonePluginModule(module))
	}

	return cloned
}

// clonePluginModule returns a detached copy of one module config.
func clonePluginModule(module config.PluginModule) config.PluginModule {
	cloned := module
	cloned.AllowCapabilities = append([]pluginapi.Capability(nil), module.AllowCapabilities...)
	cloned.Hooks = clonePluginHookAuthorizations(module.Hooks)
	cloned.Signatures = slices.Clone(module.Signatures)
	cloned.Compatibility = clonePluginCompatibility(module.Compatibility)
	cloned.Config = cloneConfigMap(module.Config)

	return cloned
}

// clonePluginCompatibility detaches all operator-owned observability allowlists.
func clonePluginCompatibility(compatibility config.PluginCompatibility) config.PluginCompatibility {
	cloned := config.PluginCompatibility{TraceScopes: slices.Clone(compatibility.TraceScopes)}
	if len(compatibility.Metrics) == 0 {
		return cloned
	}

	cloned.Metrics = make([]config.PluginCompatibilityMetric, len(compatibility.Metrics))
	for index, metric := range compatibility.Metrics {
		cloned.Metrics[index] = metric
		cloned.Metrics[index].Labels = slices.Clone(metric.Labels)
		cloned.Metrics[index].Buckets = slices.Clone(metric.Buckets)
	}

	return cloned
}

// clonePluginHookAuthorizations detaches host-owned hook scopes from source configuration.
func clonePluginHookAuthorizations(authorizations []config.PluginHookAuthorization) []config.PluginHookAuthorization {
	if len(authorizations) == 0 {
		return nil
	}

	cloned := make([]config.PluginHookAuthorization, len(authorizations))
	for index, authorization := range authorizations {
		cloned[index] = authorization
		cloned[index].RequiredScopes = slices.Clone(authorization.RequiredScopes)
	}

	return cloned
}

// cloneConfigMap recursively copies plugin-owned opaque config values.
func cloneConfigMap(input map[string]any) map[string]any {
	if len(input) == 0 {
		return nil
	}

	cloned := make(map[string]any, len(input))
	for key, value := range input {
		cloned[key] = cloneConfigValue(value)
	}

	return cloned
}

// cloneConfigValue copies common decoded config containers.
func cloneConfigValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneConfigMap(typed)
	case []any:
		cloned := make([]any, len(typed))
		for index, item := range typed {
			cloned[index] = cloneConfigValue(item)
		}

		return cloned
	default:
		return value
	}
}

type noopObserver struct{}

// ObservePluginCall intentionally discards plugin call observations.
func (noopObserver) ObservePluginCall(CallRecord) {}

// sameCapabilities reports whether capability lists are identical.
func sameCapabilities(left []pluginapi.Capability, right []pluginapi.Capability) bool {
	return slices.Equal(left, right)
}
