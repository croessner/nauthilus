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

package pluginruntime

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/conncause"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/lualib/smtp"
	"github.com/croessner/nauthilus/v4/server/pluginloader"
	"github.com/croessner/nauthilus/v4/server/pluginregistry"
	"github.com/croessner/nauthilus/v4/server/rediscli"

	"github.com/prometheus/client_golang/prometheus"
)

var _ pluginapi.Host = (*Host)(nil)

// ErrCompatibilityObservabilityDenied marks requests outside verified operator allowlists.
var ErrCompatibilityObservabilityDenied = errors.New("compatibility observability denied")

// HostOption customizes the minimal plugin host facade.
type HostOption func(*Host)

// Host exposes process-owned services through the public plugin API.
type Host struct {
	serviceContext    context.Context
	workerContext     context.Context
	workerCancel      context.CancelFunc
	logger            *slog.Logger
	config            pluginapi.ConfigView
	redis             pluginapi.Redis
	helpers           pluginapi.DeterministicHelpers
	opaqueTagger      pluginapi.OpaqueIdentifierTagger
	ldap              pluginapi.LDAP
	backendServers    pluginapi.BackendServers
	connectionTargets pluginapi.ConnectionTargets
	mailSender        smtp.Client
	httpClient        *http.Client
	caches            *cacheRegistry
	debugGate         *pluginDebugGate
	redisPrefix       string
	tracerFactory     func(string) pluginapi.Tracer
	metricsFactory    func(string) pluginapi.Metrics
	compatibility     map[string]moduleCompatibility
	compatMetrics     map[string]pluginapi.Metrics
	compatRegisterer  prometheus.Registerer
	compatMu          sync.Mutex
	workers           sync.WaitGroup
}

// NewHost returns a minimal host facade for lifecycle-capable plugins.
func NewHost(options ...HostOption) *Host {
	host := &Host{
		serviceContext:    context.Background(),
		logger:            slog.Default(),
		config:            pluginregistry.NewConfigView(nil),
		backendServers:    NewBackendServerFacade(core.ListBackendServers),
		connectionTargets: NewConnectionTargetFacade(nil),
		mailSender:        &smtp.EmailClient{},
		httpClient:        &http.Client{},
		caches:            newCacheRegistry(),
		debugGate:         &pluginDebugGate{},
		helpers:           NewDeterministicHelperFacade(HelperOptions{}),
		tracerFactory:     func(scope string) pluginapi.Tracer { return NewTracerFacade(scope) },
		metricsFactory:    func(scope string) pluginapi.Metrics { return NewMetricsFacade(scope) },
		compatibility:     make(map[string]moduleCompatibility),
		compatMetrics:     make(map[string]pluginapi.Metrics),
		compatRegisterer:  prometheus.DefaultRegisterer,
	}
	for _, option := range options {
		option(host)
	}

	host.workerContext, host.workerCancel = context.WithCancel(host.ServiceContext())

	return host
}

type moduleCompatibility struct {
	metrics     []pluginapi.MetricDefinition
	traceScopes []string
}

// WithHTTPClient configures the HTTP transport used by host-managed plugin HTTP calls.
func WithHTTPClient(client *http.Client) HostOption {
	return func(host *Host) {
		if client != nil {
			host.httpClient = client
		}
	}
}

// WithMailSender configures the SMTP/LMTP sender used by host-managed plugin mail calls.
func WithMailSender(sender smtp.Client) HostOption {
	return func(host *Host) {
		if sender != nil {
			host.mailSender = sender
		}
	}
}

// WithConnectionTargets configures the connection-target facade exposed to plugins.
func WithConnectionTargets(targets pluginapi.ConnectionTargets) HostOption {
	return func(host *Host) {
		if targets != nil {
			host.connectionTargets = targets
		}
	}
}

// WithServiceContext configures the process service context exposed to plugins.
func WithServiceContext(ctx context.Context) HostOption {
	return func(host *Host) {
		if ctx != nil {
			host.serviceContext = ctx
		}
	}
}

// WithLogger configures the slog-backed plugin logger facade.
func WithLogger(logger *slog.Logger) HostOption {
	return func(host *Host) {
		if logger != nil {
			host.logger = logger
		}
	}
}

// WithConfig configures the host-wide config view exposed to plugins.
func WithConfig(view pluginapi.ConfigView) HostOption {
	return func(host *Host) {
		if view != nil {
			host.config = view
		}
	}
}

// WithDebugConfig configures the server log config used for plugin debug gating.
func WithDebugConfig(cfg config.File) HostOption {
	return func(host *Host) {
		host.ensureDebugGate().cfg = cfg
	}
}

// WithDebugRegistry configures the registered plugin debug selector lookup.
func WithDebugRegistry(registry *pluginregistry.Registry) HostOption {
	return func(host *Host) {
		host.ensureDebugGate().setRegistry(registry)
	}
}

// WithRedis configures the Redis facade exposed to plugins.
func WithRedis(redis pluginapi.Redis) HostOption {
	return func(host *Host) {
		host.redis = redis
	}
}

// WithRedisPrefix configures the prefix used by host Redis key builders.
func WithRedisPrefix(prefix string) HostOption {
	return func(host *Host) {
		host.redisPrefix = prefix
		if facade, ok := host.redis.(*redisFacade); ok {
			RedisFacadePrefix(prefix)(facade)
		}
	}
}

// WithRedisClient configures the Redis facade from the central Redis client.
func WithRedisClient(client rediscli.Client) HostOption {
	return func(host *Host) {
		host.redis = NewRedisFacade(client, RedisFacadePrefix(host.redisPrefix))
	}
}

// WithHelpers configures deterministic helper behavior exposed to plugins.
func WithHelpers(helpers pluginapi.DeterministicHelpers) HostOption {
	return func(host *Host) {
		if helpers != nil {
			host.helpers = helpers
		}
	}
}

// WithLDAP configures the LDAP facade exposed to plugins.
func WithLDAP(ldap pluginapi.LDAP) HostOption {
	return func(host *Host) {
		host.ldap = ldap
	}
}

// WithLDAPExecutor configures the LDAP facade from an API-level executor.
func WithLDAPExecutor(executor LDAPExecutor) HostOption {
	return func(host *Host) {
		host.ldap = NewLDAPFacade(executor)
	}
}

// WithBackendServers configures the backend candidate facade exposed to plugins.
func WithBackendServers(backendServers pluginapi.BackendServers) HostOption {
	return func(host *Host) {
		if backendServers != nil {
			host.backendServers = backendServers
		}
	}
}

// WithTracerFactory configures scoped tracer construction for plugins.
func WithTracerFactory(factory func(string) pluginapi.Tracer) HostOption {
	return func(host *Host) {
		if factory != nil {
			host.tracerFactory = factory
		}
	}
}

// WithMetricsFactory configures scoped metrics construction for plugins.
func WithMetricsFactory(factory func(string) pluginapi.Metrics) HostOption {
	return func(host *Host) {
		if factory != nil {
			host.metricsFactory = factory
		}
	}
}

// WithCompatibilityRegisterer configures the host-owned exact collector registerer.
func WithCompatibilityRegisterer(registerer prometheus.Registerer) HostOption {
	return func(host *Host) {
		host.compatRegisterer = registerer
	}
}

// ServiceContext returns the host service context.
func (h *Host) ServiceContext() context.Context {
	if h == nil || h.serviceContext == nil {
		return context.Background()
	}

	return h.serviceContext
}

// Logger returns a scoped structured logger facade.
func (h *Host) Logger(scope string) pluginapi.Logger {
	return h.scopedLogger("", scope)
}

// scopedLogger creates a plugin logger bound to an optional configured module name.
func (h *Host) scopedLogger(moduleName string, scope string) pluginapi.Logger {
	logger := slog.Default()
	if h != nil && h.logger != nil {
		logger = h.logger
	}

	return scopedLogger{logger: logger, debugGate: h.debugGateOrNil(), moduleName: moduleName, scope: scope}
}

// Tracer returns a scoped host tracing facade.
func (h *Host) Tracer(scope string) pluginapi.Tracer {
	if h == nil || h.tracerFactory == nil {
		return noopTracer{}
	}

	return h.tracerFactory(scope)
}

// CompatibilityTracer denies exact scope selection outside a verified module-bound host.
func (h *Host) CompatibilityTracer(string) (pluginapi.Tracer, error) {
	return nil, ErrCompatibilityObservabilityDenied
}

// Metrics returns a scoped host metrics facade.
func (h *Host) Metrics(scope string) pluginapi.Metrics {
	if h == nil || h.metricsFactory == nil {
		return noopMetrics{}
	}

	return h.metricsFactory(scope)
}

// HTTP returns a scoped host-managed outbound HTTP facade.
func (h *Host) HTTP(scope string) pluginapi.HTTPClient {
	if h == nil {
		return NewHTTPFacade(scope)
	}

	return h.httpFacade(scope, h.Logger(scope), h.Metrics(scope), h.Tracer(scope))
}

// httpFacade constructs one host-managed HTTP facade from already bound observability services.
func (h *Host) httpFacade(
	scope string,
	logger pluginapi.Logger,
	metrics pluginapi.Metrics,
	tracer pluginapi.Tracer,
) pluginapi.HTTPClient {
	return NewHTTPFacade(
		scope,
		HTTPFacadeClient(h.httpClient),
		HTTPFacadeLogger(logger),
		HTTPFacadeMetrics(metrics),
		HTTPFacadeTracer(tracer),
	)
}

// Mail returns a scoped host-managed SMTP/LMTP mail facade.
func (h *Host) Mail(scope string) pluginapi.Mailer {
	if h == nil {
		return NewMailFacade(scope)
	}

	return h.mailFacade(scope, h.Logger(scope))
}

// mailFacade constructs one host-managed mail facade from an already bound logger.
func (h *Host) mailFacade(scope string, logger pluginapi.Logger) pluginapi.Mailer {
	return NewMailFacade(
		scope,
		MailFacadeSender(h.mailSender),
		MailFacadeLogger(logger),
	)
}

// ConnectionTargets returns a host-owned connection target registration facade.
func (h *Host) ConnectionTargets(string) pluginapi.ConnectionTargets {
	if h == nil || h.connectionTargets == nil {
		return NewConnectionTargetFacade(nil)
	}

	return h.connectionTargets
}

// Redis returns the configured host Redis facade.
func (h *Host) Redis() pluginapi.Redis {
	if h == nil {
		return nil
	}

	return h.redis
}

// Cache returns a process-local cache isolated by plugin module scope.
func (h *Host) Cache(scope string) (pluginapi.Cache, error) {
	if h == nil || h.caches == nil {
		return newCacheRegistry().Cache(scope)
	}

	return h.caches.Cache(scope)
}

// Helpers returns deterministic non-secret helper functions.
func (h *Host) Helpers() pluginapi.DeterministicHelpers {
	if h == nil || h.helpers == nil {
		return NewDeterministicHelperFacade(HelperOptions{})
	}

	return h.helpers
}

// LDAP returns the configured host LDAP facade.
func (h *Host) LDAP() pluginapi.LDAP {
	if h == nil {
		return nil
	}

	return h.ldap
}

// BackendServers returns the host-owned backend candidate facade.
func (h *Host) BackendServers() pluginapi.BackendServers {
	if h == nil || h.backendServers == nil {
		return NewBackendServerFacade(nil)
	}

	return h.backendServers
}

// Config returns a host-wide read-only config view.
func (h *Host) Config() pluginapi.ConfigView {
	if h == nil || h.config == nil {
		return pluginregistry.NewConfigView(nil)
	}

	return h.config
}

// Go starts a host-supervised goroutine with panic recovery.
func (h *Host) Go(ctx context.Context, name string, fn func(context.Context) error) {
	if h == nil || fn == nil {
		return
	}

	h.goWithLogger(ctx, name, h.Logger(name), fn)
}

// goWithLogger starts one detached worker bounded by the host service lifetime.
func (h *Host) goWithLogger(ctx context.Context, _ string, logger pluginapi.Logger, fn func(context.Context) error) {
	if h == nil || fn == nil {
		return
	}

	workerCtx, cancel := context.WithCancel(detachedWorkerContext(ctx, h.workerLifetimeContext()))

	h.workers.Go(func() {
		defer cancel()

		go cancelWhenDone(workerCtx, h.workerLifetimeContext(), cancel)

		runPluginWorker(workerCtx, logger, fn)
	})
}

// runPluginWorker contains worker panics and reports bounded failures.
func runPluginWorker(ctx context.Context, logger pluginapi.Logger, fn func(context.Context) error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logger.Error(ctx, "plugin worker panicked", pluginapi.LogField{Key: "panic", Value: true})
		}
	}()

	if err := fn(ctx); err != nil {
		logger.Error(ctx, "plugin worker stopped with error", pluginapi.LogField{Key: pluginLogFieldErrorClass, Value: "worker"})
	}
}

// detachedWorkerContext preserves caller values while leaving cancellation to the host worker lifetime. It also drops
// the request anchor, so worker failures are never attributed to the request that started the worker.
func detachedWorkerContext(ctx context.Context, lifetimeContext context.Context) context.Context {
	if ctx == nil {
		ctx = lifetimeContext
	}

	if ctx == nil {
		ctx = context.Background()
	}

	return conncause.DetachRequestContext(ctx)
}

// workerLifetimeContext returns the host-owned cancellation root for supervised workers.
func (h *Host) workerLifetimeContext() context.Context {
	if h == nil || h.workerContext == nil {
		return context.Background()
	}

	return h.workerContext
}

// CancelWorkers asks all host-supervised workers to stop before shutdown waits.
func (h *Host) CancelWorkers() {
	if h == nil || h.workerCancel == nil {
		return
	}

	h.workerCancel()
}

// WaitWorkers waits for supervised plugin workers to exit.
func (h *Host) WaitWorkers() {
	if h == nil {
		return
	}

	h.workers.Wait()
}

// WaitWorkersContext waits for supervised plugin workers until they exit or the context ends.
func (h *Host) WaitWorkersContext(ctx context.Context) error {
	if h == nil {
		return nil
	}

	if ctx == nil {
		ctx = context.Background()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)

		h.workers.Wait()
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// cancelWhenDone links a parent context to a worker cancellation function.
func cancelWhenDone(workerCtx context.Context, parent context.Context, cancel context.CancelFunc) {
	select {
	case <-workerCtx.Done():
	case <-parent.Done():
		cancel()
	}
}

// SetDebugRegistry updates the host debug selector registry after plugin loading.
func (h *Host) SetDebugRegistry(registry *pluginregistry.Registry) {
	if h == nil {
		return
	}

	h.ensureDebugGate().setRegistry(registry)
}

// moduleHost returns a host facade bound to one configured plugin module instance.
func (h *Host) moduleHost(moduleName string) pluginapi.Host {
	return h.moduleHostWithCapabilities(moduleName, nil)
}

// moduleHostWithCapabilities returns a module facade bound to detached grants.
func (h *Host) moduleHostWithCapabilities(
	moduleName string,
	capabilities []pluginapi.Capability,
) pluginapi.Host {
	if h == nil {
		return NewHost().moduleHostWithCapabilities(moduleName, capabilities)
	}

	return moduleBoundHost{
		base:         h,
		moduleName:   moduleName,
		capabilities: slices.Clone(capabilities),
	}
}

// setModuleCompatibility binds restart-only allowlists only to artifacts with verified signer provenance.
func (h *Host) setModuleCompatibility(instances []pluginloader.ModuleInstance) {
	if h == nil {
		return
	}

	configured := make(map[string]moduleCompatibility)

	for _, instance := range instances {
		if !instance.IsRegistered() || instance.VerifiedSigner == "" {
			continue
		}

		compatibility := instance.Module.Compatibility

		policy := moduleCompatibility{traceScopes: slices.Clone(compatibility.TraceScopes)}

		for _, metric := range compatibility.Metrics {
			policy.metrics = append(policy.metrics, metric.Definition())
		}

		configured[instance.ModuleName] = policy
	}

	h.compatibility = configured
	h.compatMetrics = make(map[string]pluginapi.Metrics)
}

// ensureDebugGate returns the mutable debug gate, creating it when needed.
func (h *Host) ensureDebugGate() *pluginDebugGate {
	if h.debugGate == nil {
		h.debugGate = &pluginDebugGate{}
	}

	return h.debugGate
}

// debugGateOrNil returns the current debug gate without mutating a nil host.
func (h *Host) debugGateOrNil() *pluginDebugGate {
	if h == nil {
		return nil
	}

	return h.ensureDebugGate()
}

type moduleBoundHost struct {
	base         *Host
	moduleName   string
	capabilities []pluginapi.Capability
}

// ServiceContext returns the shared host service context.
func (h moduleBoundHost) ServiceContext() context.Context {
	return h.base.ServiceContext()
}

// Logger returns a logger bound to the configured plugin module.
func (h moduleBoundHost) Logger(scope string) pluginapi.Logger {
	return h.base.scopedLogger(h.moduleName, scope)
}

// Tracer returns a scoped tracer from the shared host.
func (h moduleBoundHost) Tracer(scope string) pluginapi.Tracer {
	return h.base.Tracer(scope)
}

// CompatibilityTracer returns an exact allowlisted scope for one verified module.
func (h moduleBoundHost) CompatibilityTracer(scope string) (pluginapi.Tracer, error) {
	policy, ok := h.base.compatibility[h.moduleName]
	if !ok || !slices.Contains(policy.traceScopes, scope) {
		return nil, ErrCompatibilityObservabilityDenied
	}

	return NewCompatibilityTracerFacade(scope), nil
}

// Metrics returns scoped metrics from the shared host.
func (h moduleBoundHost) Metrics(scope string) pluginapi.Metrics {
	native := h.base.Metrics(scope)

	policy, ok := h.base.compatibility[h.moduleName]
	if !ok || len(policy.metrics) == 0 {
		return native
	}

	key := h.moduleName + "\x00" + scope
	h.base.compatMu.Lock()
	defer h.base.compatMu.Unlock()

	if cached, exists := h.base.compatMetrics[key]; exists {
		return cached
	}

	metrics := NewCompatibilityMetricsFacade(native, h.base.compatRegisterer, policy.metrics)
	h.base.compatMetrics[key] = metrics

	return metrics
}

// HTTP returns a module-bound host-managed HTTP facade.
func (h moduleBoundHost) HTTP(scope string) pluginapi.HTTPClient {
	return h.base.httpFacade(scope, h.Logger(scope), h.Metrics(scope), h.Tracer(scope))
}

// Mail returns a module-bound host-managed mail facade.
func (h moduleBoundHost) Mail(scope string) pluginapi.Mailer {
	return NewMailFacade(
		scope,
		MailFacadeSender(h.base.mailSender),
		MailFacadeLogger(h.Logger(scope)),
		MailFacadeAuthorized(slices.Contains(h.capabilities, pluginapi.CapabilityMail)),
	)
}

// ConnectionTargets returns the shared connection-target facade.
func (h moduleBoundHost) ConnectionTargets(scope string) pluginapi.ConnectionTargets {
	return h.base.ConnectionTargets(scope)
}

// BackendServers returns the shared backend server facade.
func (h moduleBoundHost) BackendServers() pluginapi.BackendServers {
	return h.base.BackendServers()
}

// Redis returns the shared Redis facade.
func (h moduleBoundHost) Redis() pluginapi.Redis {
	return h.base.Redis()
}

// Cache returns the shared scoped cache facade.
func (h moduleBoundHost) Cache(scope string) (pluginapi.Cache, error) {
	return h.base.Cache(scope)
}

// Helpers returns deterministic helper functions from the shared host.
func (h moduleBoundHost) Helpers() pluginapi.DeterministicHelpers {
	return h.base.Helpers()
}

// LDAP returns the shared LDAP facade.
func (h moduleBoundHost) LDAP() pluginapi.LDAP {
	return h.base.LDAP()
}

// Config binds startup context to the actual module while preserving the read-only host-wide snapshot.
func (h moduleBoundHost) Config() pluginapi.ConfigView {
	values := make(map[string]any)
	if err := h.base.Config().Decode(&values); err != nil {
		return pluginregistry.NewConfigView(nil)
	}

	values["host_context"] = map[string]any{"module_name": h.moduleName}

	return pluginregistry.NewConfigView(values)
}

// Go starts a supervised worker with module-bound logging.
func (h moduleBoundHost) Go(ctx context.Context, name string, fn func(context.Context) error) {
	h.base.goWithLogger(ctx, name, h.Logger(name), fn)
}

type scopedLogger struct {
	logger     *slog.Logger
	debugGate  *pluginDebugGate
	moduleName string
	scope      string
}

// Debug writes a debug plugin log record.
func (l scopedLogger) Debug(ctx context.Context, message string, fields ...pluginapi.LogField) {
	if l.debugGate != nil {
		debugModule, enabled := l.debugGate.enabled(l.moduleName, l.scope)
		if !enabled {
			return
		}

		fields = append(fields, pluginapi.LogField{Key: "debug_module", Value: debugModule})
	}

	l.log(ctx, slog.LevelDebug, message, fields...)
}

// Info writes an info plugin log record.
func (l scopedLogger) Info(ctx context.Context, message string, fields ...pluginapi.LogField) {
	l.log(ctx, slog.LevelInfo, message, fields...)
}

// Warn writes a warning plugin log record.
func (l scopedLogger) Warn(ctx context.Context, message string, fields ...pluginapi.LogField) {
	l.log(ctx, slog.LevelWarn, message, fields...)
}

// Error writes an error plugin log record.
func (l scopedLogger) Error(ctx context.Context, message string, fields ...pluginapi.LogField) {
	l.log(ctx, slog.LevelError, message, fields...)
}

// log converts plugin log fields to slog attributes and names the request session of a request-bound record.
func (l scopedLogger) log(ctx context.Context, level slog.Level, message string, fields ...pluginapi.LogField) {
	attrs := make([]any, 0, 4+len(fields)*2)
	if l.moduleName != "" {
		attrs = append(attrs, "plugin_module", l.moduleName)
	}

	if l.scope != "" {
		attrs = append(attrs, "plugin_scope", l.scope)
	}

	for _, field := range fields {
		attrs = append(attrs, field.Key, field.Value)
	}

	// The host-owned session comes last, so a plugin field of the same name cannot shadow it.
	if session := pluginCallSession(ctx); session != "" {
		attrs = append(attrs, definitions.LogKeyGUID, session)
	}

	l.logger.Log(ctx, level, message, attrs...)
}

type noopTracer struct{}

// Start returns the input context and a no-op span.
func (noopTracer) Start(ctx context.Context, _ string, _ ...pluginapi.TraceAttribute) (context.Context, pluginapi.Span) {
	return ctx, noopSpan{}
}

// StartWithOptions returns the input context and a no-op span.
func (noopTracer) StartWithOptions(ctx context.Context, _ string, _ pluginapi.SpanStartOptions) (context.Context, pluginapi.Span) {
	return ctx, noopSpan{}
}

type noopSpan struct{}

// AddEvent records no event for the no-op span.
func (noopSpan) AddEvent(string, ...pluginapi.TraceAttribute) {}

// SetAttributes records no attributes for the no-op span.
func (noopSpan) SetAttributes(...pluginapi.TraceAttribute) {}

// RecordError records no error for the no-op span.
func (noopSpan) RecordError(error) {}

// SetStatus records no status for the no-op span.
func (noopSpan) SetStatus(pluginapi.SpanStatus, string) {}

// End finishes the no-op span.
func (noopSpan) End() {}

type noopMetrics struct{}

// Counter returns a no-op counter.
func (noopMetrics) Counter(pluginapi.MetricDefinition) (pluginapi.Counter, error) {
	return noopCounter{}, nil
}

// Gauge returns a no-op gauge.
func (noopMetrics) Gauge(pluginapi.MetricDefinition) (pluginapi.Gauge, error) {
	return noopGauge{}, nil
}

// Histogram returns a no-op histogram.
func (noopMetrics) Histogram(pluginapi.MetricDefinition) (pluginapi.Histogram, error) {
	return noopHistogram{}, nil
}

// Summary returns a no-op summary.
func (noopMetrics) Summary(pluginapi.MetricDefinition) (pluginapi.Summary, error) {
	return noopSummary{}, nil
}

type noopCounter struct{}

// Add records no counter value.
func (noopCounter) Add(context.Context, float64, ...pluginapi.LabelValue) {}

type noopGauge struct{}

// Set records no gauge value.
func (noopGauge) Set(context.Context, float64, ...pluginapi.LabelValue) {}

// Add records no gauge delta.
func (noopGauge) Add(context.Context, float64, ...pluginapi.LabelValue) {}

type noopHistogram struct{}

// Observe records no histogram value.
func (noopHistogram) Observe(context.Context, float64, ...pluginapi.LabelValue) {}

type noopSummary struct{}

// Observe records no summary value.
func (noopSummary) Observe(context.Context, float64, ...pluginapi.LabelValue) {}

// WithOpaqueIdentifierTagger installs the host-owned keyed identifier service.
func WithOpaqueIdentifierTagger(tagger pluginapi.OpaqueIdentifierTagger) HostOption {
	return func(host *Host) { host.opaqueTagger = tagger }
}

// OpaqueIdentifierTagger returns the required service or an explicit unavailable contract error.
func (h *Host) OpaqueIdentifierTagger() (pluginapi.OpaqueIdentifierTagger, error) {
	if h == nil || nilDecisionDependency(h.opaqueTagger) {
		return nil, pluginapi.ErrOpaqueIdentifierTaggerUnavailable
	}

	return h.opaqueTagger, nil
}

// OpaqueIdentifierTagger delegates to the same host-owned service without exposing key material.
func (h moduleBoundHost) OpaqueIdentifierTagger() (pluginapi.OpaqueIdentifierTagger, error) {
	return h.base.OpaqueIdentifierTagger()
}
