// Copyright (C) 2024 Christian Rößner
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

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/app/managedstorefx"
	"github.com/croessner/nauthilus/v4/server/app/policyfx"
	"github.com/croessner/nauthilus/v4/server/app/redifx"
	"github.com/croessner/nauthilus/v4/server/app/reloadfx"
	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/backend/ldappool"
	"github.com/croessner/nauthilus/v4/server/backend/priorityqueue"
	"github.com/croessner/nauthilus/v4/server/bruteforce/tolerate"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	coreauth "github.com/croessner/nauthilus/v4/server/core/auth"
	"github.com/croessner/nauthilus/v4/server/core/language"
	"github.com/croessner/nauthilus/v4/server/definitions"
	handlerbackchannel "github.com/croessner/nauthilus/v4/server/handler/backchannel"
	handlerdeps "github.com/croessner/nauthilus/v4/server/handler/deps"
	handleridp "github.com/croessner/nauthilus/v4/server/handler/frontend/idp"
	handlerauthority "github.com/croessner/nauthilus/v4/server/handler/grpcauthority"
	handlerhealth "github.com/croessner/nauthilus/v4/server/handler/health"
	handlermetrics "github.com/croessner/nauthilus/v4/server/handler/metrics"
	"github.com/croessner/nauthilus/v4/server/idp"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/lualib/redislib"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	mdlimit "github.com/croessner/nauthilus/v4/server/middleware/limit"
	"github.com/croessner/nauthilus/v4/server/pluginruntime"
	decisionservice "github.com/croessner/nauthilus/v4/server/policy/decision/service"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/supportapi"
	"github.com/croessner/nauthilus/v4/server/supporthistory"
	"github.com/croessner/nauthilus/v4/server/supportops"
	"github.com/croessner/nauthilus/v4/server/util"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

// contextTuple represents a tuple that contains a context and a cancel function.
// This type is used for managing contexts and cancellations in various parts of the application.
type contextTuple struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// contextStore is a struct containing context tuples and injected dependencies for managing application processes.
type contextStore struct {
	ldapLookup *contextTuple
	ldapAuth   *contextTuple
	lua        *contextTuple
	server     *contextTuple

	// cfgProvider provides the current config snapshot for newly migrated code paths.
	cfgProvider configfx.Provider

	// env is the injected environment configuration.
	env config.Environment

	// logger is the injected process logger for newly migrated code paths.
	logger *slog.Logger

	// redisClient is the injected Redis facade for newly migrated code paths.
	redisClient redifx.Client

	// channel is the injected backend channel for newly migrated code paths.
	channel backend.Channel

	// accountCache is the injected account cache manager for newly migrated code paths.
	accountCache *accountcache.Manager

	// policyStore is the sole injected runtime generation authority.
	policyStore *policyruntime.GenerationStore

	// policyDecision is the sole injected service over policyStore.
	policyDecision *decisionservice.DecisionService

	// routeArtifacts owns listener credentials and HTTP-served files parsed before the initial generation commit.
	routeArtifacts *core.RouteArtifacts

	// pluginRunner is the explicitly started process-owned native runtime.
	pluginRunner *pluginruntime.Runner

	// supportHistory is the process-owned historical diagnosis service; nil when no history source is configured.
	supportHistory *supporthistory.Service
	// supportOperations is the process-owned operational diagnostics service; nil when it is not enabled.
	supportOperations *supportops.Service
	// supportSegments keeps support answers above a transport bound for every support transport.
	supportSegments *supportapi.SegmentStore

	// configControl is the process-owned reload manager behind the configuration routes. The runtime lifecycle
	// sets it before the HTTP server starts, because the manager itself depends on components built from this store.
	configControl *reloadfx.Manager
	// managedStore is the process-owned copy of the managed resource store; it is off without etcd settings.
	managedStore *managedstorefx.Service
	// managedClients is the process-owned service of the managed OIDC clients of every tenant.
	managedClients *managedclient.Service
	// managedServiceProviders is the process-owned service of the managed SAML service providers of every
	// tenant.
	managedServiceProviders *managedsp.Service
	// managedLists is the process-owned service of the managed lists the policy and the auth controls read.
	managedLists *managedlist.Service

	// bruteForceTolerate is the explicitly constructed boot-lifetime tolerance owner.
	bruteForceTolerate tolerate.Tolerate

	// signals holds server lifecycle channels via the interface (no globals)
	signals core.ServerSignals

	// grpcAuthorityDone signals completion of the optional gRPC authority server.
	grpcAuthorityDone <-chan struct{}
	// mcpDone signals completion of the optional MCP endpoint.
	mcpDone <-chan struct{}

	// scriptUploads owns the background Lua script upload started by setupRedis.
	scriptUploads scriptUploadSlot

	// langManager is the injected language manager.
	langManager language.Manager
}

// newContextTuple creates a new contextTuple with a derived context and cancel function from the provided parent context.
// It manages the lifecycle of the derived context and its cancellation.
func newContextTuple(ctx context.Context) *contextTuple {
	tuple := &contextTuple{}
	tuple.ctx, tuple.cancel = context.WithCancel(ctx)

	return tuple
}

// stopContext cancels the context associated with the given contextTuple.
func stopContext(tuple *contextTuple) {
	tuple.cancel()
}

func forEachConfiguredBackendName(cfg config.File, backendType definitions.Backend, fn func(name string)) {
	for _, configuredBackend := range cfg.GetServer().GetBackends() {
		if configuredBackend.GetName() != "" && configuredBackend.Get() != backendType {
			continue
		}

		fn(definitions.EffectiveBackendName(configuredBackend.GetName()))
	}
}

// startLDAPWorkers initializes and starts LDAP worker routines for lookup and authentication based on the configuration.
// It launches the `LDAPMainWorker` for processing LDAP requests and, if applicable, `LDAPAuthWorker` for authentication.
func startLDAPWorkers(store *contextStore, cfg config.File, logger *slog.Logger, channel backend.Channel) {
	forEachConfiguredBackendName(cfg, definitions.BackendLDAP, func(poolName string) {
		// The default pool is already present in the channel registry.
		if poolName != definitions.DefaultBackendName {
			if err := channel.GetLdapChannel().AddChannel(poolName); err != nil {
				level.Error(logger).Log(definitions.LogKeyMsg, "Failed to add LDAP backend channel", "pool", poolName, definitions.LogKeyError, err)

				return
			}
		}

		backend.LDAPMainWorker(store.ldapLookup.ctx, cfg, logger, channel, poolName, backend.LDAPWorkerDeps{})

		if !cfg.LDAPHavePoolOnly(poolName) {
			backend.LDAPAuthWorker(store.ldapAuth.ctx, cfg, logger, channel, poolName, backend.LDAPWorkerDeps{})
		}
	})
}

// startLuaWorkers starts a goroutine that runs the backend.LuaMainWorker function
func startLuaWorkers(store *contextStore, cfg config.File, logger *slog.Logger, redisClient rediscli.Client, channel backend.Channel) {
	forEachConfiguredBackendName(cfg, definitions.BackendLua, func(backendName string) {
		// The default backend is already present in the channel registry.
		if backendName != definitions.DefaultBackendName {
			if err := channel.GetLuaChannel().AddChannel(backendName); err != nil {
				level.Error(logger).Log(definitions.LogKeyMsg, "Failed to add Lua backend channel", "backend", backendName, definitions.LogKeyError, err)

				return
			}
		}

		go func() {
			err := backend.LuaMainWorker(store.lua.ctx, cfg, logger, redisClient, channel, backendName)
			if err != nil {
				level.Error(logger).Log(definitions.LogKeyMsg, "Lua backend worker failed", definitions.LogKeyError, err)
			}
		}()
	})
}

// setupWorkers initializes backend workers based on the provided configuration.
func setupWorkers(ctx context.Context, store *contextStore, cfg config.File, logger *slog.Logger, redisClient rediscli.Client, channel backend.Channel) {
	var (
		ldapStarted bool
		luaStarted  bool
	)

	for _, backendType := range cfg.GetServer().GetBackends() {
		switch backendType.Get() {
		case definitions.BackendLDAP:
			if ldapStarted {
				continue
			}

			setupLDAPWorker(ctx, store, cfg, logger, channel)

			ldapStarted = true
		case definitions.BackendLua:
			if luaStarted {
				continue
			}

			setupLuaWorker(ctx, store, cfg, logger, redisClient, channel)

			luaStarted = true
		case definitions.BackendCache, definitions.BackendTest, definitions.BackendPlugin, definitions.BackendRemote:
		default:
			level.Warn(logger).Log(definitions.LogKeyMsg, "Unknown backend", "backend", backendType.String())
		}
	}
}

// setupLDAPWorker initializes the LDAP worker contexts and starts LDAP worker routines for processing requests and authentication.
func setupLDAPWorker(ctx context.Context, store *contextStore, cfg config.File, logger *slog.Logger, channel backend.Channel) {
	store.ldapLookup = newContextTuple(ctx)
	store.ldapAuth = newContextTuple(ctx)

	startLDAPWorkers(store, cfg, logger, channel)
}

// setupLuaWorker initializes the Lua worker context, channels, and starts the Lua worker goroutine.
func setupLuaWorker(ctx context.Context, store *contextStore, cfg config.File, logger *slog.Logger, redisClient rediscli.Client, channel backend.Channel) {
	store.lua = newContextTuple(ctx)

	startLuaWorkers(store, cfg, logger, redisClient, channel)
}

// checkRedisConnections validates the availability of both write and read Redis connections using Ping commands.
func checkRedisConnections(ctx context.Context, client rediscli.Client) bool {
	if client == nil {
		return false
	}

	if client.GetWriteHandle() == nil {
		return false
	}

	if err := client.GetWriteHandle().Ping(ctx).Err(); err != nil {
		return false
	}

	if client.GetReadHandle() == nil {
		return false
	}

	if err := client.GetReadHandle().Ping(ctx).Err(); err != nil {
		return false
	}

	return true
}

// setupRedis sets up the Redis client and its replicas.
//
// readinessCtx is used for the connectivity check loop.
// runCtx is used for background goroutines (metrics, scripts) and should be the process/root context.
//
// The returned task owns the background Lua script upload. The caller must stop it
// before the Redis client is closed or replaced.
func setupRedis(readinessCtx context.Context, runCtx context.Context, cfg config.File, logger *slog.Logger, client rediscli.Client) (*scriptUploadTask, error) {
	redisLogger := &util.RedisLogger{}
	redis.SetLogger(redisLogger)

	// Retry mechanism to ensure the Redis connections are usable
	maxRetries := 10
	retryInterval := 5 * time.Second

	for retries := range maxRetries {
		if readinessCtx != nil {
			if err := readinessCtx.Err(); err != nil {
				return nil, err
			}
		}

		if checkRedisConnections(readinessCtx, client) {
			go core.UpdateRedisPoolStats(client)
			go rediscli.UpdateRedisServerMetrics(runCtx, cfg, logger, client)

			// Upload all Lua scripts to Redis at startup
			return startScriptUpload(runCtx, logger, client, rediscli.UploadAllScripts), nil
		}

		level.Warn(logger).Log(definitions.LogKeyMsg, fmt.Sprintf("Redis not ready yet. Retry %d/%d", retries+1, maxRetries))

		if readinessCtx == nil {
			time.Sleep(retryInterval)

			continue
		}

		select {
		case <-time.After(retryInterval):
		case <-readinessCtx.Done():
			return nil, readinessCtx.Err()
		}
	}

	return nil, fmt.Errorf("failed to establish Redis connections after max retries")
}

type grpcAuthorityStarter func(context.Context, handlerauthority.ServerDeps) (<-chan struct{}, error)

type httpServerStartOptions struct {
	grpcAuthorityStarter             grpcAuthorityStarter
	continueHTTPOnGRPCAuthorityError bool
	// continueHTTPOnIDPSetupError keeps serving the remaining routes when the IDP browser runtime or frontend
	// cannot be built. Only the best-effort restart path sets it; a regular start fails instead.
	continueHTTPOnIDPSetupError bool
}

func (o httpServerStartOptions) effectiveGRPCAuthorityStarter() grpcAuthorityStarter {
	if o.grpcAuthorityStarter != nil {
		return o.grpcAuthorityStarter
	}

	return handlerauthority.StartServer
}

// startHTTPServer starts the HTTP server by initializing the context, setting up channels, and launching the HTTP application.
func startHTTPServer(ctx context.Context, store *contextStore) error {
	return startHTTPServerWithOptions(ctx, store, httpServerStartOptions{})
}

type httpServerRuntime struct {
	store           *contextStore
	cfg             config.File
	env             config.Environment
	logger          *slog.Logger
	policyDecision  *decisionservice.DecisionService
	authApplication core.AuthApplicationService
	signals         core.ServerSignals
	routeArtifacts  *core.RouteArtifacts
	// requestLimit is the one concurrency budget of the HTTP API and the gRPC authority; nil when disabled.
	requestLimit *mdlimit.Counter
	// rateLimit is the per-client-IP limiter of the global rate middleware and the backchannel caller
	// authentication; nil when disabled.
	rateLimit *mdlimit.IPRateLimiter
}

func startHTTPServerWithOptions(ctx context.Context, store *contextStore, options httpServerStartOptions) error {
	runtime, err := prepareHTTPServerRuntime(ctx, store)
	if err != nil {
		return err
	}

	routes, err := buildHTTPRouteSetups(runtime, options)
	if err != nil {
		return err
	}

	app := core.NewDefaultHTTPApp(core.HTTPDeps{
		Cfg:            runtime.cfg,
		Logger:         runtime.logger,
		Env:            runtime.env,
		Redis:          runtime.store.redisClient,
		AccountCache:   runtime.store.accountCache,
		RouteArtifacts: runtime.routeArtifacts,
		RequestLimit:   runtime.requestLimit,
		RateLimit:      runtime.rateLimit,
	})

	if err := startGRPCAuthorityForHTTP(runtime.store.server.ctx, runtime, options); err != nil {
		return err
	}

	if err := startMCPForHTTP(runtime.store.server.ctx, runtime, options); err != nil {
		return err
	}

	// Start binds every listener synchronously, so bind errors surface here, before privileges are dropped.
	if err := app.Start(runtime.store.server.ctx, routes, runtime.signals); err != nil {
		return fmt.Errorf("start HTTP listeners: %w", err)
	}

	return nil
}

func prepareHTTPServerRuntime(ctx context.Context, store *contextStore) (httpServerRuntime, error) {
	cfg, env, logger, err := validateHTTPServerStartStore(store)
	if err != nil {
		return httpServerRuntime{}, err
	}

	hostServices := coreauth.NewDefaultHostServices()
	configureHTTPServerDefaults(store, cfg, env, logger, hostServices)
	logHTTPServerStart(logger)
	logMissingRuntimeErasure(logger)

	store.server = newContextTuple(ctx)
	store.signals = core.NewDefaultServerSignals(cfg.GetServer().IsHTTP3Enabled())

	// One explicit runner owns plugin backends and brute-force diagnostic events of the auth application.
	pluginRunner := store.pluginRunner

	authApplication, err := core.NewProductionAuthApplicationService(core.AuthDeps{
		Cfg:                  cfg,
		Env:                  env,
		Logger:               logger,
		Redis:                store.redisClient,
		AccountCache:         store.accountCache,
		Channel:              store.channel,
		Tolerate:             store.bruteForceTolerate,
		BruteForceEvents:     pluginruntime.BruteForceEventEmitter(pluginRunner),
		PluginBackendFactory: pluginruntime.NewBackendManagerFactory(pluginRunner),
		NativeRuntime:        pluginruntime.NewAuthnRequestRuntime(),
		HostServices:         hostServices,
		LDAPQueue:            priorityqueue.LDAPQueue,
		LDAPAuthQueue:        priorityqueue.LDAPAuthQueue,
		ManagedLists:         store.managedLists.Resolver(),
	}, store.policyDecision)
	if err != nil {
		return httpServerRuntime{}, fmt.Errorf("create production auth application: %w", err)
	}

	return httpServerRuntime{
		store:           store,
		cfg:             cfg,
		env:             env,
		logger:          logger,
		policyDecision:  store.policyDecision,
		authApplication: authApplication,
		signals:         store.signals,
		routeArtifacts:  store.routeArtifacts,
		requestLimit:    newSharedRequestLimit(cfg),
		rateLimit:       newSharedRateLimit(cfg),
	}, nil
}

// newSharedRateLimit creates the per-client-IP rate limiter that the global rate middleware and the backchannel
// caller authentication share, so routes behind caller authentication are limited only for requests that do not
// authenticate. It returns nil when the rate middleware is disabled.
func newSharedRateLimit(cfg config.File) *mdlimit.IPRateLimiter {
	if !cfg.GetServer().GetMiddlewares().IsRateEnabled() {
		return nil
	}

	return mdlimit.NewIPRateLimiterFromConfig(cfg)
}

// newSharedRequestLimit creates the concurrency budget that the HTTP API and the gRPC authority share, because both
// transports allocate from the memory of the same process. It returns nil when the limit middleware is disabled.
func newSharedRequestLimit(cfg config.File) *mdlimit.Counter {
	if !cfg.GetServer().GetMiddlewares().IsLimitEnabled() {
		return nil
	}

	return mdlimit.NewLimitCounter(cfg.GetServer().GetMaxConcurrentRequests())
}

func validateHTTPServerStartStore(store *contextStore) (config.File, config.Environment, *slog.Logger, error) {
	if store == nil {
		return nil, nil, nil, fmt.Errorf("context store is nil")
	}

	if store.logger == nil {
		return nil, nil, nil, fmt.Errorf("logger is nil")
	}

	if store.env == nil {
		return nil, nil, nil, fmt.Errorf("environment is nil")
	}

	if store.cfgProvider == nil {
		return nil, nil, nil, fmt.Errorf("config provider is nil")
	}

	if store.policyStore == nil {
		return nil, nil, nil, fmt.Errorf("policy generation store is nil")
	}

	if store.policyDecision == nil {
		return nil, nil, nil, fmt.Errorf("policy decision service is nil")
	}

	if store.routeArtifacts == nil {
		return nil, nil, nil, fmt.Errorf("prepared route artifacts are nil")
	}

	snap := store.cfgProvider.Current()
	if snap.File == nil {
		return nil, nil, nil, fmt.Errorf("config snapshot file is nil")
	}

	cfg := snap.File

	env := store.env
	for _, listener := range cfg.GetServer().GetHTTPListeners() {
		if err := validateDeveloperModeBindAddress(env.GetDevMode(), listener.Address()); err != nil {
			return nil, nil, nil, err
		}
	}

	if err := handlerbackchannel.ValidateAuthConfiguration(cfg, env.GetDevMode()); err != nil {
		return nil, nil, nil, fmt.Errorf("invalid backchannel authentication configuration: %w", err)
	}

	return cfg, env, store.logger, nil
}

func configureHTTPServerDefaults(
	store *contextStore,
	cfg config.File,
	env config.Environment,
	logger *slog.Logger,
	hostServices core.AuthnHostServices,
) {
	core.SetDefaultResponseWriter(core.NewDefaultResponseWriter(core.ResponseDeps{
		Cfg:       cfg,
		Env:       env,
		Logger:    logger,
		WaitDelay: hostServices.WaitDelay,
	}))
	core.SetDefaultEnvironment(env)
	core.SetDefaultLogger(logger)
	util.SetDefaultEnvironment(env)
	util.SetDefaultLogger(logger)
	ldappool.SetDefaultEnvironment(env)
	redislib.SetDefaultClient(store.redisClient)
	tolerate.SetDefaultClient(store.redisClient)
}

func logHTTPServerStart(logger *slog.Logger) {
	_ = level.Info(logger).Log(
		definitions.LogKeyMsg, "Starting Nauthilus HTTP server",
		"license", "GPL-3.0",
		"author", "Christian Rößner",
		"homepage", "https://nauthilus.org",
		"copyright", "2025",
		"version", version,
		"build_time", buildTime,
	)
}

// logMissingRuntimeErasure warns about a binary that was built without the runtimesecret experiment.
func logMissingRuntimeErasure(logger *slog.Logger) {
	if secret.RuntimeErasure {
		return
	}

	_ = level.Warn(logger).Log(
		definitions.LogKeyMsg, "This binary was built without GOEXPERIMENT=runtimesecret; "+
			"the Go runtime does not erase temporary copies of secrets",
	)
}

// buildHTTPRouteSetups builds the route-group callbacks of every listener engine.
func buildHTTPRouteSetups(runtime httpServerRuntime, options httpServerStartOptions) (core.RouteSetups, error) {
	idpForTenant, err := buildIDPRouteSetups(runtime)
	if err != nil {
		if !options.continueHTTPOnIDPSetupError {
			return core.RouteSetups{}, err
		}

		_ = level.Error(runtime.logger).Log(
			definitions.LogKeyMsg, "IDP routes are not registered",
			definitions.LogKeyError, err.Error(),
		)

		idpForTenant = nil
	}

	return core.RouteSetups{
		Health:       buildHealthSetupCallback(runtime),
		Metrics:      buildMetricsSetupCallback(runtime),
		Backchannel:  buildBackchannelSetupCallback(runtime),
		IDPForTenant: idpForTenant,
	}, nil
}

func buildHealthSetupCallback(runtime httpServerRuntime) func(*gin.Engine) {
	return func(e *gin.Engine) {
		handlerhealth.New(runtime.cfg, runtime.logger, runtime.store.redisClient).
			WithManagedStore(runtime.store.managedStore.Status).Register(e)
	}
}

func buildMetricsSetupCallback(runtime httpServerRuntime) func(*gin.Engine) {
	return func(e *gin.Engine) {
		handlermetrics.New(runtime.cfg, runtime.logger, runtime.store.redisClient).Register(e)
	}
}

// buildIDPRouteSetups builds one IdP route bundle per tenant: the default tenant from the global configuration and
// every named tenant from its tenant view. An enabled frontend with an enabled OIDC or SAML2 IDP that cannot be built
// is an error: serving without its login routes would hide a configuration fault. Without a listener that serves the
// idp role nothing is built, so no signing key rotation starts for routes that are never served.
func buildIDPRouteSetups(runtime httpServerRuntime) (func(tenant string) func(*gin.Engine), error) {
	server := runtime.cfg.GetServer()
	if !server.Frontend.Enabled || !server.ServesHTTPRole(config.HTTPListenerRoleIDP) {
		return nil, nil
	}

	tenants := config.AllTenantsOf(runtime.cfg)
	bundles := make(map[string]func(*gin.Engine), len(tenants))

	for _, tenant := range tenants {
		register, err := buildTenantIDPRoutes(runtime, tenant)
		if err != nil {
			return nil, fmt.Errorf("tenant %s: %w", tenant.Name(), err)
		}

		bundles[tenant.Name()] = register
	}

	return func(tenant string) func(*gin.Engine) {
		return bundles[tenant]
	}, nil
}

// buildTenantIDPRoutes composes the IDP browser runtime, frontend and protocol handlers of one tenant once. The
// returned callback only registers routes, so it can be applied to the engines of several listeners without
// repeating side effects such as the signing-key rotation job.
func buildTenantIDPRoutes(runtime httpServerRuntime, tenant *config.Tenant) (func(*gin.Engine), error) {
	view := tenant.View(runtime.cfg)
	deps := frontendHandlerDeps(runtime, view)

	if !view.GetIDP().OIDC.Enabled && !view.GetIDP().SAML2.Enabled {
		if tenant.IsDefault() {
			logMissingInternalIDP(runtime)
		}

		return nil, nil
	}

	canonicalRuntime, err := handleridp.NewCanonicalBrowserRuntime(deps)
	if err != nil {
		return nil, fmt.Errorf("canonical IDP browser runtime initialization failed: %w", err)
	}

	frontendHandler, err := handleridp.NewCanonicalFrontendHandler(deps, canonicalRuntime)
	if err != nil {
		return nil, fmt.Errorf("canonical IDP frontend initialization failed: %w", err)
	}

	nauthilusIDP := idp.NewNauthilusIDP(deps)

	var (
		oidcHandler *handleridp.OIDCHandler
		samlHandler *handleridp.SAMLHandler
	)

	if view.GetIDP().OIDC.Enabled {
		nauthilusIDP.GetKeyManager().StartRotationJob(runtime.store.server.ctx)

		oidcHandler = handleridp.NewOIDCHandler(deps, nauthilusIDP, frontendHandler)
		frontendHandler.SetCanonicalOIDCDeviceLoginContinuer(oidcHandler.ContinueDeviceLoginCanonical)
		frontendHandler.SetCanonicalRefusalAnswerer(
			flowdomain.FlowTypeOIDCDeviceCode, oidcHandler.AnswerRefusedDeviceLoginCanonical,
		)
	}

	if view.GetIDP().SAML2.Enabled {
		samlHandler = handleridp.NewSAMLHandler(deps, nauthilusIDP)
		frontendHandler.SetCanonicalRefusalAnswerer(flowdomain.FlowTypeSAML, samlHandler.AnswerRefusedSSOCanonical)
	}

	return func(e *gin.Engine) {
		// Page navigations of every IDP route, and only of those, get rendered error pages instead of bare statuses.
		routes := e.Group("", frontendHandler.NavigationMiddleware())
		frontendHandler.Register(routes)

		if oidcHandler != nil {
			oidcHandler.ConfigureEngine(e)
			oidcHandler.Register(routes, canonicalRuntime)
		}

		if samlHandler != nil {
			samlHandler.Register(routes, canonicalRuntime)
		}
	}, nil
}

// frontendHandlerDeps returns the IdP handler dependencies bound to one tenant configuration view. The config
// provider stays global: the authentication pipeline reads the global configuration plus the request tenant.
// The view is the configuration the process serves until it restarts, so the dependencies derive their
// file-client views from it once.
func frontendHandlerDeps(runtime httpServerRuntime, view config.File) *handlerdeps.Deps {
	deps := &handlerdeps.Deps{
		Cfg:            view,
		CfgProvider:    runtime.store.cfgProvider,
		Env:            runtime.env,
		Logger:         runtime.logger,
		Redis:          runtime.store.redisClient,
		Channel:        runtime.store.channel,
		AccountCache:   runtime.store.accountCache,
		LangManager:    runtime.store.langManager,
		RouteArtifacts: runtime.routeArtifacts,
		LDAPQueue:      priorityqueue.LDAPQueue,
		LDAPAuthQueue:  priorityqueue.LDAPAuthQueue,
		// The IdP MFA handlers emit second-factor step events through the native plugin runner.
		PluginRunner: runtime.store.pluginRunner,
		// Set before the resolver is built, which takes the managed clients of the tenant from it.
		ManagedClients:          runtime.store.managedClients,
		ManagedServiceProviders: runtime.store.managedServiceProviders,
		// The brute-force allowlists and the relay domains read the managed lists through it.
		ManagedLists: runtime.store.managedLists,
	}
	deps.AuthApplication = runtime.authApplication
	deps.Svc = handlerdeps.NewDefaultServices(deps)
	deps.BindFileViews()

	if view != nil {
		deps.ClientResolver = idp.NewClientResolver(deps)
	}

	return deps
}

func logMissingInternalIDP(runtime httpServerRuntime) {
	if runtime.env.GetDevMode() {
		_ = level.Warn(runtime.logger).Log(
			definitions.LogKeyMsg,
			"Frontend is enabled, but internal IDP (OIDC/SAML2) is not enabled. Login routes will not be registered",
		)
	}
}

// The cache flush restricts token revocation to one tenant through this interface.
var _ core.TenantTokenFlusher = (*idp.TenantTokenStorages)(nil)

// buildBackchannelSetupCallback returns the callback that registers the backchannel API on an engine, with
// handler dependencies built from the runtime and token storages scoped to each tenant.
func buildBackchannelSetupCallback(runtime httpServerRuntime) func(*gin.Engine) {
	tokenStorage := idp.NewTenantTokenStorages(runtime.store.redisClient, runtime.cfg)

	return func(e *gin.Engine) {
		deps := &handlerdeps.Deps{
			Cfg:               runtime.cfg,
			CfgProvider:       runtime.store.cfgProvider,
			Env:               runtime.env,
			Logger:            runtime.logger,
			Redis:             runtime.store.redisClient,
			LangManager:       runtime.store.langManager,
			TokenFlusher:      tokenStorage,
			PolicyDecision:    runtime.policyDecision,
			PluginRunner:      runtime.store.pluginRunner,
			Tolerate:          runtime.store.bruteForceTolerate,
			RouteArtifacts:    runtime.routeArtifacts,
			LDAPQueue:         priorityqueue.LDAPQueue,
			LDAPAuthQueue:     priorityqueue.LDAPAuthQueue,
			SupportHistory:    runtime.store.supportHistory,
			SupportOperations: runtime.store.supportOperations,
			SupportSegments:   runtime.store.supportSegments,
			ConfigControl:     runtime.store.configControl,
			ManagedStore:      runtime.store.managedStore,
			ManagedClients:    runtime.store.managedClients,
			// The management API writes the managed service providers through it.
			ManagedServiceProviders: runtime.store.managedServiceProviders,
			ManagedLists:            runtime.store.managedLists,
			// The configuration status names the references to managed lists that do not exist.
			ManagedListStatus: policyfx.ManagedListStatus(runtime.store.policyStore, runtime.store.managedLists),
			// The configuration status counts the secret values of the active generation by origin.
			SecretSourceStatus: policyfx.SecretSourceStatus(runtime.store.policyStore),
		}

		if runtime.rateLimit != nil {
			deps.CallerRateLimiter = runtime.rateLimit
		}

		deps.AuthApplication = runtime.authApplication
		deps.Svc = handlerdeps.NewDefaultServices(deps)
		if err := handlerbackchannel.Setup(e, deps); err != nil {
			_ = level.Error(runtime.logger).Log(definitions.LogKeyMsg, "Backchannel route setup failed", definitions.LogKeyError, err)
		}
	}
}

func startGRPCAuthorityForHTTP(
	ctx context.Context,
	runtime httpServerRuntime,
	options httpServerStartOptions,
) error {
	grpcAuthorityDone, err := options.effectiveGRPCAuthorityStarter()(ctx, handlerauthority.ServerDeps{
		Cfg:                  runtime.cfg,
		Env:                  runtime.env,
		Logger:               runtime.logger,
		Redis:                runtime.store.redisClient,
		AccountCache:         runtime.store.accountCache,
		Channel:              runtime.store.channel,
		ManagedClients:       runtime.store.managedClients,
		AuthService:          runtime.authApplication,
		PolicyService:        runtime.policyDecision,
		PluginBackendFactory: pluginruntime.NewBackendManagerFactory(runtime.store.pluginRunner),
		Tolerate:             runtime.store.bruteForceTolerate,
		RouteArtifacts:       runtime.routeArtifacts,
		LDAPQueue:            priorityqueue.LDAPQueue,
		LDAPAuthQueue:        priorityqueue.LDAPAuthQueue,
		RequestLimit:         runtime.requestLimit,
	})
	if err != nil {
		runtime.store.grpcAuthorityDone = nil

		if options.continueHTTPOnGRPCAuthorityError {
			_ = level.Warn(runtime.logger).Log(definitions.LogKeyMsg, "Unable to start gRPC authority server; continuing HTTP startup", definitions.LogKeyError, err)

			return nil
		}

		return fmt.Errorf("start gRPC authority server: %w", err)
	}

	runtime.store.grpcAuthorityDone = grpcAuthorityDone

	return nil
}

func validateDeveloperModeBindAddress(devMode bool, listenAddress string) error {
	if !devMode {
		return nil
	}

	host, _, err := net.SplitHostPort(listenAddress)
	if err != nil {
		return fmt.Errorf("developer mode requires loopback listen address (127.0.0.1 or ::1), invalid HTTP listener address %q: %w", listenAddress, err)
	}

	if host == definitions.Localhost4 || host == definitions.Localhost6 {
		return nil
	}

	return fmt.Errorf("developer mode requires loopback listen address (127.0.0.1 or ::1), got %q", listenAddress)
}
