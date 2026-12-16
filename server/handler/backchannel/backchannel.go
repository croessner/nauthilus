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

// Package backchannel provides backchannel functionality.
package backchannel

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	handlerapiv1 "github.com/croessner/nauthilus/v4/server/handler/api/v1"
	"github.com/croessner/nauthilus/v4/server/handler/asyncjobs"
	"github.com/croessner/nauthilus/v4/server/handler/auth"
	"github.com/croessner/nauthilus/v4/server/handler/bruteforce"
	"github.com/croessner/nauthilus/v4/server/handler/cache"
	"github.com/croessner/nauthilus/v4/server/handler/custom"
	handlerdeps "github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/handler/devui"
	"github.com/croessner/nauthilus/v4/server/handler/mfa_backchannel"
	"github.com/croessner/nauthilus/v4/server/handler/policyhttp"
	"github.com/croessner/nauthilus/v4/server/handler/support"
	"github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/pluginruntime"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/croessner/nauthilus/v4/server/util"

	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	mdlua "github.com/croessner/nauthilus/v4/server/middleware/lua"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	mdopenapivalidation "github.com/croessner/nauthilus/v4/server/middleware/openapivalidation"
	approuter "github.com/croessner/nauthilus/v4/server/router"

	"github.com/gin-gonic/gin"
)

var errBackchannelAuthNotConfigured = errors.New("backchannel setup requires at least one configured authentication method: auth.backchannel.basic_auth.enabled=true or auth.backchannel.oidc_bearer.enabled=true")

const (
	backchannelAuthNotConfigured = "backchannel authentication is not configured"
	backchannelResponseKeyError  = "error"
	openAPICategory              = "openapi"
	openAPIService               = "spec"
)

type backchannelAuthState struct {
	basicEnabled bool
	oidcEnabled  bool
}

func ensureBackchannelAuthConfigured(cfg config.File, developerMode bool) error {
	if hasBackchannelProtectedRouteAuth(cfg, developerMode) {
		return nil
	}

	if cfg != nil && cfg.HaveLuaHooks() {
		return nil
	}

	return errBackchannelAuthNotConfigured
}

func hasBackchannelProtectedRouteAuth(cfg config.File, developerMode bool) bool {
	if developerMode {
		return true
	}

	if cfg == nil {
		return false
	}

	if cfg.GetServer().GetBasicAuth().IsEnabled() || cfg.GetServer().GetOIDCAuth().IsEnabled() {
		return true
	}

	return false
}

func hasConfiguredBackchannelAuth(cfg config.File) bool {
	if cfg == nil || cfg.GetServer() == nil {
		return false
	}

	return cfg.GetServer().GetBasicAuth().IsEnabled() || cfg.GetServer().GetOIDCAuth().IsEnabled()
}

// ValidateAuthConfiguration validates required authentication settings for backchannel endpoints.
func ValidateAuthConfiguration(cfg config.File, developerMode bool) error {
	return ensureBackchannelAuthConfigured(cfg, developerMode)
}

// backchannelAuthMiddleware authenticates backchannel callers. Its routes are exempted from the global per-IP
// rate middleware; the shared limiter is a failure budget per client IP instead. An address without budget is
// answered with 429 before its credentials are evaluated, and only requests that charge the budget consume it.
// The early 429 skips the rejection delay: no credential was checked, so there is nothing to slow down, and an
// immediate answer keeps a flood from holding request slots of the shared concurrency budget.
func backchannelAuthMiddleware(
	cfg config.File,
	validator oidcbearer.TokenValidator,
	logger *slog.Logger,
	limiter mdauth.CallerRateLimiter,
	baseScopes []string,
) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		if limiter != nil && limiter.AbortIfExhausted(ctx) {
			return
		}

		authorized := authorizeBackchannelRequest(ctx, cfg, validator, logger) && authorizeBaseScopes(ctx, baseScopes)

		if limiter != nil && chargesFailureBudget(ctx, authorized) {
			limiter.ChargeFailure(ctx)
		}

		if !authorized {
			return
		}

		ctx.Next()
	}
}

// authorizeBaseScopes requires one of baseScopes of the authenticated caller of a route group. A group without
// base scopes leaves authorization to the scopes its routes name. Only the auth.basic route passes without a
// caller: that endpoint authenticates the credentials of the request itself.
func authorizeBaseScopes(ctx *gin.Context, baseScopes []string) bool {
	caller := mdauth.CallerFromContext(ctx)
	if len(baseScopes) == 0 || caller == nil || caller.Grants(baseScopes...) {
		return true
	}

	ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		backchannelResponseKeyError: oidcbearer.MissingScopeMessage(baseScopes...),
	})

	return false
}

// chargesFailureBudget reports whether the request consumes the per-IP failure budget: its caller authentication
// was rejected with 401 or 403, or the route passed without caller authentication. An undecided token validation
// (503) or a routing error (500) says nothing about the caller's credentials and is not charged.
func chargesFailureBudget(ctx *gin.Context, authorized bool) bool {
	if authorized {
		return !isAuthenticatedCaller(ctx)
	}

	status := ctx.Writer.Status()

	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

// isAuthenticatedCaller reports whether Basic or Bearer caller authentication succeeded for the request.
func isAuthenticatedCaller(ctx *gin.Context) bool {
	return mdauth.CallerFromContext(ctx) != nil
}

func openAPIContextMiddleware() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		switch ctx.Request.URL.Path {
		case definitions.APIV1PathPrefix + "/openapi.yaml", definitions.APIV1PathPrefix + "/openapi.json":
			ctx.Set(definitions.CtxCategoryKey, openAPICategory)
			ctx.Set(definitions.CtxServiceKey, openAPIService)
		}

		ctx.Next()
	}
}

func authorizeBackchannelRequest(
	ctx *gin.Context,
	cfg config.File,
	validator oidcbearer.TokenValidator,
	logger *slog.Logger,
) bool {
	authState, ok := resolveBackchannelAuthState(ctx, cfg)
	if !ok {
		return false
	}

	return authorizeBackchannelScheme(ctx, cfg, validator, logger, authState)
}

// resolveBackchannelAuthState validates configured backchannel auth methods.
func resolveBackchannelAuthState(ctx *gin.Context, cfg config.File) (backchannelAuthState, bool) {
	if cfg == nil || cfg.GetServer() == nil {
		abortBackchannelAuthNotConfigured(ctx)

		return backchannelAuthState{}, false
	}

	authState := backchannelAuthState{
		basicEnabled: cfg.GetServer().GetBasicAuth().IsEnabled(),
		oidcEnabled:  cfg.GetServer().GetOIDCAuth().IsEnabled(),
	}
	if !authState.basicEnabled && !authState.oidcEnabled {
		abortBackchannelAuthNotConfigured(ctx)

		return backchannelAuthState{}, false
	}

	return authState, true
}

// authorizeBackchannelScheme dispatches to the configured Basic or Bearer authorizer.
func authorizeBackchannelScheme(
	ctx *gin.Context,
	cfg config.File,
	validator oidcbearer.TokenValidator,
	logger *slog.Logger,
	authState backchannelAuthState,
) bool {
	switch authorizationHeaderScheme(ctx) {
	case "basic":
		if authState.basicEnabled {
			return mdauth.AuthorizeBasicAuthWithDeps(ctx, cfg, logger)
		}
	case "bearer":
		if authState.oidcEnabled {
			return oidcbearer.AuthorizeBackchannelToken(ctx, validator, cfg, logger)
		}
	case "":
		if authState.basicEnabled && !authState.oidcEnabled {
			return mdauth.AuthorizeBasicAuthWithDeps(ctx, cfg, logger)
		}
	}

	if authState.oidcEnabled {
		return oidcbearer.AuthorizeBackchannelToken(ctx, validator, cfg, logger)
	}

	return mdauth.AuthorizeBasicAuthWithDeps(ctx, cfg, logger)
}

// abortBackchannelAuthNotConfigured writes the uniform missing-auth response.
func abortBackchannelAuthNotConfigured(ctx *gin.Context) {
	ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{backchannelResponseKeyError: backchannelAuthNotConfigured})
}

func authorizationHeaderScheme(ctx *gin.Context) string {
	header := strings.TrimSpace(ctx.GetHeader("Authorization"))

	scheme, _, ok := strings.Cut(header, " ")
	if !ok {
		return ""
	}

	return strings.ToLower(scheme)
}

// Setup registers backchannel API endpoints with explicit dependencies.
// Authentication uses Basic Auth and/or OIDC Bearer tokens (client_credentials flow).
// The legacy HS256 JWT mechanism (/api/v1/jwt/token, /api/v1/jwt/refresh) has been
// removed in favor of the standard OIDC /oidc/token endpoint.
func Setup(router *gin.Engine, deps *handlerdeps.Deps) error {
	if deps == nil || deps.Cfg == nil || deps.Logger == nil {
		return errors.New("backchannel setup requires non-nil deps (Cfg, Logger)")
	}

	if deps.Svc == nil {
		deps.Svc = handlerdeps.NewDefaultServices(deps)
	}

	registerPolicyRoutes(router, deps)

	cfg := deps.Cfg
	developerMode := deps.Env != nil && deps.Env.GetDevMode()

	exemption := newCallerAuthRouteExemption(router, cfg, deps.CallerRateLimiter)

	nauthilusIDP, authenticatedGroup, err := registerAuthenticatedBackchannelRoutes(router, deps, cfg, developerMode, exemption)
	if err != nil {
		return err
	}

	registerCustomHookRoutes(router, deps, nauthilusIDP)
	exemption.register(func() {
		registerDevUIRoutes(deps, authenticatedGroup)
	})

	return nil
}

// registerPolicyRoutes keeps Policy credentials outside management backchannel middleware.
func registerPolicyRoutes(router *gin.Engine, deps *handlerdeps.Deps) {
	if router == nil {
		return
	}

	policyhttp.New(deps.PolicyDecision, deps.PolicyTransport).Register(router.Group(definitions.APIV1PathPrefix))
}

// backchannelGroups are the two /api/v1 route groups behind backchannel caller authentication.
type backchannelGroups struct {
	// base requires the nauthilus:authenticate scope of every caller. Routes registered here need no scope of
	// their own, so a route added without one stays closed to callers of the other groups of scopes.
	base *gin.RouterGroup

	// scoped authenticates only. Every route registered here names the scopes it requires.
	scoped *gin.RouterGroup
}

// newBackchannelGroups builds both route groups with the same middleware chain; they differ only in the base
// scope the caller authentication requires.
func newBackchannelGroups(
	router *gin.Engine,
	deps *handlerdeps.Deps,
	cfg config.File,
	validator oidcbearer.TokenValidator,
) backchannelGroups {
	newGroup := func(baseScopes ...string) *gin.RouterGroup {
		group := router.Group(definitions.APIV1PathPrefix)
		group.Use(openAPIContextMiddleware())

		if hasConfiguredBackchannelAuth(cfg) {
			group.Use(backchannelAuthMiddleware(cfg, validator, deps.Logger, deps.CallerRateLimiter, baseScopes))
		}

		group.Use(mdlua.ContextMiddleware())

		return group
	}

	return backchannelGroups{base: newGroup(definitions.ScopeAuthenticate), scoped: newGroup()}
}

// useOpenAPIValidation wires the OpenAPI validation middleware into both groups when configured.
func (g backchannelGroups) useOpenAPIValidation(deps *handlerdeps.Deps, cfg config.File) error {
	openAPIValidationMiddleware, err := mdopenapivalidation.NewManagementMiddleware(
		cfg.GetServer().GetOpenAPIValidation(),
		deps.Logger,
	)
	if err != nil {
		return err
	}

	if openAPIValidationMiddleware != nil {
		g.base.Use(openAPIValidationMiddleware)
		g.scoped.Use(openAPIValidationMiddleware)
	}

	return nil
}

// registerAuthenticatedBackchannelRoutes registers protected management API routes.
func registerAuthenticatedBackchannelRoutes(
	router *gin.Engine,
	deps *handlerdeps.Deps,
	cfg config.File,
	developerMode bool,
	exemption callerAuthRouteExemption,
) (oidcbearer.TokenValidator, *gin.RouterGroup, error) {
	if !hasBackchannelProtectedRouteAuth(cfg, developerMode) {
		deps.Logger.Warn(
			"Skipping authenticated backchannel endpoints because no auth.backchannel method is configured",
		)

		return nil, nil, nil
	}

	nauthilusIDP := backchannelTokenValidator(deps, cfg)
	groups := newBackchannelGroups(router, deps, cfg, nauthilusIDP)

	var err error

	exemption.register(func() {
		if err = groups.useOpenAPIValidation(deps, cfg); err != nil {
			return
		}

		approuter.RegisterManagementOpenAPI(groups.base)
		registerManagementModules(groups, deps)
		registerOIDCSessionManagement(groups.scoped, deps)
		handlerapiv1.NewOIDCClientsAPI(deps).Register(groups.scoped)
		handlerapiv1.NewSAMLServiceProvidersAPI(deps).Register(groups.scoped)
		handlerapiv1.NewListsAPI(deps).Register(groups.scoped)
		registerConfigControl(groups.scoped, deps)
	})

	if err != nil {
		return nil, nil, err
	}

	return nauthilusIDP, groups.base, nil
}

// backchannelTokenValidator returns the OIDC token validator when Bearer auth is enabled.
func backchannelTokenValidator(deps *handlerdeps.Deps, cfg config.File) oidcbearer.TokenValidator {
	if cfg.GetServer().GetOIDCAuth().IsEnabled() {
		return idp.NewNauthilusIDP(deps)
	}

	return nil
}

// registerManagementModules registers the management modules. Authentication answers to the base scope of its
// group; every other module names the scopes of its routes itself.
func registerManagementModules(groups backchannelGroups, deps *handlerdeps.Deps) {
	auth.New(deps).Register(groups.base)
	bruteforce.New(deps).Register(groups.scoped)
	cache.New(deps).Register(groups.scoped)
	asyncjobs.New(deps).Register(groups.scoped)
	mfa_backchannel.New(deps).Register(groups.scoped)
	support.New(deps).Register(groups.scoped)
}

// registerOIDCSessionManagement registers OIDC session administration when OIDC is enabled.
func registerOIDCSessionManagement(authenticatedGroup *gin.RouterGroup, deps *handlerdeps.Deps) {
	if deps == nil || deps.Cfg == nil || !deps.Cfg.GetIDP().OIDC.Enabled {
		return
	}

	handlerapiv1.NewOIDCSessionsAPI(deps, oidcSessionStoreFromDeps(deps)).Register(authenticatedGroup)
}

// registerConfigControl registers the configuration state and control routes. A process without a reload
// manager keeps the routes and answers them as unavailable.
func registerConfigControl(authenticatedGroup *gin.RouterGroup, deps *handlerdeps.Deps) {
	var controller handlerapiv1.ConfigController

	if deps.ConfigControl != nil {
		controller = deps.ConfigControl
	}

	handlerapiv1.NewConfigAPI(controller, deps.Logger).
		WithManagedStore(deps.ManagedStore.Status).
		WithManagedLists(deps.ManagedListStatus).
		WithSecretSources(deps.SecretSourceStatus).
		Register(authenticatedGroup)
}

// oidcSessionStoreFromDeps resolves the Redis-backed OIDC token storage for management routes.
func oidcSessionStoreFromDeps(deps *handlerdeps.Deps) handlerapiv1.OIDCSessionStore {
	if deps == nil {
		return nil
	}

	if storage, ok := deps.TokenFlusher.(handlerapiv1.OIDCSessionStore); ok && storage != nil {
		return storage
	}

	if deps.Cfg == nil || deps.Redis == nil {
		return nil
	}

	return idp.NewTenantTokenStorages(deps.Redis, deps.Cfg)
}

// registerCustomHookRoutes registers unauthenticated custom hook routes.
func registerCustomHookRoutes(router *gin.Engine, deps *handlerdeps.Deps, nauthilusIDP oidcbearer.TokenValidator) {
	hookGroup := router.Group(definitions.APIV1PathPrefix)
	hookGroup.Use(mdlua.ContextMiddleware())

	custom.New(
		deps.CfgProvider,
		deps.Logger,
		deps.Redis,
		nauthilusIDP,
		custom.WithNativeHooks(nativeHookBindings(deps.PluginRunner, deps.Logger)),
	).Register(hookGroup)
}

// registerDevUIRoutes registers the development UI on the authenticated group.
func registerDevUIRoutes(deps *handlerdeps.Deps, authenticatedGroup *gin.RouterGroup) {
	if deps.Env != nil && deps.Env.GetDevMode() && authenticatedGroup != nil {
		devui.New(deps).Register(authenticatedGroup)
	}
}

// nativeHookBindings adapts hooks from the explicitly injected native runtime into custom routes.
func nativeHookBindings(runner *pluginruntime.Runner, logger *slog.Logger) []custom.NativeHook {
	if runner == nil {
		return nil
	}

	components := runner.Hooks()
	if len(components) == 0 {
		return nil
	}

	hooks := make([]custom.NativeHook, 0, len(components))
	for _, component := range components {
		hooks = append(hooks, custom.NativeHook{
			Runner:        runner,
			BuildRequest:  newNativeHookRequestBuilder(logger),
			Descriptor:    component.HookDescriptor,
			QualifiedName: component.QualifiedName,
			ModuleName:    component.ModuleName,
			ComponentName: component.LocalName,
		})
	}

	return hooks
}

// newNativeHookRequestBuilder returns the hook request builder that resolves client addresses with logger.
func newNativeHookRequestBuilder(logger *slog.Logger) custom.NativeHookRequestBuilder {
	return func(
		ctx *gin.Context,
		cfg config.File,
		descriptor pluginapi.HookDescriptor,
		caller custom.NativeHookCaller,
		body []byte,
	) (pluginapi.HookRequest, error) {
		return nativeHookRequest(ctx, cfg, logger, descriptor, caller, body)
	}
}

// nativeHookRequest builds the public plugin hook request from the Gin boundary.
// The client IP follows the host's trusted-proxy semantics (util.RequestClientIPWithConfig), so plugins see
// the same address as the rest of the request pipeline. The tenant comes from the entry point (the Host-bound engine
// or the listener default), never from a caller header, because hooks have their own authorization.
func nativeHookRequest(
	ctx *gin.Context,
	cfg config.File,
	logger *slog.Logger,
	_ pluginapi.HookDescriptor,
	caller custom.NativeHookCaller,
	body []byte,
) (pluginapi.HookRequest, error) {
	tenant, ok := tenancy.ResolveOwn(ctx, cfg)
	if !ok {
		return pluginapi.HookRequest{}, tenancy.ErrUnresolvedTenant
	}

	clientPort := ""
	if ctx != nil && ctx.Request != nil {
		_, clientPort, _ = net.SplitHostPort(ctx.Request.RemoteAddr)
	}

	return pluginruntime.NewHookRequestFromHTTPRequest(ctx.Request, body, pluginruntime.HookRequestMetadata{
		Tenant:        tenant,
		Session:       ctx.GetString(definitions.CtxGUIDKey),
		Service:       "custom_hook",
		Protocol:      "http",
		Username:      caller.Subject,
		ClientIP:      util.RequestClientIPWithConfig(ctx, cfg, logger),
		ClientPort:    clientPort,
		ClientHost:    ctx.Request.Host,
		OIDCCID:       caller.ClientID,
		Authenticated: caller.Authenticated,
	}, pluginruntime.WithSnapshotConfig(cfg)), nil
}

// callerAuthRouteExemption hands the routes registered behind the backchannel caller-auth middleware to the shared
// per-IP rate limiter. The limiter then skips them in the global middleware, and the caller-auth middleware uses it
// as a failure budget. Without a limiter or without caller auth nothing is exempted, so the
// routes keep the global limit.
type callerAuthRouteExemption struct {
	router  *gin.Engine
	limiter mdauth.CallerRateLimiter
}

// newCallerAuthRouteExemption returns the exemption for the authenticated backchannel group. It is only active
// when the group installs the caller-auth middleware, which applies the limiter itself.
func newCallerAuthRouteExemption(
	router *gin.Engine,
	cfg config.File,
	limiter mdauth.CallerRateLimiter,
) callerAuthRouteExemption {
	if !hasConfiguredBackchannelAuth(cfg) {
		return callerAuthRouteExemption{router: router}
	}

	return callerAuthRouteExemption{router: router, limiter: limiter}
}

// register runs registerRoutes and exempts every route it added to the router.
func (e callerAuthRouteExemption) register(registerRoutes func()) {
	if e.router == nil || e.limiter == nil {
		registerRoutes()

		return
	}

	known := make(map[string]struct{})
	for _, route := range e.router.Routes() {
		known[route.Method+" "+route.Path] = struct{}{}
	}

	registerRoutes()

	for _, route := range e.router.Routes() {
		if _, found := known[route.Method+" "+route.Path]; !found {
			e.limiter.ExemptRoute(route.Method, route.Path)
		}
	}
}
