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

// Package hook provides hook functionality.
package hook

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/bruteforce/tolerate"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/lualib/convert"
	"github.com/croessner/nauthilus/v4/server/lualib/luamod"
	"github.com/croessner/nauthilus/v4/server/lualib/luapool"
	"github.com/croessner/nauthilus/v4/server/lualib/luaseal"
	"github.com/croessner/nauthilus/v4/server/lualib/vmpool"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/svcctx"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/croessner/nauthilus/v4/server/util"

	lua "github.com/croessner/gopher-lua-jit"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
)

const luaHookResponseKeyError = "error"

// hookInsufficientPermissions answers an authenticated caller that holds none of the scopes of a hook.
const hookInsufficientPermissions = "insufficient permissions"

var (
	// hookScopes is a map that associates each Location and HTTP method with its corresponding scopes.
	hookScopes = make(map[string][]string)

	// hookPublicAllowed records hooks that are intentionally unauthenticated.
	hookPublicAllowed = make(map[string]bool)

	// hookAliasLocations maps an absolute external alias location and method to a canonical hook location.
	hookAliasLocations = make(map[string]string)

	mu sync.RWMutex
)

// customLocation is a map that associates each Location with its corresponding CustomHook.
// It allows retrieving precompiled Lua scripts based on location and HTTP method.
var customLocation CustomLocation

// PrecompiledLuaScript represents a type that holds a precompiled Lua script and
// allows safe concurrent access to the script.
type PrecompiledLuaScript struct {
	// luaScript is a pointers to a precompiled Lua script *lua.FunctionProto.,
	luaScript *lua.FunctionProto
	modules   *luaseal.Modules

	// mu is a read/write mutex used to allow safe concurrent access to the luaScript.
	mu sync.RWMutex
}

// Replace updates the luaScript field of the current PrecompiledLuaScript instance with the luaScript from the provided instance.
func (p *PrecompiledLuaScript) Replace(luaScript *PrecompiledLuaScript) {
	p.mu.Lock()

	defer p.mu.Unlock()

	p.luaScript = luaScript.luaScript
	p.modules = luaScript.modules
}

// GetPrecompiledScript retrieves the stored precompiled Lua script (*lua.FunctionProto) with read lock for thread safety.
func (p *PrecompiledLuaScript) GetPrecompiledScript() *lua.FunctionProto {
	p.mu.RLock()

	defer p.mu.RUnlock()

	return p.luaScript
}

// prepared returns the entry prototype and module snapshot under one read lock.
func (p *PrecompiledLuaScript) prepared() (*lua.FunctionProto, *luaseal.Modules) {
	if p == nil {
		return nil, nil
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.luaScript, p.modules
}

// NewLuaHook compiles one exact script snapshot owned by the supplied config.
func NewLuaHook(cfg config.File, filePath string) (*PrecompiledLuaScript, error) {
	modules, err := luaseal.CaptureConfigured(cfg)
	if err != nil {
		return nil, err
	}

	return NewLuaHookWithModules(cfg, filePath, modules)
}

// NewLuaHookWithModules compiles one hook and binds it to the boot-owned module snapshot.
func NewLuaHookWithModules(cfg config.File, filePath string, modules *luaseal.Modules) (*PrecompiledLuaScript, error) {
	if modules == nil {
		return nil, fmt.Errorf("lua hook module snapshot is nil")
	}

	snapshot, err := config.ArtifactSnapshotFor(cfg)
	if err != nil {
		return nil, fmt.Errorf("load sealed Lua hook %q: %w", filePath, err)
	}

	source, err := snapshot.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("load sealed Lua hook %q: %w", filePath, err)
	}
	defer clear(source)

	compiledScript, err := lualib.CompileLuaSource(filePath, source)
	if err != nil {
		return nil, err
	}

	return &PrecompiledLuaScript{
		luaScript: compiledScript,
		modules:   modules,
	}, nil
}

// HTTPMethod represents the HTTP methods used in HTTP requests.
type HTTPMethod string

// CustomHook maps an HTTP method to its corresponding precompiled Lua script for handling specific requests.
type CustomHook map[HTTPMethod]*PrecompiledLuaScript

// GetScript retrieves the precompiled Lua script associated with the specified HTTP method from the CustomHook.
// Returns the Lua script if found, otherwise returns nil.
func (h CustomHook) GetScript(method string) *PrecompiledLuaScript {
	if script, found := h[HTTPMethod(method)]; found {
		return script
	}

	return nil
}

// SetScript associates a precompiled Lua script with a specific HTTP method in the CustomHook.
func (h CustomHook) SetScript(method string, script *PrecompiledLuaScript) {
	h[HTTPMethod(method)] = script
}

// NewCustomHook creates a new CustomHook with the specified HTTP method and precompiled Lua script.
func NewCustomHook(httpMethod string, script *PrecompiledLuaScript) CustomHook {
	hook := make(CustomHook)

	hook[HTTPMethod(httpMethod)] = script

	return hook
}

// Location represents a string type specifically used to denote a location.
type Location string

// CustomLocation is a map where each key is a Location and each value is a CustomHook.
type CustomLocation map[Location]CustomHook

// GetCustomHook retrieves a CustomHook associated with the given location string.
// Returns the CustomHook if found, otherwise returns nil.
func (l CustomLocation) GetCustomHook(location string) CustomHook {
	if hook, found := l[Location(strings.TrimLeft(location, "/"))]; found {
		return hook
	}

	return nil
}

// GetScript retrieves a precompiled Lua script based on the provided location and HTTP method. Returns the script or nil.
func (l CustomLocation) GetScript(location, method string) *PrecompiledLuaScript {
	// Try with the original location
	if hook := l.GetCustomHook(location); hook != nil {
		if script := hook.GetScript(method); script != nil {
			return script
		}
	}

	// If not found and location doesn't have a leading slash, try with a leading slash
	if !strings.HasPrefix(location, "/") {
		if hook := l.GetCustomHook("/" + location); hook != nil {
			if script := hook.GetScript(method); script != nil {
				return script
			}
		}
	}

	// If not found and location has a leading slash, try without it
	if after, ok := strings.CutPrefix(location, "/"); ok {
		if hook := l.GetCustomHook(after); hook != nil {
			if script := hook.GetScript(method); script != nil {
				return script
			}
		}
	}

	return nil
}

// HasCustomScript reports whether a Lua custom hook script exists for the location and method.
func HasCustomScript(location, method string) bool {
	mu.RLock()

	script := customLocation.GetScript(location, method)

	mu.RUnlock()

	return script != nil
}

// SetScript assigns a precompiled Lua script to a specific HTTP method for the given location.
func (l CustomLocation) SetScript(location, method string, script *PrecompiledLuaScript) {
	if hook := l.GetCustomHook(location); hook != nil {
		hook.SetScript(method, script)
	} else {
		l[Location(strings.TrimLeft(location, "/"))] = NewCustomHook(method, script)
	}
}

// NewCustomLocation creates a new CustomLocation, which is a map of Location keys to CustomHook values.
func NewCustomLocation() CustomLocation {
	return make(CustomLocation)
}

// getHookKey generates a unique key for a hook based on its location and method.
func getHookKey(location, method string) string {
	return strings.TrimLeft(location, "/") + ":" + strings.ToUpper(method)
}

func getHookAliasKey(location, method string) string {
	return strings.TrimSpace(location) + ":" + strings.ToUpper(method)
}

// GetHookScopes returns the scopes required for a specific hook.
func GetHookScopes(location, method string) []string {
	hookKey := getHookKey(location, method)

	mu.RLock()

	scopes := hookScopes[hookKey]

	mu.RUnlock()

	return scopes
}

// IsHookPublic reports whether a hook was explicitly configured as public.
func IsHookPublic(location, method string) bool {
	hookKey := getHookKey(location, method)

	mu.RLock()

	public := hookPublicAllowed[hookKey]

	mu.RUnlock()

	return public
}

// ResolveAliasLocation returns the canonical hook location for a configured absolute alias.
func ResolveAliasLocation(location, method string) (string, bool) {
	aliasKey := getHookAliasKey(location, method)

	mu.RLock()

	canonicalLocation, found := hookAliasLocations[aliasKey]

	mu.RUnlock()

	return canonicalLocation, found
}

// ResolveRequestHook returns the canonical hook name for the current request.
func ResolveRequestHook(ctx *gin.Context) string {
	if ctx == nil {
		return ""
	}

	if hookName := ctx.GetString(definitions.CtxCustomHookKey); hookName != "" {
		return hookName
	}

	return ctx.Param("hook")
}

// HasRequiredScopes checks if the user has any of the required scopes for a hook.
// It performs the full authentication and authorization flow for custom hooks:
//   - Explicitly public hooks with no scopes configured → access allowed without token.
//   - No scopes and no explicit public marker → configured Backchannel Basic Auth can satisfy authentication.
//   - Scopes configured → bearer token is extracted, validated via the TokenValidator,
//     and the resulting claims are checked for the required scopes.
//
// On denial the function aborts the request with the appropriate HTTP status
// (401 for missing/invalid authentication, 403 for insufficient scopes) and returns false.
// The caller should return immediately without writing further responses.
//
// The validator parameter may be nil when OIDC authentication is not configured;
// in that case any hook that requires scopes will be denied.
func HasRequiredScopes(ctx *gin.Context, cfg config.File, logger *slog.Logger, validator oidcbearer.TokenValidator, location, method string) bool {
	guid := ctx.GetString(definitions.CtxGUIDKey)

	// Get the scopes required for this hook
	requiredScopes := resolveRequiredScopes(location, method, cfg, logger, guid, ctx)
	publicHook := resolveHookPublic(location, method, cfg, logger, guid, ctx)

	nextState, ok := startHookAuthzFSM(ctx, requiredScopes, publicHook)
	if !ok {
		ctx.AbortWithStatus(http.StatusInternalServerError)

		return false
	}

	// If no scopes are configured, this is a public hook — allow access regardless of token.
	if nextState == hookAuthzStateAuthorized {
		return allowPublicHook(ctx, cfg, logger, guid)
	}

	if nextState == hookAuthzStateUnauthorized {
		if allowBackchannelBasicAuthHook(ctx, cfg, logger, guid) {
			return true
		}

		return denyUnmarkedHook(ctx, cfg, logger, guid)
	}

	// A scoped Basic credential is authorized like a Bearer token carrying the same scopes.
	if presented, authorized := mdauth.AuthorizeScopedBasicCaller(ctx, cfg, requiredScopes, hookInsufficientPermissions); presented {
		if !authorized {
			return handleHookBearerAuthFailure(ctx)
		}

		return allowScopedHook(ctx, cfg, logger, guid, requiredScopes)
	}

	// Scopes required but OIDC auth not configured — deny access.
	if validator == nil {
		return denyHookWithoutValidator(ctx, cfg, logger, guid, requiredScopes)
	}

	_, ok = oidcbearer.EnforceBearerScopeAuth(ctx, validator, cfg, oidcbearer.EnforceBearerScopeAuthOptions{
		RequiredScopes:      requiredScopes,
		MissingScopeMessage: hookInsufficientPermissions,
		DelayOnMissingToken: false,
	})
	if !ok {
		return handleHookBearerAuthFailure(ctx)
	}

	return allowScopedHook(ctx, cfg, logger, guid, requiredScopes)
}

// allowBackchannelBasicAuthHook authenticates unscoped non-public Lua hooks with the unrestricted Backchannel
// Basic credential.
func allowBackchannelBasicAuthHook(ctx *gin.Context, cfg config.File, logger *slog.Logger, guid string) bool {
	if ctx == nil || ctx.Request == nil {
		return false
	}

	username, password, ok := ctx.Request.BasicAuth()
	if !ok {
		return false
	}

	caller := mdauth.AuthenticateBasicCaller(cfg, username, password)
	if caller == nil {
		// Presented but wrong Basic credentials are a genuine caller rejection: delayed and logged, never blocked.
		mdauth.NewHTTPCallerAccounting(ctx, cfg, logger).Reject("invalid basic credentials")

		return false
	}

	// A hook without scopes is an administrative route: a scoped credential holds no scope that could open it.
	if !caller.Unrestricted() {
		mdauth.NewHTTPCallerAccounting(ctx, cfg, logger).Deny()

		return false
	}

	mdauth.StoreCaller(ctx, caller)

	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, "Hook has no scopes and is authenticated with backchannel Basic Auth, allowing access",
	)

	return true
}

// startHookAuthzFSM applies the initial hook authorization transition.
func startHookAuthzFSM(ctx *gin.Context, requiredScopes []string, publicHook bool) (hookAuthzFSMState, bool) {
	if len(requiredScopes) == 0 && !publicHook {
		return hookAuthzStateUnauthorized, true
	}

	startEvent := hookAuthzEventScopesRequired
	if len(requiredScopes) == 0 {
		startEvent = hookAuthzEventNoScopes
	}

	nextState, err := nextHookAuthzFSMState(hookAuthzStateStart, startEvent)
	if err != nil {
		ctx.AbortWithStatus(http.StatusInternalServerError)

		return "", false
	}

	return nextState, true
}

// allowPublicHook logs and allows hooks that are explicitly public.
func allowPublicHook(ctx *gin.Context, cfg config.File, logger *slog.Logger, guid string) bool {
	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, "No scopes configured for this hook, allowing access",
	)

	return true
}

// denyUnmarkedHook denies hooks that have neither scopes nor an explicit public marker.
func denyUnmarkedHook(ctx *gin.Context, cfg config.File, logger *slog.Logger, guid string) bool {
	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, "Hook has no scopes and is not explicitly public, denying access",
	)

	abortOnHookAuthzState(ctx, hookAuthzStateUnauthorized, "authentication required")

	return false
}

// denyHookWithoutValidator denies scoped hooks when no token validator exists.
func denyHookWithoutValidator(ctx *gin.Context, cfg config.File, logger *slog.Logger, guid string, requiredScopes []string) bool {
	nextState, err := nextHookAuthzFSMState(hookAuthzStateScopesChecked, hookAuthzEventValidatorMissing)
	if err != nil {
		ctx.AbortWithStatus(http.StatusInternalServerError)

		return false
	}

	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, fmt.Sprintf("Hook requires scopes %v but OIDC auth is not configured, denying access", requiredScopes),
	)

	abortOnHookAuthzState(ctx, nextState, "authentication required but not configured")

	return false
}

// handleHookBearerAuthFailure records the FSM transition for failed bearer auth.
func handleHookBearerAuthFailure(ctx *gin.Context) bool {
	var err error

	if ctx.Writer.Status() == http.StatusUnauthorized {
		_, err = nextHookAuthzFSMState(hookAuthzStateScopesChecked, hookAuthzEventTokenMissing)
	} else {
		_, err = nextHookAuthzFSMState(hookAuthzStateTokenChecked, hookAuthzEventScopeMiss)
	}

	if err != nil {
		ctx.AbortWithStatus(http.StatusInternalServerError)
	}

	return false
}

// allowScopedHook records successful scoped authorization.
func allowScopedHook(ctx *gin.Context, cfg config.File, logger *slog.Logger, guid string, requiredScopes []string) bool {
	tokenCheckedState, err := nextHookAuthzFSMState(hookAuthzStateScopesChecked, hookAuthzEventTokenValid)
	if err != nil {
		ctx.AbortWithStatus(http.StatusInternalServerError)

		return false
	}

	if _, err = nextHookAuthzFSMState(tokenCheckedState, hookAuthzEventScopeMatch); err != nil {
		ctx.AbortWithStatus(http.StatusInternalServerError)

		return false
	}

	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, fmt.Sprintf("Token has required scopes %v, allowing access", requiredScopes),
	)

	return true
}

func abortOnHookAuthzState(ctx *gin.Context, state hookAuthzFSMState, msg string) {
	switch state {
	case hookAuthzStateUnauthorized:
		ctx.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{luaHookResponseKeyError: msg})
	case hookAuthzStateForbidden:
		ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{luaHookResponseKeyError: msg})
	default:
		ctx.AbortWithStatus(http.StatusInternalServerError)
	}
}

// resolveRequiredScopes looks up the required scopes for a hook, trying both with and without a leading slash.
func resolveRequiredScopes(location, method string, cfg config.File, logger *slog.Logger, guid string, ctx *gin.Context) []string {
	requiredScopes := GetHookScopes(location, method)

	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, fmt.Sprintf("Required scopes for hook %s %s: %v", location, method, requiredScopes),
	)

	if len(requiredScopes) == 0 && !strings.HasPrefix(location, "/") {
		locationWithSlash := "/" + location

		requiredScopes = GetHookScopes(locationWithSlash, method)

		util.DebugModuleWithCfg(
			ctx.Request.Context(),
			cfg,
			logger,
			definitions.DbgLua,
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, fmt.Sprintf("Trying with leading slash: %s, required scopes: %v", locationWithSlash, requiredScopes),
		)
	}

	return requiredScopes
}

// resolveHookPublic looks up the explicit public marker for a hook, trying both with and without a leading slash.
func resolveHookPublic(location, method string, cfg config.File, logger *slog.Logger, guid string, ctx *gin.Context) bool {
	publicHook := IsHookPublic(location, method)

	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, fmt.Sprintf("Public marker for hook %s %s: %t", location, method, publicHook),
	)

	if !publicHook && !strings.HasPrefix(location, "/") {
		locationWithSlash := "/" + location

		publicHook = IsHookPublic(locationWithSlash, method)

		util.DebugModuleWithCfg(
			ctx.Request.Context(),
			cfg,
			logger,
			definitions.DbgLua,
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, fmt.Sprintf("Trying public marker with leading slash: %s, public: %t", locationWithSlash, publicHook),
		)
	}

	return publicHook
}

// PreCompileLuaHooks pre-compiles Lua hook scripts defined in the configuration and assigns them to specified locations and methods.
// It also stores the scopes associated with each hook for access control.
// Returns an error if the compilation or setup fails.
func PreCompileLuaHooks(cfg config.File) error {
	modules, err := luaseal.CaptureConfigured(cfg)
	if err != nil {
		return err
	}

	return PreCompileLuaHooksWithModules(cfg, modules)
}

// PreCompileLuaHooksWithModules publishes hooks only after every script shares one boot-owned module snapshot.
func PreCompileLuaHooksWithModules(cfg config.File, modules *luaseal.Modules) error {
	if modules == nil {
		return fmt.Errorf("lua hook module snapshot is nil")
	}

	tr := monittrace.New("nauthilus/hooks")
	ctx, sp := tr.Start(svcctx.Get(), "hooks.precompile_all",
		attribute.Int("configured", func() int {
			if cfg != nil && cfg.HaveLuaHooks() {
				return len(cfg.GetLua().Hooks)
			}

			return 0
		}()),
	)
	_ = ctx

	defer sp.End()

	nextLocation := NewCustomLocation()
	nextScopes := make(map[string][]string)
	nextPublicAllowed := make(map[string]bool)
	nextAliases := make(map[string]string)

	if cfg != nil && cfg.HaveLuaHooks() {
		for index := range cfg.GetLua().Hooks {
			hook := cfg.GetLua().Hooks[index]

			script, err := NewLuaHookWithModules(cfg, hook.ScriptPath, modules)
			if err != nil {
				sp.RecordError(err)

				return err
			}

			nextLocation.SetScript(hook.Location, hook.Method, script)

			hookKey := getHookKey(hook.Location, hook.Method)

			nextScopes[hookKey] = hook.GetScopes()
			nextPublicAllowed[hookKey] = hook.IsPublic()

			if aliasLocation := strings.TrimSpace(hook.GetAliasLocation()); aliasLocation != "" {
				nextAliases[getHookAliasKey(aliasLocation, hook.Method)] = hook.Location
			}
		}
	}

	mu.Lock()
	customLocation = nextLocation
	hookScopes = nextScopes
	hookPublicAllowed = nextPublicAllowed
	hookAliasLocations = nextAliases
	mu.Unlock()

	return nil
}

// runCompiledLuaCommon executes one captured Lua prototype within a controlled Lua state context.
// It applies the specified dynamic loader to register custom modules or functions, enforces a timeout for execution, and configures logging.
// Returns an error if the captured prototype or execution dependencies are unavailable.
func runCompiledLuaCommon(
	ctx context.Context,
	cfg config.File,
	logger *slog.Logger,
	redis rediscli.Client,
	tolerance tolerate.Tolerate,
	hook string,
	compiledScript *lua.FunctionProto,
	modules *luaseal.Modules,
	i18nRuntime *lualib.I18NRuntime,
) (err error) {
	if ctx == nil || cfg == nil || compiledScript == nil {
		return fmt.Errorf("compiled Lua init dependencies are incomplete")
	}

	tr := monittrace.New("nauthilus/hooks")
	cctx, csp := tr.Start(ctx, "hooks.execute_common",
		attribute.String("hook", hook),
	)

	_ = cctx

	defer func() {
		if r := recover(); r != nil {
			// do not record panic as error here; existing code handles replaceVM; but we still mark error
			// leave as attribute to avoid double logging
			csp.SetAttributes(attribute.String("panic", "true"))
		}

		csp.End()
	}()

	luaCtx, luaCancel := context.WithTimeout(ctx, cfg.GetServer().GetTimeouts().GetLuaScript())
	defer luaCancel()

	lease, acqErr := acquireHookLease(luaCtx, cfg)
	if acqErr != nil {
		return acqErr
	}

	L := lease.State()
	defer lease.ReleaseRecoveringOnError(&err)

	L.SetContext(luaCtx)

	if err = luaseal.Prepare(L, modules); err != nil {
		return err
	}

	bindCommonLuaModules(luaCtx, cfg, logger, redis, tolerance, L, i18nRuntime)

	requestTable, cr := prepareCommonLuaRequest(L, cfg)
	defer lualib.PutCommonRequest(cr)

	_, err = executeAndHandleError(logger, compiledScript, modules, L, hook, requestTable)
	if err != nil {
		csp.RecordError(err)

		return err
	}

	return nil
}

// acquireHookLease obtains one VM lease from the shared hook pool.
func acquireHookLease(ctx context.Context, cfg config.File) (*vmpool.Lease, error) {
	pool := vmpool.GetManager().GetOrCreate("hook:default", vmpool.PoolOptions{
		MaxVMs: cfg.GetLuaHookVMPoolSize(),
		Config: cfg,
	})

	return pool.AcquireLease(ctx)
}

func bindCommonLuaModules(
	luaCtx context.Context,
	cfg config.File,
	logger *slog.Logger,
	redis rediscli.Client,
	tolerance tolerate.Tolerate,
	L *lua.LState,
	i18nRuntime *lualib.I18NRuntime,
) {
	// Prepare per-request environment so that request-local globals and module bindings are visible
	luapool.PrepareRequestEnv(L)

	modManager := luamod.NewModuleManager(luaCtx, cfg, logger, redis)

	if i18nRuntime == nil {
		i18nRuntime = lualib.DefaultI18NRuntime().NewCatalogSession()
	}

	modManager.BindRequestModules(luaCtx, L, luamod.RequestModules{
		Context:  lualib.NewContext(),
		Tolerate: tolerance,
		LDAP:     backend.LoaderModLDAP(luaCtx, cfg),
	})
	modManager.BindI18NRuntime(L, i18nRuntime, lualib.I18NModeStartup)
}

func prepareCommonLuaRequest(L *lua.LState, cfg config.File) (*lua.LTable, *lualib.CommonRequest) {
	requestTable := lualib.NewRequestTable(L)
	cr := lualib.GetCommonRequest()

	cr.RedisPrefix = cfg.GetServer().GetRedis().GetPrefix()
	cr.SetupRequest(L, cfg, requestTable)

	return requestTable, cr
}

// runLuaCustomWrapper executes a precompiled Lua script and returns its result or any occurring error.
// It retrieves the script based on the HTTP request context and dynamically registers Lua libraries before execution.
func runLuaCustomWrapper(ctx *gin.Context, cfg config.File, logger *slog.Logger, redis rediscli.Client) (result gin.H, err error) {
	tr := monittrace.New("nauthilus/hooks")
	xctx, xsp := tr.Start(ctx.Request.Context(), "hooks.execute_custom",
		attribute.String("path", ResolveRequestHook(ctx)),
		attribute.String("method", ctx.Request.Method),
	)

	requestScope := util.NewHTTPRequestContextScope(xctx, &ctx.Request)

	defer requestScope.Restore()
	defer xsp.End()

	guid := ctx.GetString(definitions.CtxGUIDKey)
	hook := ResolveRequestHook(ctx)

	script := resolveCustomLuaScript(ctx, cfg, logger, guid, hook)
	if script == nil {
		return nil, nil
	}

	luaCtx, luaCancel := context.WithTimeout(ctx, cfg.GetServer().GetTimeouts().GetLuaScript())

	defer luaCancel()

	lease, acqErr := acquireHookLease(luaCtx, cfg)
	if acqErr != nil {
		return nil, acqErr
	}

	L := lease.State()
	defer lease.ReleaseRecoveringOnError(&err)

	L.SetContext(luaCtx)

	prototype, modules := script.prepared()
	if err = luaseal.Prepare(L, modules); err != nil {
		xsp.RecordError(err)

		return nil, err
	}
	bindCustomLuaModules(luaCtx, ctx, cfg, logger, redis, L)

	requestTable, cr, err := prepareCustomLuaRequest(ctx, cfg, L, guid)
	if err != nil {
		xsp.RecordError(err)

		return nil, err
	}

	defer lualib.PutCommonRequest(cr)

	result, err = executeAndHandleError(logger, prototype, modules, L, hook, requestTable)
	if err != nil {
		xsp.RecordError(err)
	}

	logCustomLuaExecutionResult(ctx, cfg, logger, guid, hook, err)

	return result, err
}

func resolveCustomLuaScript(ctx *gin.Context, cfg config.File, logger *slog.Logger, guid string, hook string) *PrecompiledLuaScript {
	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, fmt.Sprintf("Looking for script for hook: %s, method: %s", hook, ctx.Request.Method),
	)

	script := customLocation.GetScript(hook, ctx.Request.Method)
	if script == nil {
		util.DebugModuleWithCfg(
			ctx.Request.Context(),
			cfg,
			logger,
			definitions.DbgLua,
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, fmt.Sprintf("Script not found for hook: %s, method: %s", hook, ctx.Request.Method),
		)
		ctx.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "lua script for location '" + hook + "' not found", "guid": guid})

		return nil
	}

	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, fmt.Sprintf("Script found for hook: %s, method: %s", hook, ctx.Request.Method),
	)

	return script
}

func bindCustomLuaModules(luaCtx context.Context, ctx *gin.Context, cfg config.File, logger *slog.Logger, redis rediscli.Client, L *lua.LState) {
	luapool.PrepareRequestEnv(L)

	modManager := luamod.NewModuleManager(ctx, cfg, logger, redis)

	modManager.BindRequestModules(luaCtx, L, luamod.RequestModules{
		Context:      lualib.NewContext(),
		Tolerate:     tolerate.GetTolerate(),
		HTTPRequest:  ctx.Request,
		HTTPResponse: ctx,
		LDAP:         backend.LoaderModLDAP(luaCtx, cfg),
	})
}

func logCustomLuaExecutionResult(ctx *gin.Context, cfg config.File, logger *slog.Logger, guid string, hook string, err error) {
	if err != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, fmt.Sprintf("Error executing script for hook: %s, method: %s", hook, ctx.Request.Method),
			definitions.LogKeyError, err,
		)

		return
	}

	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		cfg,
		logger,
		definitions.DbgLua,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, fmt.Sprintf("Script executed successfully for hook: %s, method: %s", hook, ctx.Request.Method),
	)
}

// prepareCustomLuaRequest builds the request table of a custom hook. The tenant comes from the entry point (the
// Host-bound engine or the listener default), never from a caller header, because hooks have their own authorization.
func prepareCustomLuaRequest(ctx *gin.Context, cfg config.File, L *lua.LState, guid string) (*lua.LTable, *lualib.CommonRequest, error) {
	tenant, ok := tenancy.ResolveOwn(ctx, cfg)
	if !ok {
		return nil, nil, tenancy.ErrUnresolvedTenant
	}

	requestTable := lualib.NewRequestTable(L)
	cr := lualib.GetCommonRequest()

	cr.Session = guid
	cr.Tenant = tenant
	cr.ExternalSessionID = externalSessionIDFromRequest(ctx, cfg)
	cr.RedisPrefix = cfg.GetServer().GetRedis().GetPrefix()
	cr.SetupRequest(L, cfg, requestTable)

	return requestTable, cr, nil
}

func externalSessionIDFromRequest(ctx *gin.Context, cfg config.File) string {
	if ctx == nil || cfg == nil {
		return ""
	}

	externalSessionID := strings.TrimSpace(util.URLPartialDecode(ctx.GetHeader(cfg.GetExternalSessionID())))
	if externalSessionID != "" {
		ctx.Set(definitions.CtxExternalSessionKey, externalSessionID)
	}

	return externalSessionID
}

// RunLuaHook executes a precompiled Lua script based on a hook parameter from the gin.Context.
func RunLuaHook(ctx *gin.Context, cfg config.File, logger *slog.Logger, redis rediscli.Client) (gin.H, error) {
	return runLuaCustomWrapper(ctx, cfg, logger, redis)
}

// RunCompiledLuaInitWithI18NRuntime executes one captured startup prototype with a shared i18n session.
func RunCompiledLuaInitWithI18NRuntime(
	ctx context.Context,
	cfg config.File,
	logger *slog.Logger,
	redis rediscli.Client,
	tolerance tolerate.Tolerate,
	hook string,
	compiledScript *lua.FunctionProto,
	modules *luaseal.Modules,
	i18nRuntime *lualib.I18NRuntime,
) error {
	return runCompiledLuaCommon(ctx, cfg, logger, redis, tolerance, hook, compiledScript, modules, i18nRuntime)
}

// executeAndHandleError executes a Lua script, invoking a predefined hook and processing its results or errors.
// Parameters:
//   - compiledScript: Precompiled Lua script to execute.
//   - L: Lua state.
//   - hook: Identifier for the script's hook.
//   - requestTable: Lua table for the request object.
//
// Returns a Gin-compatible result or an error encountered during execution.
func executeAndHandleError(logger *slog.Logger, compiledScript *lua.FunctionProto, modules *luaseal.Modules, L *lua.LState, hook string, requestTable *lua.LTable) (result gin.H, err error) {
	if compiledScript == nil || modules == nil {
		err = fmt.Errorf("prepared Lua hook program is incomplete")
		processError(logger, err, hook)

		return nil, err
	}

	if err = luaseal.Install(L, modules); err != nil {
		processError(logger, err, hook)

		return nil, err
	}

	if err = lualib.DoCompiledFile(L, compiledScript); err != nil {
		processError(logger, err, hook)

		return nil, err
	}

	runHookFn := resolveRunHookFunction(L)
	if runHookFn.Type() != lua.LTFunction {
		// Provide a clear error instead of attempting to call a non-function (which results in "attempt to call a non-function object").
		return nil, fmt.Errorf("entry function '%s' is not defined as a function in the loaded script (hook: %s)", definitions.LuaFnRunHook, hook)
	}

	if err = L.CallByParam(lua.P{
		Fn:      runHookFn,
		NRet:    1,
		Protect: true,
	}, requestTable); err != nil {
		processError(logger, err, hook)

		return nil, err
	}

	return luaHookResult(L, hook)
}

// resolveRunHookFunction resolves the hook entry function from request env or globals.
func resolveRunHookFunction(L *lua.LState) lua.LValue {
	if v := L.GetGlobal("__NAUTH_REQ_ENV"); v != nil && v.Type() == lua.LTTable {
		if fn := L.GetField(v, definitions.LuaFnRunHook); fn != nil {
			return fn
		}
	}

	return L.GetGlobal(definitions.LuaFnRunHook)
}

// luaHookResult converts the Lua hook return value into a Gin result map.
func luaHookResult(L *lua.LState, hook string) (gin.H, error) {
	if L.GetTop() != 1 {
		return nil, nil
	}

	lv := L.Get(-1)
	if lv == lua.LNil {
		return nil, nil
	}

	switch value := convert.LuaValueToGo(lv).(type) {
	case map[any]any:
		return luaHookMapResult(value, hook)
	case []any:
		return luaHookArrayResult(value, hook)
	default:
		return nil, nil
	}
}

// luaHookMapResult converts map-like Lua hook output to gin.H.
func luaHookMapResult(value map[any]any, hook string) (gin.H, error) {
	result := convert.ToGinH(value)
	if result != nil {
		return result, nil
	}

	return gin.H{}, fmt.Errorf("custom location '%s' returned invalid result", hook)
}

// luaHookArrayResult validates array-like Lua hook output.
func luaHookArrayResult(value []any, hook string) (gin.H, error) {
	if len(value) == 0 {
		return nil, nil
	}

	return gin.H{}, fmt.Errorf("custom location '%s' returned invalid result, expected a map", hook)
}

// processError logs an error with the associated script hook for debugging or monitoring purposes.
func processError(logger *slog.Logger, err error, hook string) {
	// Include Lua stacktrace when available to simplify debugging
	if ae, ok := errors.AsType[*lua.ApiError](err); ok && ae != nil {
		level.Error(logger).Log(
			"script", hook,
			definitions.LogKeyMsg, "Error executing script",
			definitions.LogKeyError, ae.Error(),
			"stacktrace", ae.StackTrace,
		)

		return
	}

	level.Error(logger).Log(
		"script", hook,
		definitions.LogKeyMsg, "Error executing script",
		definitions.LogKeyError, err,
	)
}
