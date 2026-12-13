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

package idp

import (
	"bytes"
	stderrors "errors"
	"maps"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	corelang "github.com/croessner/nauthilus/v4/server/core/language"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/frontend"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/idp/mfastate"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/middleware/csrf"
	"github.com/croessner/nauthilus/v4/server/middleware/i18n"
	"github.com/croessner/nauthilus/v4/server/middleware/limit"
	mdlua "github.com/croessner/nauthilus/v4/server/middleware/lua"
	"github.com/croessner/nauthilus/v4/server/middleware/securityheaders"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

const canonicalAuthenticatedViewContextKey = "canonical_authenticated_view"

const (
	webAuthnDeviceNameMaxRunes    = 64
	canonicalLoginErrorContextKey = "canonical_login_error"
	notLoggedInMessage            = "Not logged in"
)

// FrontendHandler handles general IDP frontend pages like login and consent.
type FrontendHandler struct {
	deps                                  *deps.Deps
	canonicalRuntime                      *cookie.CanonicalRuntime
	canonicalPasswordAuthenticator        canonicalPasswordAuthenticator
	canonicalPasskeyIdentityLookup        canonicalPasskeyIdentityLookup
	passwordlessStartLimiter              *limit.IPRateLimiter
	passwordlessCeremonyLimiter           *limit.IPRateLimiter
	canonicalOIDCDeviceLoginContinuer     canonicalOIDCDeviceLoginContinuer
	deviceStore                           idp.DeviceCodeStore
	canonicalEnrollmentResolver           canonicalEnrollmentResolver
	canonicalMFAAvailabilityResolver      canonicalMFAAvailabilityResolver
	canonicalTOTPVerifier                 canonicalTOTPVerifier
	canonicalRecoveryVerifier             canonicalRecoveryVerifier
	canonicalWebAuthnBegin                canonicalWebAuthnBegin
	canonicalWebAuthnFinish               canonicalWebAuthnFinish
	canonicalAuthEventEmitter             canonicalAuthEventEmitter
	canonicalTOTPEnrollmentStarter        canonicalTOTPEnrollmentStarter
	canonicalTOTPEnrollmentFinisher       canonicalTOTPEnrollmentFinisher
	canonicalRecoveryEnrollmentGenerator  canonicalRecoveryEnrollmentGenerator
	canonicalRecoveryEnrollmentSaver      canonicalRecoveryEnrollmentSaver
	canonicalWebAuthnEnrollmentBegin      canonicalWebAuthnEnrollmentBegin
	canonicalWebAuthnEnrollmentFinish     canonicalWebAuthnEnrollmentFinish
	canonicalSelfServiceRename            canonicalSelfServiceRename
	canonicalSelfServiceBackendResolver   canonicalSelfServiceBackendResolver
	canonicalSelfServiceTOTPDeleter       canonicalSelfServiceTOTPDeleter
	canonicalSelfServiceRecoveryGenerator canonicalSelfServiceRecoveryGenerator
	canonicalWebAuthnCredentialDelete     func(*core.AuthState, *mfa.PersistentCredential) error
	canonicalWebAuthnCredentialUpdate     func(*core.AuthState, *mfa.PersistentCredential, *mfa.PersistentCredential) error
	webAuthnRelyingPartyResolver          func(*gin.Context) mfa.RelyingPartyScope
	tracer                                monittrace.Tracer
}

// NewCanonicalFrontendHandler binds the sole canonical runtime explicitly.
func NewCanonicalFrontendHandler(d *deps.Deps, runtime *cookie.CanonicalRuntime) (*FrontendHandler, error) {
	if d == nil || d.Cfg == nil || d.Env == nil || runtime == nil {
		return nil, stderrors.New("canonical frontend: missing required dependency")
	}

	handler := NewFrontendHandler(d)
	handler.canonicalRuntime = runtime

	return handler, nil
}

type canonicalEnrollmentResolver func(
	*gin.Context,
	*cookie.CanonicalSession,
	*flowdomain.State,
	cookie.SessionIdentity,
	[]string,
) ([]string, error)

type mfaAvailability struct {
	count             int
	haveTOTP          bool
	haveWebAuthn      bool
	haveRecoveryCodes bool
	// webAuthnUserVerification marks a security-key option that must verify the user, because only the
	// passwordless level satisfies the step-up; the verified proof then counts as passwordless.
	webAuthnUserVerification bool
}

// webAuthnProofMethod names the assurance method a verified security key earns for this availability.
func (a mfaAvailability) webAuthnProofMethod() string {
	if a.webAuthnUserVerification {
		return definitions.MFAMethodPasswordless
	}

	return definitions.MFAMethodWebAuthn
}

// canonicalPendingAvailability rebuilds the registered-factor view of a pending identity from a method list. Both
// security-key methods stand for a registered WebAuthn credential.
func canonicalPendingAvailability(methods []string) mfaAvailability {
	return mfaAvailability{
		haveTOTP: slices.Contains(methods, definitions.MFAMethodTOTP),
		haveWebAuthn: slices.Contains(methods, definitions.MFAMethodWebAuthn) ||
			slices.Contains(methods, definitions.MFAMethodPasswordless),
		haveRecoveryCodes: slices.Contains(methods, definitions.MFAMethodRecoveryCodes),
	}
}

// NewFrontendHandler creates a new FrontendHandler.
func NewFrontendHandler(d *deps.Deps) *FrontendHandler {
	prefix := config.IdentityKeyPrefix(d.Cfg)

	return &FrontendHandler{
		deps:        d,
		deviceStore: idp.NewRedisDeviceCodeStoreWithConfig(d.Redis, prefix, d.Cfg),
		passwordlessStartLimiter: newCappedIPRateLimiter(
			d, passwordlessStartRatePerSecond, passwordlessStartBurst,
		),
		passwordlessCeremonyLimiter: newCappedIPRateLimiter(
			d, passwordlessStartRatePerSecond, passwordlessFailureLimit,
		),
		tracer: monittrace.New("nauthilus/idp/frontend"),
	}
}

// getMFASelectPath returns the MFA selection page in the language of the request route.
func (h *FrontendHandler) getMFASelectPath(ctx *gin.Context) string {
	return localizedPath(ctx, frontendMFASelectPath)
}

// canonicalLoginFlowURL returns the localized login page of one flow.
func canonicalLoginFlowURL(ctx *gin.Context, flowID string) string {
	return flowdomain.AppendTicket(localizedPath(ctx, frontendLoginPath), flowID)
}

// localizedPath appends the language tag of the request route to a browser route that has localized handler
// variants, such as the login and MFA self-service routes. The i18n middleware answers unsupported tags with 404
// before the route handler that calls this runs, so the appended tag is always a supported base language.
func localizedPath(ctx *gin.Context, path string) string {
	lang := ctx.Param(languageTagParam)
	if lang == "" {
		return path
	}

	return path + "/" + lang
}

// unlocalizedMFARootPath removes the active language suffix from localized MFA
// self-service request paths before route-sensitive comparisons.
func unlocalizedMFARootPath(ctx *gin.Context, path string) string {
	lang := ctx.Param(languageTagParam)
	if lang == "" {
		return path
	}

	return strings.TrimSuffix(path, "/"+lang)
}

func (h *FrontendHandler) appendQueryString(path string, query string) string {
	if query == "" {
		return path
	}

	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}

	return path + separator + query
}

// canonicalIDPFlow resolves and validates exactly one typed flow selected by the canonical request ticket.
func (h *FrontendHandler) canonicalIDPFlow(ctx *gin.Context) (*flowdomain.State, bool) {
	state, valid := h.canonicalLoginFlow(ctx)
	if !valid || canonicalInternalFlow(state) {
		return nil, false
	}

	return state, true
}

// canonicalLoginFlow resolves and validates one external or internal typed browser-login flow.
func (h *FrontendHandler) canonicalLoginFlow(ctx *gin.Context) (*flowdomain.State, bool) {
	state, err := h.canonicalLoginFlowState(ctx)

	return state, err == nil
}

// canonicalLoginFlowState resolves one typed browser-login flow and says why it is unusable: a missing session or a
// flow of no valid login kind is a binding mismatch; ticket and store errors are returned as they are. An invalid
// flow is returned with its error.
func (h *FrontendHandler) canonicalLoginFlowState(ctx *gin.Context) (*flowdomain.State, error) {
	ticket, err := flowdomain.TicketFromRequest(ctx.Request)
	if err != nil {
		return nil, err
	}

	session := cookie.GetCanonicalSession(ctx)
	if session == nil {
		return nil, sessionstate.ErrBindingMismatch
	}

	state, err := flowdomain.NewLoginAggregate(session.Stores, session.Handle, 0).
		Load(ctx.Request.Context(), string(ticket))
	if err != nil {
		return nil, err
	}

	if !validCanonicalBrowserLoginFlow(state) {
		return state, sessionstate.ErrBindingMismatch
	}

	return state, nil
}

// validCanonicalBrowserLoginFlow reports whether state is a protocol login flow or the portal's own login flow.
func validCanonicalBrowserLoginFlow(state *flowdomain.State) bool {
	if state.Protocol == flowdomain.FlowProtocolInternal {
		return validCanonicalSelfServiceLoginFlow(state)
	}

	return validCanonicalLoginFlow(state)
}

// isValidIDPFlow reports whether the request resolves to one valid canonical protocol flow.
func (h *FrontendHandler) isValidIDPFlow(ctx *gin.Context) bool {
	_, valid := h.canonicalIDPFlow(ctx)

	return valid
}

func validCanonicalOIDCLoginFlow(state *flowdomain.State) bool {
	if state == nil || state.Protocol != flowdomain.FlowProtocolOIDC || state.Metadata == nil {
		return false
	}

	switch state.Type {
	case flowdomain.FlowTypeOIDCAuthorization:
		return state.Metadata[flowdomain.FlowMetadataClientID] != "" &&
			state.Metadata[flowdomain.FlowMetadataRedirectURI] != "" &&
			state.Metadata[flowdomain.FlowMetadataResponseType] != ""
	case flowdomain.FlowTypeOIDCDeviceCode:
		return state.Metadata[flowdomain.FlowMetadataClientID] != "" &&
			state.Metadata[flowdomain.FlowMetadataDeviceCode] != ""
	default:
		return false
	}
}

func validCanonicalSAMLLoginFlow(state *flowdomain.State) bool {
	return state != nil && state.Type == flowdomain.FlowTypeSAML &&
		state.Protocol == flowdomain.FlowProtocolSAML &&
		state.Metadata[flowdomain.FlowMetadataSAMLEntityID] != "" &&
		state.Metadata[flowdomain.FlowMetadataOriginalURL] != ""
}

// errorPageTitle titles the frontend error pages.
const errorPageTitle = "Error"

// frontendErrorPage describes one browser-safe frontend error response.
type frontendErrorPage struct {
	code    string
	title   string
	message string
	// actionURL and actionLabel offer one local link that leads out of the error, such as a fresh login.
	actionURL   string
	actionLabel string
	status      int
}

// renderFrontendError renders a localized browser error with a JSON fallback.
func (h *FrontendHandler) renderFrontendError(ctx *gin.Context, page frontendErrorPage) {
	if h.deps == nil || h.deps.Cfg == nil {
		ctx.AbortWithStatusJSON(page.status, gin.H{
			frontChannelLogoutTaskStatusError: page.code,
			"message":                         page.message,
		})

		return
	}

	data := h.basePageData(ctx)
	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, errorPageTitle)
	data["ErrorTitle"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, page.title)
	data["ErrorMessage"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, page.message)

	if page.actionURL != "" {
		data["ErrorActionURL"] = page.actionURL
		data["ErrorActionLabel"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, page.actionLabel)
	}

	ctx.HTML(page.status, "idp_error.html", data)
}

// renderNoFlowError renders an error page when /login has no valid IDP flow.
func (h *FrontendHandler) renderNoFlowError(ctx *gin.Context) {
	h.renderFrontendError(ctx, frontendErrorPage{
		code:    "invalid_request",
		title:   "Invalid Request",
		message: "This login page can only be accessed through a valid OIDC or SAML2 authentication flow. Please use your application to initiate the login process.",
		status:  http.StatusBadRequest,
	})
}

// renderForeignFactorSelfServiceError explains that the portal manages only the factors of the account that proved them.
func (h *FrontendHandler) renderForeignFactorSelfServiceError(ctx *gin.Context) {
	h.renderFrontendError(ctx, frontendErrorPage{
		code:    "self_service_foreign_account",
		title:   selfServiceForeignAccountTitle,
		message: selfServiceForeignAccountMessage,
		status:  http.StatusForbidden,
	})
}

// Register adds frontend routes using only the canonical browser-session boundary. The caller installs
// NavigationMiddleware on the router group of all IDP routes, so page navigations never get a bare error answer.
func (h *FrontendHandler) Register(router gin.IRouter) {
	// The well-known document is registered before the frontend middlewares, so it stays a plain JSON response.
	registerWebAuthnRelatedOrigins(router, &h.deps.Cfg.GetIDP().WebAuthn)
	registerFrontendStaticAssets(router, h.deps.RouteArtifacts)
	registerIDPContextMiddleware(router)

	middlewares := h.newFrontendRouteMiddlewares()
	router.GET("/", middlewares.security, h.redirectSiteRootProbe, middlewares.selfServiceEntry, h.openSelfService)
	h.registerLoginRoutes(router, middlewares)
	h.registerAuthRoutes(router, middlewares)
	h.registerLoggedOutRoutes(router, middlewares)
}

// frontendRouteMiddlewares holds the shared middlewares of the frontend routes. The canonical session middlewares
// differ only in what a browser whose session is gone gets: a login step the expiry page, an entry a restart at the
// portal login.
type frontendRouteMiddlewares struct {
	security         gin.HandlerFunc
	csrf             gin.HandlerFunc
	canonicalStep    gin.HandlerFunc
	canonicalEntry   gin.HandlerFunc
	selfServiceEntry gin.HandlerFunc
	i18n             gin.HandlerFunc
}

// registerFrontendStaticAssets registers frontend CSS, JavaScript, image, and font assets.
func registerFrontendStaticAssets(router gin.IRouter, artifacts *core.RouteArtifacts) {
	if router == nil || artifacts == nil {
		return
	}

	assets := make(map[string][]byte)
	for _, asset := range artifacts.FrontendAssets() {
		assets[asset.RelativePath] = asset.Content
	}

	for _, directory := range [...]string{"css", "js", "img", "fonts"} {
		handler := sealedFrontendTreeHandler(directory, assets)
		router.GET("/static/"+directory+"/*assetPath", handler)
		router.HEAD("/static/"+directory+"/*assetPath", handler)
	}

	if favicon, found := assets["img/favicon.ico"]; found {
		handler := sealedFrontendAssetHandler(core.FrontendAsset{
			RelativePath: "img/favicon.ico", Content: favicon,
		})
		router.GET("/favicon.ico", handler)
		router.HEAD("/favicon.ico", handler)
	}
}

// sealedFrontendTreeHandler resolves a wildcard request only against captured membership.
func sealedFrontendTreeHandler(directory string, assets map[string][]byte) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		relative := directory + "/" + strings.TrimPrefix(path.Clean("/"+ctx.Param("assetPath")), "/")

		content, found := assets[relative]
		if !found {
			ctx.Status(http.StatusNotFound)

			return
		}

		http.ServeContent(ctx.Writer, ctx.Request, path.Base(relative), time.Time{}, bytes.NewReader(content))
	}
}

// sealedFrontendAssetHandler serves one immutable captured byte stream for GET and HEAD.
func sealedFrontendAssetHandler(asset core.FrontendAsset) gin.HandlerFunc {
	content := bytes.Clone(asset.Content)
	name := path.Base(asset.RelativePath)

	return func(ctx *gin.Context) {
		http.ServeContent(ctx.Writer, ctx.Request, name, time.Time{}, bytes.NewReader(content))
	}
}

// idpRequestContextKey marks a request whose IDP context is set up.
const idpRequestContextKey = "idp_request_context"

// registerIDPContextMiddleware annotates IDP requests with the IDP service and a Lua data exchange context. The
// frontend, OIDC and SAML registrars each install it on the shared engine, so it sets the context up once per request.
func registerIDPContextMiddleware(router gin.IRouter) {
	router.Use(idpRequestContextMiddleware())
}

// idpRequestContextMiddleware marks the current request as an IDP request with its own Lua context, unless an earlier
// installation on the same route already did.
func idpRequestContextMiddleware() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		if _, set := ctx.Get(idpRequestContextKey); !set {
			ctx.Set(idpRequestContextKey, true)
			ctx.Set(definitions.CtxServiceKey, definitions.ServIDP)
			mdlua.SetContext(ctx)
		}

		ctx.Next()
	}
}

// newFrontendRouteMiddlewares builds the shared middleware chain for frontend pages.
func (h *FrontendHandler) newFrontendRouteMiddlewares() frontendRouteMiddlewares {
	csrfMiddleware := csrf.NewHandler(csrf.WithBaseCookie(http.Cookie{
		MaxAge: csrf.MaxAge, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: !h.deps.Env.GetDevMode(), Path: "/",
	})).Middleware()

	return frontendRouteMiddlewares{
		security: securityheaders.New(securityheaders.MiddlewareConfig{Config: h.deps.Cfg}).Handler(),
		csrf:     csrfMiddleware,
		canonicalStep: cookie.CanonicalMiddlewareWithRejection(
			h.canonicalRuntime, cookie.CanonicalContinuation, h.abortLostLoginStep,
		),
		canonicalEntry: cookie.CanonicalMiddlewareWithRejection(
			h.canonicalRuntime, cookie.CanonicalContinuation, h.abortLostEntry,
		),
		selfServiceEntry: cookie.CanonicalMiddlewareWithRejection(
			h.canonicalRuntime, cookie.CanonicalSelfServiceEntry, h.abortLostEntry,
		),
		i18n: i18n.WithLanguageCookieSecurity(
			h.deps.Cfg, h.deps.Logger, h.deps.LangManager, !h.deps.Env.GetDevMode(),
		),
	}
}

// frontendStepRouteHandlers builds the canonical browser-session chain of a login step: a step whose session is gone
// gets the expiry page.
func frontendStepRouteHandlers(middlewares frontendRouteMiddlewares, handler gin.HandlerFunc) []gin.HandlerFunc {
	return []gin.HandlerFunc{middlewares.security, middlewares.canonicalStep, middlewares.csrf, middlewares.i18n, handler}
}

// frontendEntryRouteHandlers builds the canonical browser-session chain of a page a browser may open directly, the
// login page or a protected portal page: one whose session is gone starts over at the portal login.
func frontendEntryRouteHandlers(middlewares frontendRouteMiddlewares, handler gin.HandlerFunc) []gin.HandlerFunc {
	return []gin.HandlerFunc{middlewares.security, middlewares.canonicalEntry, middlewares.csrf, middlewares.i18n, handler}
}

// frontendSelfServiceEntryRouteHandlers builds the bounded fresh-session chain for the MFA portal home.
func frontendSelfServiceEntryRouteHandlers(
	middlewares frontendRouteMiddlewares,
	auth gin.HandlerFunc,
) []gin.HandlerFunc {
	return []gin.HandlerFunc{
		middlewares.security,
		middlewares.selfServiceEntry,
		middlewares.csrf,
		middlewares.i18n,
		auth,
	}
}

// frontendCookieFreeRouteHandlers builds a chain that does not write the secure session cookie.
func frontendCookieFreeRouteHandlers(middlewares frontendRouteMiddlewares, handler gin.HandlerFunc) []gin.HandlerFunc {
	return []gin.HandlerFunc{middlewares.security, middlewares.csrf, middlewares.i18n, handler}
}

// registerLoginRoutes registers the login page as an entry and the steps of a login: the password and passwordless
// submissions, the MFA challenges and the recovery-code login.
func (h *FrontendHandler) registerLoginRoutes(router gin.IRouter, middlewares frontendRouteMiddlewares) {
	router.GET(frontendLoginPath, frontendEntryRouteHandlers(middlewares, h.Login)...)
	router.GET("/login/:languageTag", frontendEntryRouteHandlers(middlewares, h.Login)...)

	step := frontendStepRouteHandlers

	router.POST(frontendLoginPath, step(middlewares, h.PostLogin)...)
	router.POST("/login/:languageTag", step(middlewares, h.PostLogin)...)
	router.POST(frontendPasswordlessLoginPath, step(middlewares, h.PostLoginPasswordless)...)
	router.POST(frontendPasswordlessLoginPath+"/:languageTag", step(middlewares, h.PostLoginPasswordless)...)
	router.POST(frontendPasswordlessCancelPath, step(middlewares, h.PostLoginPasswordlessCancel)...)
	router.POST(
		frontendPasswordlessCancelPath+"/:languageTag", step(middlewares, h.PostLoginPasswordlessCancel)...,
	)
	router.GET("/login/totp", step(middlewares, h.LoginTOTP)...)
	router.GET("/login/totp/:languageTag", step(middlewares, h.LoginTOTP)...)
	router.POST("/login/totp", step(middlewares, h.PostLoginTOTP)...)
	router.POST("/login/totp/:languageTag", step(middlewares, h.PostLoginTOTP)...)
	router.GET("/login/webauthn", step(middlewares, h.LoginWebAuthn)...)
	router.GET("/login/webauthn/:languageTag", step(middlewares, h.LoginWebAuthn)...)
	router.GET("/login/webauthn/begin", step(middlewares, h.LoginWebAuthnBegin)...)
	router.GET("/login/webauthn/begin/:languageTag", step(middlewares, h.LoginWebAuthnBegin)...)
	router.POST("/login/webauthn/finish", step(middlewares, h.PostLoginWebAuthnFinish)...)
	router.POST("/login/webauthn/finish/:languageTag", step(middlewares, h.PostLoginWebAuthnFinish)...)
	router.GET("/login/mfa", step(middlewares, h.LoginMFASelect)...)
	router.GET("/login/mfa/:languageTag", step(middlewares, h.LoginMFASelect)...)
	router.GET("/login/recovery", step(middlewares, h.LoginRecovery)...)
	router.GET("/login/recovery/:languageTag", step(middlewares, h.LoginRecovery)...)
	router.POST("/login/recovery", step(middlewares, h.PostLoginRecovery)...)
	router.POST("/login/recovery/:languageTag", step(middlewares, h.PostLoginRecovery)...)
}

// registerAuthRoutes registers protected MFA self-service routes: the portal home and its management pages are
// entries, the continuation routes are steps of one login.
func (h *FrontendHandler) registerAuthRoutes(router gin.IRouter, middlewares frontendRouteMiddlewares) {
	homeGroup := router.Group(
		definitions.MFARoot,
		frontendSelfServiceEntryRouteHandlers(middlewares, h.CanonicalSelfServiceLoginMiddleware())...,
	)
	h.registerAuthHomeRoutes(homeGroup)

	pageGroup := router.Group(definitions.MFARoot, frontendEntryRouteHandlers(middlewares, h.CanonicalAuthMiddleware())...)

	h.registerAuthTOTPRoutes(pageGroup)
	h.registerAuthWebAuthnRoutes(pageGroup)
	h.registerAuthRecoveryRoutes(pageGroup)

	stepGroup := router.Group(
		definitions.MFARoot, frontendStepRouteHandlers(middlewares, h.canonicalAuthMiddleware(h.abortLostLoginStep))...,
	)

	h.registerAuthContinuationRoutes(stepGroup)
}

// registerAuthHomeRoutes registers the protected MFA home route.
func (h *FrontendHandler) registerAuthHomeRoutes(router gin.IRouter) {
	router.GET("/register/home", h.TwoFAHome)
	router.GET("/register/home/:languageTag", h.TwoFAHome)
}

// registerAuthTOTPRoutes registers protected TOTP management routes.
func (h *FrontendHandler) registerAuthTOTPRoutes(router gin.IRouter) {
	router.GET("/totp/register", h.RegisterTOTP)
	router.GET("/totp/register/:languageTag", h.RegisterTOTP)
	router.POST("/totp/register", h.PostRegisterTOTP)
	router.POST("/totp/register/:languageTag", h.PostRegisterTOTP)
	router.DELETE("/totp", h.DeleteTOTP)
	router.DELETE("/totp/:languageTag", h.DeleteTOTP)
}

// registerAuthWebAuthnRoutes registers protected WebAuthn management routes.
func (h *FrontendHandler) registerAuthWebAuthnRoutes(router gin.IRouter) {
	router.GET("/webauthn/register", h.RegisterWebAuthn)
	router.GET("/webauthn/register/:languageTag", h.RegisterWebAuthn)
	router.GET("/webauthn/register/begin", h.BeginWebAuthnRegistration)
	router.GET("/webauthn/register/begin/:languageTag", h.BeginWebAuthnRegistration)
	router.POST("/webauthn/register/finish", h.FinishWebAuthnRegistration)
	router.POST("/webauthn/register/finish/:languageTag", h.FinishWebAuthnRegistration)
	router.DELETE("/webauthn", h.DeleteWebAuthn)
	router.DELETE("/webauthn/:languageTag", h.DeleteWebAuthn)
	router.GET("/webauthn/devices", h.WebAuthnDevices)
	router.GET("/webauthn/devices/:languageTag", h.WebAuthnDevices)
	router.DELETE("/webauthn/device/:id", h.DeleteWebAuthnDevice)
	router.DELETE("/webauthn/device/:id/:languageTag", h.DeleteWebAuthnDevice)
	router.POST("/webauthn/device/:id/name", h.UpdateWebAuthnDeviceName)
	router.POST("/webauthn/device/:id/name/:languageTag", h.UpdateWebAuthnDeviceName)
}

// registerAuthRecoveryRoutes registers protected recovery-code management routes.
func (h *FrontendHandler) registerAuthRecoveryRoutes(router gin.IRouter) {
	router.GET("/recovery/register", h.RegisterRecoveryCodes)
	router.GET("/recovery/register/:languageTag", h.RegisterRecoveryCodes)
	router.POST("/recovery/register", h.PostRegisterRecoveryCodes)
	router.POST("/recovery/register/:languageTag", h.PostRegisterRecoveryCodes)
	router.POST("/recovery/register/save", h.SaveRecoveryCodes)
	router.POST("/recovery/register/save/:languageTag", h.SaveRecoveryCodes)
	router.POST("/recovery/generate", h.PostGenerateRecoveryCodes)
	router.POST("/recovery/generate/:languageTag", h.PostGenerateRecoveryCodes)
}

// registerAuthContinuationRoutes registers required-MFA continuation and cancel routes.
func (h *FrontendHandler) registerAuthContinuationRoutes(router gin.IRouter) {
	router.GET("/self-service/continue", h.ContinueMFASelfServiceStepUp)
	router.GET("/self-service/continue/:languageTag", h.ContinueMFASelfServiceStepUp)
	router.GET("/register/continue", h.ContinueRequiredMFARegistration)
	router.GET("/register/continue/:languageTag", h.ContinueRequiredMFARegistration)
	router.GET("/register/cancel", h.CancelRequiredMFARegistration)
	router.GET("/register/cancel/:languageTag", h.CancelRequiredMFARegistration)
}

// registerLoggedOutRoutes registers logout pages without secure session writes.
func (h *FrontendHandler) registerLoggedOutRoutes(router gin.IRouter, middlewares frontendRouteMiddlewares) {
	router.GET("/logged_out", frontendCookieFreeRouteHandlers(middlewares, h.LoggedOut)...)
	router.GET("/logged_out/:languageTag", frontendCookieFreeRouteHandlers(middlewares, h.LoggedOut)...)
}

// CanonicalAuthMiddleware requires one authenticated typed browser session for the protected portal pages. A page
// navigation without one starts the portal login like any entry.
func (h *FrontendHandler) CanonicalAuthMiddleware() gin.HandlerFunc {
	return h.canonicalAuthMiddleware(h.abortLostEntry)
}

// canonicalAuthMiddleware requires one authenticated typed browser session. A script request without one gets a bare
// 401; a page navigation is answered by reject, the answer of its route to a login that is gone.
func (h *FrontendHandler) canonicalAuthMiddleware(reject func(*gin.Context, error)) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		session := cookie.GetCanonicalSession(ctx)

		var (
			identity      cookie.SessionIdentity
			authenticated bool
		)

		if session != nil {
			identity, authenticated = session.Identity()
		}

		if !authenticated {
			if isPageNavigation(ctx.Request) {
				reject(ctx, errCanonicalSessionSignedOut)
			} else {
				ctx.AbortWithStatus(http.StatusUnauthorized)
			}

			return
		}

		if h.refuseForeignFactorSelfService(ctx, session, identity) {
			return
		}

		ctx.Set(canonicalAuthenticatedViewContextKey, true)
		ctx.Next()
	}
}

func (h *FrontendHandler) basePageData(ctx *gin.Context) gin.H {
	data := BasePageData(ctx, h.deps.Cfg, h.deps.LangManager)

	data["DevMode"] = h.deps.Env.GetDevMode()

	data["HXRequest"] = ctx.GetHeader("HX-Request") != ""
	if ticket, err := flowdomain.TicketFromRequest(ctx.Request); err == nil {
		data["FlowTicket"] = string(ticket)
	}

	return data
}

// applyLoginFlowData adds the login form options the flow's OIDC client or SAML service provider enables: remember-me
// and, when the flow allows it, the passwordless login with a security key.
func (h *FrontendHandler) applyLoginFlowData(ctx *gin.Context, data gin.H, flowContext postLoginFlowContext) {
	data["ShowRememberMe"] = h.shouldShowRememberMe(flowContext.oidcCID, flowContext.samlEntityID)
	data["RememberMeLabel"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Remember me")

	if _, allowed := h.passwordlessLoginPolicy(ctx, flowContext); !allowed {
		return
	}

	data["PasswordlessLoginEndpoint"] = localizedPath(ctx, frontendPasswordlessLoginPath)
	data["PasswordlessLoginLabel"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, passwordlessLoginLabel)
	data["PasswordlessLoginDivider"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "or")
}

// BasePageData returns the common data for all IDP frontend pages.
func BasePageData(ctx *gin.Context, cfg config.File, langManager corelang.Manager) gin.H {
	return basePageDataForSession(ctx, cfg, langManager, basePageSessionDataFromContext(ctx))
}

func canonicalBasePageData(
	ctx *gin.Context,
	cfg config.File,
	langManager corelang.Manager,
	identity cookie.SessionIdentity,
	flowType string,
	oidcClientID string,
	samlEntityID string,
) gin.H {
	return basePageDataForSession(ctx, cfg, langManager, basePageSessionData{
		username: identity.Account, flowType: flowType,
		oidcClientID: oidcClientID, samlEntityID: samlEntityID,
	})
}

func basePageDataForSession(
	ctx *gin.Context,
	cfg config.File,
	langManager corelang.Manager,
	sessionData basePageSessionData,
) gin.H {
	languageData := basePageLanguageDataFromContext(ctx, langManager)
	idpClientName := resolveIDPClientName(
		cfg,
		sessionData.flowType,
		sessionData.oidcClientID,
		sessionData.samlEntityID,
	)
	data := gin.H{
		templateDataLanguageTag:         languageData.tag,
		templateDataLanguageCurrentName: languageData.currentName,
		templateDataLanguagePassive: frontend.CreateLanguagePassive(
			ctx,
			languageData.path,
			languageData.availableTags,
			languageData.currentName,
		),
		"Username":                sessionData.username,
		templateDataCSPNonce:      securityheaders.NonceFromContext(ctx),
		templateDataConfirmTitle:  frontend.GetLocalized(ctx, cfg, nil, "Confirmation"),
		templateDataConfirmYes:    frontend.GetLocalized(ctx, cfg, nil, "Yes"),
		templateDataConfirmNo:     frontend.GetLocalized(ctx, cfg, nil, "Cancel"),
		"Logout":                  frontend.GetLocalized(ctx, cfg, nil, "Logout"),
		templateDataIDPClientName: idpClientName,
		templateDataTenant:        cfg.GetIDP().TenantName(),
		"SelfServiceHomeEndpoint": localizedPath(ctx, frontendSelfServiceHomePath),
	}

	setLegalLinksData(ctx, cfg, data)

	return data
}

type basePageSessionData struct {
	username     string
	flowType     string
	oidcClientID string
	samlEntityID string
}

type basePageLanguageData struct {
	availableTags []language.Tag
	tag           string
	currentName   string
	path          string
}

// basePageSessionDataFromContext extracts only the canonical session identity.
func basePageSessionDataFromContext(ctx *gin.Context) basePageSessionData {
	if ctx == nil || !ctx.GetBool(canonicalAuthenticatedViewContextKey) {
		return basePageSessionData{}
	}

	session := cookie.GetCanonicalSession(ctx)
	if session == nil {
		return basePageSessionData{}
	}

	identity, authenticated := session.Identity()
	if !authenticated {
		return basePageSessionData{}
	}

	return basePageSessionData{username: identity.Account}
}

// basePageLanguageDataFromContext resolves language display data for frontend templates.
func basePageLanguageDataFromContext(ctx *gin.Context, langManager corelang.Manager) basePageLanguageData {
	availableTags := languageTagsFromManager(langManager)
	lang := resolveBasePageLanguageTag(ctx)
	tag := language.Make(lang)
	currentName := cases.Title(tag, cases.NoLower).String(display.Self.Name(tag))

	return basePageLanguageData{
		availableTags: availableTags,
		tag:           lang,
		currentName:   currentName,
		path:          stripLanguageTagFromPath(ctx.Request.URL.Path, availableTags),
	}
}

// languageTagsFromManager returns the configured frontend language tags.
func languageTagsFromManager(langManager corelang.Manager) []language.Tag {
	if langManager == nil {
		return []language.Tag{}
	}

	return langManager.GetTags()
}

// resolveBasePageLanguageTag selects the URL, cookie, or default language tag.
func resolveBasePageLanguageTag(ctx *gin.Context) string {
	lang := strings.TrimSpace(ctx.Param(languageTagParam))
	if lang != "" {
		return lang
	}

	if cookieLang, err := ctx.Cookie(definitions.LanguageCookieName); err == nil {
		lang = strings.TrimSpace(cookieLang)
	}

	if lang == "" {
		return frontendDefaultLanguageTag
	}

	return lang
}

// stripLanguageTagFromPath removes a trailing language segment from a template path.
func stripLanguageTagFromPath(path string, languageTags []language.Tag) string {
	parts := strings.Split(path, "/")
	if len(parts) <= 1 {
		return path
	}

	lastPart := parts[len(parts)-1]

	for _, tag := range languageTags {
		base, _ := tag.Base()
		if base.String() == lastPart {
			return strings.Join(parts[:len(parts)-1], "/")
		}
	}

	return path
}

func setLegalLinksData(ctx *gin.Context, cfg config.File, data gin.H) {
	if cfg != nil {
		idpCfg := cfg.GetIDP()
		if idpCfg != nil {
			data["TermsOfServiceURL"] = idpCfg.TermsOfServiceURL
			data["PrivacyPolicyURL"] = idpCfg.PrivacyPolicyURL
			data["PasswordForgottenURL"] = idpCfg.PasswordForgottenURL
		}
	}

	data["LegalNoticeLabel"] = frontend.GetLocalized(ctx, cfg, nil, "Legal notice")
	data["PrivacyPolicyLabel"] = frontend.GetLocalized(ctx, cfg, nil, "Privacy policy")
	data["PasswordForgottenLabel"] = frontend.GetLocalized(ctx, cfg, nil, "Forgot password?")
}

func resolveIDPClientName(cfg config.File, flowType string, oidcClientID string, samlEntityID string) string {
	if flowType == definitions.ProtoOIDC && oidcClientID != "" {
		clients := cfg.GetIDP().OIDC.Clients
		for i := range clients {
			if clients[i].ClientID == oidcClientID {
				return clients[i].Name
			}
		}
	}

	if flowType == definitions.ProtoSAML && samlEntityID != "" {
		for _, sp := range cfg.GetIDP().SAML2.ServiceProviders {
			if sp.EntityID == samlEntityID {
				return sp.Name
			}
		}
	}

	return ""
}

// Login renders the modern login page.
// This endpoint is ONLY for IDP flows (OIDC/SAML2). Direct access without a proper flow is rejected.
// The opaque URL ticket selects server-side flow state bound to the canonical browser session.
func (h *FrontendHandler) Login(ctx *gin.Context) {
	protocolState, err := h.canonicalLoginFlowState(ctx)
	if err != nil {
		if isPageNavigation(ctx.Request) {
			h.abortLostEntry(ctx, err)
		} else {
			h.renderNoFlowError(ctx)
		}

		return
	}

	flowContext := h.readPostLoginFlowContext(ctx, protocolState)
	if protocolState.Protocol == flowdomain.FlowProtocolOIDC {
		if target, err := url.Parse(protocolState.Metadata[flowdomain.FlowMetadataResumeTarget]); err == nil {
			ctx.Set("canonical_login_hint", target.Query().Get("login_hint"))
		}
	}

	if h.resumeCanonicalExistingLoginSession(ctx, cookie.GetCanonicalSession(ctx), protocolState) {
		return
	}

	h.renderLoginPage(ctx, flowContext)
}

// resumeCanonicalExistingLoginSession applies enrollment and assurance policy before typed protocol resume.
func (h *FrontendHandler) resumeCanonicalExistingLoginSession(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	state *flowdomain.State,
) bool {
	if h == nil || ctx == nil || session == nil || state == nil {
		return false
	}

	identity, authenticated := session.Identity()
	if !authenticated {
		return false
	}

	if canonicalSelfServiceLoginFlow(state) {
		return h.resumeCanonicalSelfServiceLogin(ctx, session, state)
	}

	if h.enforceCanonicalResumeMFAPolicy(ctx, session, state, identity) {
		return true
	}

	h.continueCanonicalProtocolAfterLogin(ctx, session, state)

	return true
}

// enforceCanonicalResumeMFAPolicy checks the flow's MFA policy against the existing login session. It
// answers prompt=none with interaction_required, starts required enrollment or an assurance step-up, and
// reports true whenever it handled the request so the protocol must not resume yet.
func (h *FrontendHandler) enforceCanonicalResumeMFAPolicy(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	state *flowdomain.State,
	identity cookie.SessionIdentity,
) bool {
	policy, ok := h.canonicalFlowMFAPolicy(ctx.Request.Context(), state)
	if !ok {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return true
	}

	missing, ok := h.canonicalMissingEnrollment(ctx, session, state, identity, policy.required)
	if !ok {
		return true
	}

	satisfied := canonicalSessionSatisfiesMFAPolicy(session, policy, session.EvaluationTime())
	if canonicalPromptNone(state) && (len(missing) > 0 || !satisfied) {
		newOIDCAuthorizationResponse(h.deps.Cfg).redirectError(
			ctx,
			state.Metadata[flowdomain.FlowMetadataRedirectURI],
			state.Metadata[flowdomain.FlowMetadataState],
			"interaction_required",
		)

		return true
	}

	if len(missing) > 0 {
		if !h.startCanonicalRequiredMFAEnrollment(ctx, session, state, identity, missing) && !ctx.Writer.Written() {
			ctx.AbortWithStatus(http.StatusServiceUnavailable)
		}

		return true
	}

	if !satisfied {
		if !h.startCanonicalMFAAssuranceStepUp(ctx, session, state, identity, policy) && !ctx.Writer.Written() {
			ctx.AbortWithStatus(http.StatusServiceUnavailable)
		}

		return true
	}

	return false
}

// continueCanonicalProtocolAfterLogin hands a policy-satisfied login to the device-code continuation or
// to the typed IdP protocol resume, failing closed when neither writes a response.
func (h *FrontendHandler) continueCanonicalProtocolAfterLogin(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	state *flowdomain.State,
) {
	if state.Type == flowdomain.FlowTypeOIDCDeviceCode {
		if h.canonicalOIDCDeviceLoginContinuer == nil ||
			!h.canonicalOIDCDeviceLoginContinuer(ctx, session, state) && !ctx.Writer.Written() {
			ctx.AbortWithStatus(http.StatusServiceUnavailable)
		}

		return
	}

	if !h.resumeCanonicalIDPFlow(ctx, session, state) {
		h.abortLostLoginStep(ctx, sessionstate.ErrBindingMismatch)
	}
}

// canonicalMissingEnrollment returns the required factors the account proving MFA has not enrolled. It answers and
// aborts the request itself when the lookup fails or, outside prompt=none, a master-user session misses a factor it
// cannot enroll.
func (h *FrontendHandler) canonicalMissingEnrollment(
	ctx *gin.Context,
	session *cookie.CanonicalSession,
	state *flowdomain.State,
	identity cookie.SessionIdentity,
	required []string,
) ([]string, bool) {
	if len(required) == 0 {
		return nil, true
	}

	resolver := h.canonicalEnrollmentResolver
	if resolver == nil {
		resolver = h.canonicalMissingRequiredMFA
	}

	missing, err := resolver(ctx, session, state, identity, required)
	if err != nil {
		if h != nil && h.deps != nil && h.deps.Logger != nil {
			h.deps.Logger.Error(
				"Canonical MFA enrollment policy lookup failed",
				definitions.LogKeyError, err,
			)
		}

		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return nil, false
	}

	// A master-user session cannot enroll: the factors would belong to the master while the session is the target's.
	// A prompt=none request keeps the missing list, so its caller answers interaction_required instead of a page.
	if len(missing) > 0 && !canonicalPromptNone(state) && !canonicalSessionProvesOwnFactors(session, identity) {
		h.renderUnavailableMFAError(ctx)
		ctx.Abort()

		return nil, false
	}

	return missing, true
}

func canonicalPromptNone(state *flowdomain.State) bool {
	return state != nil && state.Protocol == flowdomain.FlowProtocolOIDC &&
		strings.TrimSpace(state.Metadata[flowdomain.FlowMetadataPrompt]) == oidcClientAuthMethodNone
}

// webAuthnFinishResponse is returned to browser JavaScript after a successful
// WebAuthn login assertion. Redirect stays server-derived so the client never
// reconstructs IDP flow state.
type webAuthnFinishResponse struct {
	Redirect string `json:"redirect"`
}

// renderLoginPage renders the initial username/password login page.
func (h *FrontendHandler) renderLoginPage(ctx *gin.Context, flowContext postLoginFlowContext) {
	h.renderLoginPageWithStatus(ctx, flowContext, http.StatusOK)
}

// renderLoginPageWithError renders the login form of the flow again with one localized error and the given status.
func (h *FrontendHandler) renderLoginPageWithError(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
	status int,
	message string,
) {
	ctx.Set(canonicalLoginErrorContextKey, message)
	h.renderLoginPageWithStatus(ctx, flowContext, status)
	ctx.Abort()
}

// renderLoginPageWithStatus renders the login form of the flow with the given status.
func (h *FrontendHandler) renderLoginPageWithStatus(ctx *gin.Context, flowContext postLoginFlowContext, status int) {
	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		h.deps.Cfg,
		h.deps.Logger,
		definitions.DbgIdp,
		definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
		definitions.LogKeyMsg, "IDP Login page request",
		"flow_type", flowContext.flowType,
	)

	data := h.basePageData(ctx)
	h.applyLoginPageLabels(ctx, data)
	data["LoginHint"] = ctx.GetString("canonical_login_hint")
	h.applyLoginErrorData(ctx, data)
	h.applyLoginFlowData(ctx, data, flowContext)

	ctx.HTML(status, "idp_login.html", data)
}

// applyLoginPageLabels adds localized labels and endpoints for the login form.
func (h *FrontendHandler) applyLoginPageLabels(ctx *gin.Context, data gin.H) {
	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Login")
	data["UsernameLabel"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Username")
	data["UsernamePlaceholder"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Please enter your username or email address")
	data["PasswordLabel"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Password")
	data["PasswordPlaceholder"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Please enter your password")
	data["Submit"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Submit")

	data["CSRFToken"] = csrf.Token(ctx)
	data["PostLoginEndpoint"] = ctx.Request.URL.Path
}

// applyLoginErrorData exposes only an error produced in the current request.
func (h *FrontendHandler) applyLoginErrorData(ctx *gin.Context, data gin.H) {
	loginError, _ := ctx.Get(canonicalLoginErrorContextKey)

	message, _ := loginError.(string)
	if message != "" {
		data["HaveError"] = true
		data["ErrorMessage"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, message)

		return
	}

	data["HaveError"] = false
	data["ErrorMessage"] = ""
}

// parseSubmittedMasterUser resolves the target and master account from a submitted login.
func (h *FrontendHandler) parseSubmittedMasterUser(submittedUsername string, targetUser *backend.User) (string, string, bool) {
	if h != nil && h.deps != nil && h.deps.Cfg != nil && h.deps.Cfg.GetServer() != nil {
		masterUser := h.deps.Cfg.GetServer().GetMasterUser()
		if masterUser.IsEnabled() {
			return config.ParseMasterUserLogin(submittedUsername, masterUser.GetUserFormat())
		}
	}

	if targetUser == nil || targetUser.Name == "" || submittedUsername == targetUser.Name {
		return "", "", false
	}

	targetUsername, masterUsername, ok := config.ParseMasterUserLogin(submittedUsername, config.DefaultMasterUserFormat)
	if !ok || targetUsername != targetUser.Name {
		return "", "", false
	}

	return targetUsername, masterUsername, true
}

// postLoginFlowContext carries IDP flow state required for login.
type postLoginFlowContext struct {
	session      *cookie.CanonicalSession
	state        *flowdomain.State
	flowType     string
	grantType    string
	oidcCID      string
	samlEntityID string
	protocol     string
}

// postLoginCredentials carries submitted login credentials.
type postLoginCredentials struct {
	username      string
	password      string
	rememberMeTTL int
}

type canonicalPasswordAuthentication struct {
	user             *backend.User
	mfaUser          *backend.User
	backendRef       core.RemoteBackendRef
	mfaBackendRef    core.RemoteBackendRef
	availableMethods []string
	// delayedResponse is the authenticator's per-attempt decision for the delayed failure presentation.
	delayedResponse bool
}

type canonicalPasswordAuthenticator func(
	*gin.Context,
	postLoginFlowContext,
	postLoginCredentials,
) (canonicalPasswordAuthentication, error)

type canonicalOIDCDeviceLoginContinuer func(
	*gin.Context,
	*cookie.CanonicalSession,
	*flowdomain.State,
) bool

// SetCanonicalOIDCDeviceLoginContinuer composes the typed device continuation without a package-global handler.
func (h *FrontendHandler) SetCanonicalOIDCDeviceLoginContinuer(continuer canonicalOIDCDeviceLoginContinuer) {
	if h != nil {
		h.canonicalOIDCDeviceLoginContinuer = continuer
	}
}

func (h *FrontendHandler) authenticateCanonicalPassword(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
	credentials postLoginCredentials,
) (canonicalPasswordAuthentication, error) {
	if h.canonicalPasswordAuthenticator != nil {
		result, err := h.canonicalPasswordAuthenticator(ctx, flowContext, credentials)

		return result.withDefaultMFAIdentity(), err
	}

	result, err := idp.NewNauthilusIDP(h.deps).AuthenticateWithBackend(
		ctx, credentials.username, credentials.password, flowContext.oidcCID, flowContext.samlEntityID,
		flowContext.idpRequestContext(),
	)

	mfaUser := result.MFAUser
	if mfaUser == nil {
		mfaUser = result.User
	}

	mfaBackendRef := result.MFABackendRef
	if mfaBackendRef.IsZero() {
		mfaBackendRef = result.BackendRef
	}

	methods := h.canonicalPasswordMFAMethods(ctx, mfaUser)
	if err != nil && mfaUser != nil && !mfaBackendRef.IsZero() {
		if resolved, resolveErr := h.canonicalPasswordMFAMethodsForBackend(
			ctx, flowContext, mfaUser, mfaBackendRef,
		); resolveErr == nil {
			methods = resolved
		} else if h.deps != nil && h.deps.Logger != nil {
			h.deps.Logger.Warn(
				"Delayed password MFA state lookup failed",
				definitions.LogKeyError, resolveErr,
			)
		}
	}

	return canonicalPasswordAuthentication{
		user: result.User, mfaUser: mfaUser,
		backendRef: result.BackendRef, mfaBackendRef: mfaBackendRef,
		availableMethods: methods,
		delayedResponse:  result.DelayedResponse,
	}, err
}

func (a canonicalPasswordAuthentication) withDefaultMFAIdentity() canonicalPasswordAuthentication {
	if a.mfaUser == nil {
		a.mfaUser = a.user
	}

	if a.mfaBackendRef.IsZero() {
		a.mfaBackendRef = a.backendRef
	}

	return a
}

func (h *FrontendHandler) canonicalPasswordMFAMethodsForBackend(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
	user *backend.User,
	backendRef core.RemoteBackendRef,
) ([]string, error) {
	data, err := h.getUserBackendDataForIdentity(
		ctx,
		newBackendDataLookupRequest(
			user.Name,
			backendRef,
			backendDataProtocolContext(flowContext.state, flowContext.protocol),
		),
	)
	if err != nil {
		return nil, err
	}

	if data == nil || data.Username != user.Name || data.UniqueUserID != user.ID {
		return nil, sessionstate.ErrBindingMismatch
	}

	return availableMFAMethods(data.HaveTOTP, data.HaveWebAuthn, data.NumRecoveryCodes > 0), nil
}

// canonicalPasswordMFAMethods lists the factors user can complete on the relying party that serves ctx.
func (h *FrontendHandler) canonicalPasswordMFAMethods(ctx *gin.Context, user *backend.User) []string {
	return availableMFAMethods(h.hasTOTP(user), user != nil && h.scopeWebAuthnUser(ctx, user), h.hasRecoveryCodes(user))
}

// availableMFAMethods lists the second factors a user can complete, in the order the login offers them.
func availableMFAMethods(haveTOTP, haveWebAuthn, haveRecoveryCodes bool) []string {
	return canonicalAvailabilityMethods(mfaAvailability{
		haveTOTP: haveTOTP, haveWebAuthn: haveWebAuthn, haveRecoveryCodes: haveRecoveryCodes,
	})
}

// canonicalPrimaryLoginFlowContext loads the flow of a primary login submission and admits it only while the flow
// waits for its first factor. It reports false after answering the request.
func (h *FrontendHandler) canonicalPrimaryLoginFlowContext(ctx *gin.Context) (postLoginFlowContext, bool) {
	protocolState, err := h.canonicalLoginFlowState(ctx)
	if err != nil {
		h.abortLostLoginStep(ctx, err)

		return postLoginFlowContext{}, false
	}

	flowContext := h.readPostLoginFlowContext(ctx, protocolState)

	// A new submission abandons a passwordless login the flow still waits for: the browser left the security-key page.
	if protocolState.AuthOutcome == flowdomain.AuthOutcomePasskeyPending && flowContext.session != nil {
		if err := h.releasePasskeyPendingFlow(ctx, flowContext.session, protocolState); err != nil {
			ctx.AbortWithStatus(canonicalStateWriteStatus(err))

			return postLoginFlowContext{}, false
		}
	}

	if protocolState.CurrentStep != flowdomain.FlowStepLogin ||
		protocolState.AuthOutcome != flowdomain.AuthOutcomeUnknown || protocolState.PendingMFA {
		h.abortLostLoginStep(ctx, sessionstate.ErrBindingMismatch)

		return postLoginFlowContext{}, false
	}

	return flowContext, true
}

// readPostLoginFlowContext composes request services with one typed protocol record.
func (h *FrontendHandler) readPostLoginFlowContext(ctx *gin.Context, state *flowdomain.State) postLoginFlowContext {
	result := postLoginFlowContextFromState(state)
	result.session = cookie.GetCanonicalSession(ctx)
	result.state = state

	return result
}

// postLoginFlowContextFromState maps typed protocol state into first-factor login inputs.
func postLoginFlowContextFromState(state *flowdomain.State) postLoginFlowContext {
	result := postLoginFlowContext{protocol: definitions.ProtoIDP}
	if state == nil {
		return result
	}

	result.flowType = string(state.Protocol)
	result.grantType = state.GrantType
	result.oidcCID = state.Metadata[flowdomain.FlowMetadataClientID]
	result.samlEntityID = state.Metadata[flowdomain.FlowMetadataSAMLEntityID]

	result.protocol = flowIdentityProtocol(state)

	return result
}

// flowIdentityProtocol returns the identity protocol of a login flow: its own protocol, where the internal
// self-service flow stands for the identity provider itself.
func flowIdentityProtocol(state *flowdomain.State) string {
	if canonicalInternalFlow(state) {
		return definitions.ProtoIDP
	}

	return string(state.Protocol)
}

// canonicalLoginCompletionStep returns the step a completed primary login moves its flow to: the self-service login
// ends at its callback, where the portal consumes it, and protocol logins resume at the login step.
func canonicalLoginCompletionStep(state *flowdomain.State) flowdomain.Step {
	if canonicalSelfServiceLoginFlow(state) {
		return flowdomain.FlowStepCallback
	}

	return flowdomain.FlowStepLogin
}

// idpRequestContext returns the protocol request context that identity lookups of this login flow carry.
func (context postLoginFlowContext) idpRequestContext() core.IDPRequestContext {
	request := flowIDPRequestContext(context.state)
	request.FlowRef = canonicalProtocolFlowRef(context.state)

	return request
}

// canonicalProtocolFlowRef returns the diagnostic reference of a protocol flow for login records and auth events. The
// internal self-service flow gets none: its account events carry no reference either, so a login record of it would
// name a flow no event shares.
func canonicalProtocolFlowRef(state *flowdomain.State) string {
	if state == nil || canonicalInternalFlow(state) {
		return ""
	}

	return flowdomain.DiagnosticFlowRef(state.FlowID)
}

// canonicalInternalFlow reports whether state is an internal flow of the identity provider itself, such as the
// self-service portal login: it has no protocol peer, client or MFA policy. Every handler check for such flows goes
// through here.
func canonicalInternalFlow(state *flowdomain.State) bool {
	return state != nil && state.Protocol == flowdomain.FlowProtocolInternal
}

// isDeviceCodeLoginFlow reports whether login must continue via device verification.
func (context postLoginFlowContext) isDeviceCodeLoginFlow() bool {
	return context.flowType == definitions.ProtoOIDC &&
		context.grantType == definitions.OIDCFlowDeviceCode
}

// readPostLoginCredentials reads submitted credentials and remember-me settings.
func (h *FrontendHandler) readPostLoginCredentials(ctx *gin.Context, flowContext postLoginFlowContext) postLoginCredentials {
	credentials := postLoginCredentials{
		username: ctx.PostForm("username"),
		password: ctx.PostForm("password"),
	}
	if ctx.PostForm("remember_me") == "on" {
		credentials.rememberMeTTL = int(h.getRememberMeTTL(flowContext.oidcCID, flowContext.samlEntityID).Seconds())
	}

	return credentials
}

// logPostLoginAttempt records the incoming login attempt.
func (h *FrontendHandler) logPostLoginAttempt(ctx *gin.Context, flowContext postLoginFlowContext, credentials postLoginCredentials) {
	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		h.deps.Cfg,
		h.deps.Logger,
		definitions.DbgIdp,
		definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
		definitions.LogKeyMsg, "IDP Login attempt",
		"username", credentials.username,
		"flow_type", flowContext.flowType,
	)
}

// renderDetailedPostLoginFailure renders login failure with mapped auth status.
func (h *FrontendHandler) renderDetailedPostLoginFailure(ctx *gin.Context, flowContext postLoginFlowContext, err error) {
	data := h.basePageData(ctx)
	h.applyLoginPageLabels(ctx, data)
	data["HaveError"] = true
	data["ErrorMessage"] = renderIDPAuthFailureMessage(ctx, h.deps, err, idpGenericInvalidLoginMessage)

	h.applyLoginFlowData(ctx, data, flowContext)
	ctx.HTML(http.StatusOK, "idp_login.html", data)
}

func (h *FrontendHandler) handleCanonicalPostLoginAuthFailure(
	ctx *gin.Context,
	sp trace.Span,
	flowContext postLoginFlowContext,
	authentication canonicalPasswordAuthentication,
	err error,
) {
	sp.RecordError(err)
	stats.GetMetrics().GetIdpLoginsTotal().WithLabelValues("idp", "fail").Inc()

	// The failure check is a defensive guard for injected authenticators; the IdP authenticator
	// already reports delayedResponse only for eligible failures. The internal self-service flow has no
	// protocol peer and so no MFA policy for a delayed step-up; it always shows the failure at once.
	if !idpAuthFailureAllowsDelayedResponse(err) ||
		!authentication.delayedResponse ||
		authentication.user == nil ||
		canonicalInternalFlow(flowContext.state) {
		h.renderDetailedPostLoginFailure(ctx, flowContext, err)

		return
	}

	policy, ok := h.canonicalFlowMFAPolicy(ctx.Request.Context(), flowContext.state)
	if !ok {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return
	}

	availability := filterCanonicalMFAAvailability(
		canonicalPendingAvailability(authentication.availableMethods),
		policy.supported, max(policy.requiredLevel, 1), policy.levels,
	)
	if availability.count == 0 {
		h.renderDetailedPostLoginFailure(ctx, flowContext, err)

		return
	}

	if !h.startCanonicalFailLatchedStepUp(ctx, flowContext, authentication, availability, policy) &&
		!ctx.Writer.Written() {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)
	}
}

//nolint:gocyclo,funlen // Delayed failure publication binds parent outcome, pending identity, affinity, and factor challenge.
func (h *FrontendHandler) startCanonicalFailLatchedStepUp(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
	authentication canonicalPasswordAuthentication,
	availability mfaAvailability,
	policy canonicalMFAPolicy,
) bool {
	if ctx == nil || flowContext.session == nil || flowContext.state == nil || authentication.user == nil ||
		availability.count == 0 || policy.scope == "" {
		return false
	}

	user := authentication.mfaUser
	record := pendingIdentityStepUp(
		flowContext, sessionstate.StepUpOutcomeFailLatched,
		sessionstate.IdentitySummary{Account: user.Name, Subject: user.ID, DisplayName: user.DisplayName},
		authentication.mfaBackendRef, policy, canonicalAvailabilityMethods(availability),
	)

	target := h.getMFASelectPath(ctx)
	if direct, ok := h.getMFARedirectURLFromAvailability(availability); ok {
		target = direct
	}

	return h.beginCanonicalPendingIdentityStepUp(ctx, flowContext, record, target)
}

// saveCanonicalPendingIdentityParent stores the parent flow that now waits for a pending-identity step-up. A
// fail-latched flow is terminal and lives as long as its step-up; a passkey-pending flow can return to the password
// form, so it keeps its own lifetime and repeated passwordless attempts never extend the protocol request.
func saveCanonicalPendingIdentityParent(ctx *gin.Context, flowContext postLoginFlowContext, outcome string) error {
	store := flowdomain.NewTypedStore(
		flowContext.session.Stores, flowContext.session.Handle, flowContext.state.Protocol, canonicalStepUpTTL,
	)
	if outcome == sessionstate.StepUpOutcomePasskeyPending {
		return store.SaveWithinLifetime(ctx.Request.Context(), flowContext.state)
	}

	return store.Save(ctx.Request.Context(), flowContext.state)
}

// pendingIdentityStepUp builds a step-up that verifies identity before the primary login of the flow completes.
func pendingIdentityStepUp(
	flowContext postLoginFlowContext,
	outcome string,
	identity sessionstate.IdentitySummary,
	backendRef core.RemoteBackendRef,
	policy canonicalMFAPolicy,
	methods []string,
) *sessionstate.StepUpRecord {
	identity.Protocol = flowContext.protocol

	record := &sessionstate.StepUpRecord{
		Session: flowContext.session.Handle, Flow: sessionstate.Handle(flowContext.state.FlowID),
		AuthOutcome: outcome, PendingIdentityReference: identity.Subject, PendingIdentity: identity,
		RequestedLevel: max(policy.requiredLevel, 1), Scope: policy.scope,
		SupportedMethods: methods, MethodLevels: maps.Clone(policy.levels),
	}
	if !backendRef.IsZero() {
		record.PendingBackendAffinity = sessionstate.BackendAffinitySummary{
			Type: backendRef.Type, Name: backendRef.Name, Protocol: backendRef.Protocol,
			Authority: backendRef.Authority, OpaqueToken: backendRef.OpaqueToken,
		}
	}

	return record
}

// beginCanonicalPendingIdentityStepUp holds the parent flow at login with the step-up's outcome, stores the step-up
// under a new handle and redirects to target with its ticket. It reports false after answering a failure.
func (h *FrontendHandler) beginCanonicalPendingIdentityStepUp(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
	record *sessionstate.StepUpRecord,
	target string,
) bool {
	if err := flowContext.state.UpdateAuthOutcome(flowdomain.AuthOutcome(record.AuthOutcome)); err != nil {
		ctx.AbortWithStatus(http.StatusConflict)

		return false
	}

	if record.AuthOutcome == sessionstate.StepUpOutcomeFailLatched {
		flowContext.state.PendingMFA = true
	}

	if err := saveCanonicalPendingIdentityParent(ctx, flowContext, record.AuthOutcome); err != nil {
		ctx.AbortWithStatus(http.StatusConflict)

		return false
	}

	handle, err := sessionstate.NewRandomHandleGenerator(nil).NewHandle()
	if err != nil {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return false
	}

	record.Handle = handle

	if err = mfastate.NewAggregate(flowContext.session.Stores, flowContext.session.Handle, canonicalStepUpTTL).
		BeginStepUp(ctx.Request.Context(), record); err != nil {
		ctx.AbortWithStatus(http.StatusServiceUnavailable)

		return false
	}

	ctx.Redirect(http.StatusFound, flowdomain.AppendTicket(target, string(handle)))

	return true
}

func canonicalAvailabilityMethods(availability mfaAvailability) []string {
	methods := make([]string, 0, 3)
	if availability.haveTOTP {
		methods = append(methods, definitions.MFAMethodTOTP)
	}

	if availability.haveWebAuthn {
		methods = append(methods, availability.webAuthnProofMethod())
	}

	if availability.haveRecoveryCodes {
		methods = append(methods, definitions.MFAMethodRecoveryCodes)
	}

	return methods
}

// storeSuccessfulPostLoginSession persists the completed first-factor login.
func (h *FrontendHandler) storeSuccessfulPostLoginSession(
	ctx *gin.Context,
	flowContext postLoginFlowContext,
	credentials postLoginCredentials,
	user *backend.User,
	backendRef core.RemoteBackendRef,
	mfaUser *backend.User,
	mfaBackendRef core.RemoteBackendRef,
) bool {
	if ctx == nil || flowContext.session == nil || flowContext.state == nil || user == nil {
		if ctx != nil {
			ctx.AbortWithStatus(http.StatusServiceUnavailable)
		}

		return false
	}

	if mfaUser == nil {
		mfaUser = user
	}

	if mfaBackendRef.IsZero() {
		mfaBackendRef = backendRef
	}

	rotated, err := flowContext.session.CompleteLogin(ctx.Request.Context(), ctx.Writer, cookie.LoginCompletionInput{
		Identity: canonicalLoginIdentityUpdate(
			canonicalUserIdentity(user, flowContext.protocol), canonicalUserIdentity(mfaUser, flowContext.protocol),
			backendRef, mfaBackendRef,
		),
		Flow: sessionstate.Handle(flowContext.state.FlowID), Protocol: string(flowContext.state.Protocol),
		NextStep:    string(canonicalLoginCompletionStep(flowContext.state)),
		RememberTTL: time.Duration(credentials.rememberMeTTL) * time.Second,
	})
	if err != nil {
		h.answerLoginCompletionFailure(ctx, err)

		return false
	}

	cookie.SetCanonicalSession(ctx, rotated)

	if h != nil && h.deps != nil {
		util.DebugModuleWithCfg(
			ctx.Request.Context(), h.deps.Cfg, h.deps.Logger, definitions.DbgIdp,
			definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
			definitions.LogKeyMsg, "Login successful - canonical session committed",
		)
	}

	return true
}

// answerLoginCompletionFailure logs a failed login rotation and answers with its state-write status.
func (h *FrontendHandler) answerLoginCompletionFailure(ctx *gin.Context, err error) {
	status := canonicalStateWriteStatus(err)
	if h != nil && h.deps != nil && h.deps.Logger != nil {
		h.deps.Logger.Error(
			"Canonical login completion failed",
			definitions.LogKeyError, err,
			"http_status", status,
		)
	}

	ctx.AbortWithStatus(status)
}

// canonicalUserIdentity returns the session identity of a backend user.
func canonicalUserIdentity(user *backend.User, protocol string) cookie.SessionIdentity {
	return cookie.SessionIdentity{
		Reference: user.ID, Account: user.Name, Subject: user.ID, DisplayName: user.DisplayName, Protocol: protocol,
	}
}

// canonicalLoginIdentityUpdate builds the identity a login publishes: the authenticated account, the account whose
// factors complete step-ups and the backend affinity of each.
func canonicalLoginIdentityUpdate(
	identity cookie.SessionIdentity,
	mfaIdentity cookie.SessionIdentity,
	backendRef core.RemoteBackendRef,
	mfaBackendRef core.RemoteBackendRef,
) cookie.IdentityUpdate {
	return cookie.IdentityUpdate{
		Reference: identity.Reference, Account: identity.Account, Subject: identity.Subject,
		DisplayName: identity.DisplayName, Protocol: identity.Protocol,
		BackendAffinity:    canonicalSessionBackendAffinity(backendRef),
		MFAIdentity:        &mfaIdentity,
		MFABackendAffinity: canonicalSessionBackendAffinity(mfaBackendRef),
	}
}

func canonicalSessionBackendAffinity(backendRef core.RemoteBackendRef) *cookie.SessionBackendAffinity {
	if backendRef.IsZero() {
		return nil
	}

	return &cookie.SessionBackendAffinity{
		Type: backendRef.Type, Name: backendRef.Name, Protocol: backendRef.Protocol,
		Authority: backendRef.Authority, OpaqueToken: backendRef.OpaqueToken,
	}
}

// annotatePostLoginSpan records non-secret login identifiers on the active trace span.
func annotatePostLoginSpan(sp trace.Span, flowContext postLoginFlowContext, credentials postLoginCredentials) {
	sp.SetAttributes(
		attribute.String("username", credentials.username),
		attribute.String("oidc_cid", flowContext.oidcCID),
		attribute.String("saml_entity_id", flowContext.samlEntityID),
	)
}

// PostLogin handles the login submission.
// This endpoint is ONLY for IDP flows (OIDC/SAML2). Direct access without a proper flow is rejected.
// All flow state is read from the secure encrypted cookie - no form parameters for flow state.
func (h *FrontendHandler) PostLogin(ctx *gin.Context) {
	spanCtx, sp := h.tracer.Start(ctx.Request.Context(), "frontend.post_login")
	requestScope := util.NewHTTPRequestContextScope(spanCtx, &ctx.Request)

	defer requestScope.Restore()
	defer sp.End()

	flowContext, ok := h.canonicalPrimaryLoginFlowContext(ctx)
	if !ok {
		return
	}

	credentials := h.readPostLoginCredentials(ctx, flowContext)
	h.logPostLoginAttempt(ctx, flowContext, credentials)

	annotatePostLoginSpan(sp, flowContext, credentials)

	authentication, err := h.authenticateCanonicalPassword(ctx, flowContext, credentials)
	if err != nil {
		h.handleCanonicalPostLoginAuthFailure(ctx, sp, flowContext, authentication, err)

		return
	}

	if !h.storeSuccessfulPostLoginSession(
		ctx, flowContext, credentials, authentication.user, authentication.backendRef,
		authentication.mfaUser, authentication.mfaBackendRef,
	) {
		return
	}

	stats.GetMetrics().GetIdpLoginsTotal().WithLabelValues("idp", "success").Inc()

	if canonicalSelfServiceLoginFlow(flowContext.state) {
		if !h.completeCanonicalSelfServiceLogin(
			ctx,
			cookie.GetCanonicalSession(ctx),
			flowContext.state.FlowID,
		) && !ctx.Writer.Written() {
			ctx.AbortWithStatus(http.StatusConflict)
		}

		return
	}

	if !h.resumeCanonicalExistingLoginSession(ctx, cookie.GetCanonicalSession(ctx), flowContext.state) &&
		!ctx.Writer.Written() {
		ctx.AbortWithStatus(http.StatusConflict)
	}
}

// PostLoginWebAuthnFinish completes WebAuthn MFA and returns the server-derived
// continuation target for the surrounding IDP flow.
func (h *FrontendHandler) PostLoginWebAuthnFinish(ctx *gin.Context) {
	h.completeCanonicalWebAuthn(ctx)
}

func (h *FrontendHandler) hasTOTP(user *backend.User) bool {
	if user == nil {
		return false
	}

	totpField := user.TOTPSecretField

	if totpField == "" && h != nil && h.deps != nil && h.deps.Cfg != nil {
		if protocols := safeLDAPSearchConfig(h.deps.Cfg); len(protocols) > 0 {
			totpField = protocols[0].GetTotpSecretField()
		}
	}

	if totpField != "" {
		if val, ok := user.Attributes[totpField]; ok {
			if len(val) > 0 && val[0] != "" {
				return true
			}
		}
	}

	return false
}

// safeLDAPSearchConfig returns configured LDAP search protocols when an LDAP
// section is available.
func safeLDAPSearchConfig(cfg config.File) []config.LDAPSearchProtocol {
	if cfg == nil {
		return nil
	}

	ldapConfig := cfg.GetLDAP()
	if ldapConfig == nil {
		return nil
	}

	return ldapConfig.GetSearch()
}

func (h *FrontendHandler) hasRecoveryCodes(user *backend.User) bool {
	if user == nil {
		return false
	}

	recoveryField := user.TOTPRecoveryField

	if recoveryField == "" {
		if h == nil || h.deps == nil || h.deps.Cfg == nil {
			return false
		}

		if protocols := safeLDAPSearchConfig(h.deps.Cfg); len(protocols) > 0 {
			recoveryField = protocols[0].GetTotpRecoveryField()
		}
	}

	if recoveryField != "" {
		if val, ok := user.Attributes[recoveryField]; ok {
			return len(val) > 0
		}
	}

	return false
}

// LoginMFASelect renders the MFA selection page from one typed step-up ticket.
func (h *FrontendHandler) LoginMFASelect(ctx *gin.Context) {
	selection, err := h.canonicalMFASelection(ctx)
	if err != nil {
		h.abortLostLoginStep(ctx, err)

		return
	}

	if selection.availability.count == 0 {
		h.renderUnavailableMFAError(ctx)

		return
	}

	if redirectURL, ok := h.getMFARedirectURLFromAvailability(selection.availability); ok {
		ctx.Redirect(http.StatusFound, currentFlowTicketURL(ctx, localizedPath(ctx, redirectURL)))

		return
	}

	backURL, ok := canonicalMFASelectionBackURL(ctx, selection)
	if !ok {
		h.abortLostLoginStep(ctx, sessionstate.ErrBindingMismatch)

		return
	}

	ctx.HTML(http.StatusOK, "idp_mfa_select.html", h.loginMFASelectPageData(ctx, selection.availability, backURL))
}

// recommendedMFAMethod returns the last usable MFA method.
func recommendedMFAMethod(ctx *gin.Context, availability mfaAvailability) (string, string) {
	lastMFA, _ := ctx.Cookie(definitions.LastMFAMethodCookieName)

	switch lastMFA {
	case mfaMethodTOTP:
		if availability.haveTOTP {
			return lastMFA, mfaMethodTOTP
		}
	case mfaMethodWebAuthn:
		if availability.haveWebAuthn {
			return lastMFA, mfaMethodWebAuthn
		}
	case mfaMethodRecovery:
		if availability.haveRecoveryCodes {
			return lastMFA, mfaMethodRecovery
		}
	}

	return lastMFA, ""
}

// lastMFAMethodPreference maps a verified factor onto the value recommendedMFAMethod reads; unknown factors map to "".
func lastMFAMethodPreference(method string) string {
	switch method {
	case definitions.MFAMethodTOTP:
		return mfaMethodTOTP
	case definitions.MFAMethodWebAuthn, definitions.MFAMethodPasswordless:
		return mfaMethodWebAuthn
	case definitions.MFAMethodRecoveryCodes:
		return mfaMethodRecovery
	default:
		return ""
	}
}

// hasOtherMFAMethods reports whether alternatives to the recommended method exist.
func hasOtherMFAMethods(availability mfaAvailability, recommendedMethod string) bool {
	return recommendedMethod != "" && ((availability.haveTOTP && recommendedMethod != mfaMethodTOTP) ||
		(availability.haveWebAuthn && recommendedMethod != mfaMethodWebAuthn) ||
		(availability.haveRecoveryCodes && recommendedMethod != mfaMethodRecovery))
}

// loginMFASelectPageData builds template data for MFA selection.
func (h *FrontendHandler) loginMFASelectPageData(
	ctx *gin.Context,
	availability mfaAvailability,
	backURL string,
) gin.H {
	data := h.basePageData(ctx)
	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "2FA Verification")
	data["SelectMFA"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Select Multi-Factor Authentication")
	data["ChooseMFADescription"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Choose your preferred second factor")
	data["AuthenticatorApp"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Authenticator App")
	data["SecurityKey"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Security Key")
	data["RecoveryCode"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Recovery Code")
	data["Recommended"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Recommended")
	data["Or"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "or")
	data["Back"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Back")
	data["Submit"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Submit")

	data["HaveTOTP"] = availability.haveTOTP
	data["HaveWebAuthn"] = availability.haveWebAuthn
	data["HaveRecoveryCodes"] = availability.haveRecoveryCodes
	data["TOTPLoginEndpoint"] = currentFlowTicketURL(ctx, localizedPath(ctx, "/login/totp"))
	data["WebAuthnLoginEndpoint"] = currentFlowTicketURL(ctx, localizedPath(ctx, "/login/webauthn"))
	data["RecoveryLoginEndpoint"] = currentFlowTicketURL(ctx, localizedPath(ctx, "/login/recovery"))

	lastMFA, recommendedMethod := recommendedMFAMethod(ctx, availability)

	data["LastMFAMethod"] = lastMFA
	data["RecommendedMethod"] = recommendedMethod
	data["HasOtherMethods"] = hasOtherMFAMethods(availability, recommendedMethod)
	data["OtherMethods"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Other methods")
	data["BackURL"] = backURL

	return data
}

func currentFlowTicketURL(ctx *gin.Context, target string) string {
	if ctx == nil {
		return target
	}

	ticket, err := flowdomain.TicketFromRequest(ctx.Request)
	if err != nil {
		return target
	}

	return flowdomain.AppendTicket(target, string(ticket))
}

// LoginRecovery renders the recovery code verification page from one typed step-up ticket.
func (h *FrontendHandler) LoginRecovery(ctx *gin.Context) {
	h.renderCanonicalRecovery(ctx, false)
}

// PostLoginRecovery consumes one recovery code and completes one typed step-up.
func (h *FrontendHandler) PostLoginRecovery(ctx *gin.Context) {
	h.completeCanonicalRecovery(ctx)
}

// countMFAAvailability counts recovery codes only when another MFA method exists.
func countMFAAvailability(availability mfaAvailability) int {
	count := 0

	if availability.haveTOTP {
		count++
	}

	if availability.haveWebAuthn {
		count++
	}

	if count != 0 && availability.haveRecoveryCodes {
		count++
	}

	return count
}

// getMFARedirectURLFromAvailability returns the direct challenge URL when exactly one method is available.
func (h *FrontendHandler) getMFARedirectURLFromAvailability(availability mfaAvailability) (string, bool) {
	if availability.count > 1 {
		return "", false
	}

	var target string

	if availability.haveTOTP {
		target = "/login/totp"
	} else if availability.haveWebAuthn {
		target = "/login/webauthn"
	} else if availability.haveRecoveryCodes {
		target = "/login/recovery"
	} else {
		// No MFA methods available
		return "", false
	}

	// No query parameters needed - all flow state is in the cookie
	return target, true
}

// LoginWebAuthn renders the WebAuthn verification page from one typed step-up ticket.
func (h *FrontendHandler) LoginWebAuthn(ctx *gin.Context) {
	h.renderCanonicalWebAuthn(ctx)
}

// LoginTOTP renders the TOTP verification page from one typed step-up ticket.
func (h *FrontendHandler) LoginTOTP(ctx *gin.Context) {
	h.renderCanonicalTOTP(ctx, false)
}

// PostLoginTOTP verifies TOTP against the canonical identity and completes one typed step-up.
func (h *FrontendHandler) PostLoginTOTP(ctx *gin.Context) {
	h.completeCanonicalTOTP(ctx)
}

// TwoFAHome renders the 2FA management overview.
func (h *FrontendHandler) TwoFAHome(ctx *gin.Context) {
	util.DebugModuleWithCfg(
		ctx.Request.Context(),
		h.deps.Cfg,
		h.deps.Logger,
		definitions.DbgIdp,
		definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
		definitions.LogKeyMsg, "IDP 2FA Self-Service home request",
	)

	data := h.basePageData(ctx)

	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "2FA Self-Service")
	data["AuthenticatorAppTOTP"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Authenticator App (TOTP)")
	data["TOTPDescription"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Use an app like Google Authenticator or Authy.")
	data["SecurityKeyWebAuthn"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Security Key (WebAuthn)")
	data["WebAuthnDescription"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Use a physical key like Yubikey.")
	data["RegisterTOTP"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Register TOTP")
	data["RegisterWebAuthn"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Register WebAuthn")
	data["Deactivate"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Deactivate")
	data["DeactivateTOTPConfirm"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Are you sure you want to deactivate TOTP?")
	data["DeactivateWebAuthnConfirm"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Are you sure you want to deactivate WebAuthn?")
	data["RecoveryCodes"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Recovery Codes")
	data["RecoveryCodesDescription"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Backup codes can be used to log in if you lose access to your 2FA device.")
	data["RecoveryCodesLeft"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "You have %d recovery codes left.")
	data["GenerateNewRecoveryCodes"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Generate new recovery codes")
	data["GenerateRecoveryCodesConfirm"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Are you sure you want to generate new recovery codes? Any existing codes will be permanently replaced.")
	data["TOTPDeleteEndpoint"] = localizedPath(ctx, definitions.MFARoot+"/totp")
	data["TOTPRegisterEndpoint"] = localizedPath(ctx, definitions.MFARoot+"/totp/register")
	data["WebAuthnDevicesEndpoint"] = localizedPath(ctx, frontendWebAuthnDevicesPath)
	data["WebAuthnRegisterEndpoint"] = localizedPath(ctx, definitions.MFARoot+"/webauthn/register")
	data["RecoveryGenerateEndpoint"] = localizedPath(ctx, definitions.MFARoot+"/recovery/generate")
	data["Home"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Home")

	_, _, userData, _, err := h.canonicalSelfServiceBackend(ctx)
	if err != nil || userData == nil {
		h.handleTwoFAHomeError(ctx, data, err, "")

		return
	}

	data["Username"] = userData.Username
	data["DisplayName"] = userData.DisplayName
	data["HaveTOTP"] = userData.HaveTOTP
	data["HaveRecoveryCodes"] = userData.NumRecoveryCodes > 0
	data["NumRecoveryCodes"] = userData.NumRecoveryCodes
	data["HaveWebAuthn"] = userData.HaveWebAuthn

	data["CSRFToken"] = csrf.Token(ctx)

	ctx.HTML(http.StatusOK, "idp_2fa_home.html", data)
}

func (h *FrontendHandler) handleTwoFAHomeError(ctx *gin.Context, data gin.H, err error, username string) {
	h.deps.Logger.Error("Session error in TwoFAHome",
		definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
		"username", username,
		definitions.LogKeyError, err,
	)

	data["BackendError"] = true
	data["BackendErrorMessage"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "An internal error occurred. Please contact your administrator.")
	data["CSRFToken"] = csrf.Token(ctx)

	ctx.HTML(http.StatusOK, "idp_2fa_home.html", data)
}

// RegisterTOTP renders the TOTP registration page.
func (h *FrontendHandler) RegisterTOTP(ctx *gin.Context) {
	h.openEnrollmentPage(ctx, definitions.MFAMethodTOTP, h.renderCanonicalTOTPEnrollment)
}

// PostRegisterTOTP handles the TOTP registration submission.
func (h *FrontendHandler) PostRegisterTOTP(ctx *gin.Context) {
	h.completeCanonicalTOTPEnrollment(ctx)
}

// recoveryCodesRegisterPageData builds the registration page data.
func (h *FrontendHandler) recoveryCodesRegisterPageData(ctx *gin.Context, codes []string, requireFlow bool) gin.H {
	data := h.basePageData(ctx)
	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Recovery Codes")
	data["BackupTheseCodes"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Backup these codes!")
	data["ShownOnlyOnce"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "They will be shown only once.")
	data["Copy"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Copy")
	data["Download"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Download")
	data["Downloaded"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Downloaded")
	data["Continue"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Continue")
	data["CopiedToClipboard"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Copied to clipboard")
	data["Codes"] = codes
	data["CSRFToken"] = csrf.Token(ctx)
	data["SaveRecoveryCodesEndpoint"] = localizedPath(ctx, definitions.MFARoot+"/recovery/register/save")
	data["PostRecoveryRegisterEndpoint"] = localizedPath(ctx, definitions.MFARoot+"/recovery/register")
	data["RequireMFAFlow"] = requireFlow
	data["RequireMFAMessage"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Your application requires this authentication method to be set up before you can continue")
	data["Cancel"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Cancel")
	data["CancelMFAEndpoint"] = localizedPath(ctx, definitions.MFARoot+"/register/cancel")

	return data
}

// RegisterRecoveryCodes renders the recovery codes registration page.
func (h *FrontendHandler) RegisterRecoveryCodes(ctx *gin.Context) {
	h.renderCanonicalRecoveryEnrollment(ctx)
}

type recoveryCodesPayload struct {
	Codes []string `json:"codes"`
}

// SaveRecoveryCodes persists the recovery codes once the user downloaded them.
func (h *FrontendHandler) SaveRecoveryCodes(ctx *gin.Context) {
	h.saveCanonicalRecoveryEnrollment(ctx)
}

// PostRegisterRecoveryCodes handles the continue action after recovery codes are saved.
func (h *FrontendHandler) PostRegisterRecoveryCodes(ctx *gin.Context) {
	h.completeCanonicalRecoveryEnrollment(ctx)
}

// PostGenerateRecoveryCodes handles generating new recovery codes.
func (h *FrontendHandler) PostGenerateRecoveryCodes(ctx *gin.Context) {
	spanCtx, sp := h.tracer.Start(ctx.Request.Context(), "frontend.post_generate_recovery_codes")
	requestScope := util.NewHTTPRequestContextScope(spanCtx, &ctx.Request)

	defer requestScope.Restore()
	defer sp.End()

	if !h.authorizeCanonicalSelfServiceCaller(ctx, nil) {
		return
	}

	_, _, userData, _, err := h.canonicalSelfServiceBackend(ctx)
	if err != nil {
		h.renderErrorModal(ctx, "Failed to fetch user data")

		return
	}

	if !userData.HaveTOTP && !userData.HaveWebAuthn {
		h.renderErrorModal(ctx, "At least one MFA method (TOTP or WebAuthn) must be active to generate recovery codes")

		return
	}

	generator := h.canonicalSelfServiceRecoveryGenerator
	if generator == nil {
		generator = h.generateCanonicalSelfServiceRecoveryCodes
	}

	codes, err := generator(ctx, userData)
	if err != nil {
		sp.RecordError(err)
		h.renderErrorModalWithErr(ctx, "Failed to generate recovery codes", err)

		return
	}

	// Success!
	stats.GetMetrics().GetIdpMfaOperationsTotal().WithLabelValues("register", "recovery", "success").Inc()

	if userData.AuthState != nil {
		userData.AuthState.PurgeCacheFor(userData.Username)
	}

	data := h.basePageData(ctx)
	data["NewRecoveryCodes"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "New recovery codes")
	data["BackupTheseCodes"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Backup these codes!")
	data["ShownOnlyOnce"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "They will be shown only once.")
	data["Copy"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Copy")
	data["CopiedToClipboard"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Copied to clipboard")
	data["Download"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Download")
	data["Downloaded"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Downloaded")
	data["Close"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Close")
	data["Codes"] = codes
	data["RecoveryHomeEndpoint"] = localizedPath(ctx, frontendSelfServiceHomePath)

	ctx.HTML(http.StatusOK, "idp_recovery_codes_modal.html", data)
}

// DeleteTOTP removes TOTP for the user.
func (h *FrontendHandler) DeleteTOTP(ctx *gin.Context) {
	spanCtx, sp := h.tracer.Start(ctx.Request.Context(), "frontend.delete_totp")
	requestScope := util.NewHTTPRequestContextScope(spanCtx, &ctx.Request)

	defer requestScope.Restore()
	defer sp.End()

	if !h.authorizeCanonicalSelfServiceCaller(ctx, nil) {
		return
	}

	_, _, userData, _, err := h.canonicalSelfServiceBackend(ctx)
	if err != nil {
		h.renderErrorModal(ctx, "Invalid request")

		return
	}

	deleter := h.canonicalSelfServiceTOTPDeleter
	if deleter == nil {
		deleter = h.deleteCanonicalSelfServiceTOTP
	}

	if err = deleter(ctx, userData); err != nil {
		sp.RecordError(err)
		stats.GetMetrics().GetIdpMfaOperationsTotal().WithLabelValues("delete", "totp", "fail").Inc()
		h.renderErrorModalWithErr(ctx, "Failed to delete TOTP secret", err)

		return
	}

	stats.GetMetrics().GetIdpMfaOperationsTotal().WithLabelValues("delete", "totp", "success").Inc()

	if userData.AuthState != nil {
		userData.AuthState.PurgeCacheFor(userData.Username)
	}

	ctx.Header("HX-Redirect", frontendSelfServiceHomePath)
	ctx.Status(http.StatusOK)
}

// deleteCanonicalWebAuthnCredentials invalidates caches after each persisted deletion, including partial success.
func (h *FrontendHandler) deleteCanonicalWebAuthnCredentials(userData *UserBackendData) error {
	if userData.WebAuthnUser == nil || len(userData.WebAuthnUser.Credentials) == 0 {
		return nil
	}

	for _, cred := range userData.WebAuthnUser.OwnedCredentials() {
		credential := cred

		if err := h.deleteCanonicalWebAuthnCredential(userData.AuthState, &credential); err != nil {
			return err
		}

		h.finishRemoteWebAuthnAuthorityChange(userData)
	}

	return nil
}

func (h *FrontendHandler) deleteCanonicalWebAuthnCredential(
	state *core.AuthState,
	credential *mfa.PersistentCredential,
) error {
	if h.canonicalWebAuthnCredentialDelete != nil {
		return h.canonicalWebAuthnCredentialDelete(state, credential)
	}

	if state == nil {
		return errors.ErrUnknownDatabaseBackend
	}

	return state.DeleteWebAuthnCredentialFromSelectedBackend(credential)
}

func (h *FrontendHandler) updateCanonicalWebAuthnCredential(
	state *core.AuthState,
	oldCredential *mfa.PersistentCredential,
	newCredential *mfa.PersistentCredential,
) error {
	if h.canonicalWebAuthnCredentialUpdate != nil {
		return h.canonicalWebAuthnCredentialUpdate(state, oldCredential, newCredential)
	}

	if state == nil {
		return errors.ErrUnknownDatabaseBackend
	}

	return state.UpdateWebAuthnCredentialInSelectedBackend(oldCredential, newCredential)
}

// DeleteWebAuthn removes WebAuthn credentials for the user.
func (h *FrontendHandler) DeleteWebAuthn(ctx *gin.Context) {
	spanCtx, sp := h.tracer.Start(ctx.Request.Context(), "frontend.delete_webauthn")
	requestScope := util.NewHTTPRequestContextScope(spanCtx, &ctx.Request)

	defer requestScope.Restore()
	defer sp.End()

	if !h.authorizeCanonicalSelfServiceCaller(ctx, nil) {
		return
	}

	_, _, userData, _, err := h.canonicalSelfServiceBackend(ctx)
	if err != nil || userData == nil || userData.AuthState == nil {
		if err != nil {
			sp.RecordError(err)
		}

		stats.GetMetrics().GetIdpMfaOperationsTotal().WithLabelValues("delete", "webauthn", "fail").Inc()
		h.renderErrorModal(ctx, "Failed to load user data")

		return
	}

	if err := h.deleteCanonicalWebAuthnCredentials(userData); err != nil {
		sp.RecordError(err)
		stats.GetMetrics().GetIdpMfaOperationsTotal().WithLabelValues("delete", "webauthn", "fail").Inc()
		h.renderErrorModalWithErr(ctx, "Failed to delete WebAuthn credential", err)

		return
	}

	stats.GetMetrics().GetIdpMfaOperationsTotal().WithLabelValues("delete", "webauthn", "success").Inc()

	ctx.Header("HX-Redirect", frontendSelfServiceHomePath)
	ctx.Status(http.StatusOK)
}

// RegisterWebAuthn renders the WebAuthn registration page.
func (h *FrontendHandler) RegisterWebAuthn(ctx *gin.Context) {
	h.openEnrollmentPage(ctx, definitions.MFAMethodWebAuthn, h.renderCanonicalWebAuthnEnrollment)
}

// LoggedOut renders the logout confirmation page.
func (h *FrontendHandler) LoggedOut(ctx *gin.Context) {
	data := h.basePageData(ctx)
	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Logged Out")
	data["LoggedOutTitle"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Successfully Logged Out")
	data["LoggedOutMessage"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "You have been successfully logged out of your session.")
	data["BackToLogin"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Back to Login")

	ctx.HTML(http.StatusOK, "idp_logged_out.html", data)
}

func (h *FrontendHandler) renderErrorModal(ctx *gin.Context, msg string) {
	data := h.basePageData(ctx)
	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, errorPageTitle)
	data["Message"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, msg)
	data["Close"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Close")

	ctx.HTML(http.StatusOK, "idp_error_modal.html", data)
}

// renderErrorModalWithErr renders an error modal that extracts details from
// DetailedError instances, showing a translatable message and technical details separately.
func (h *FrontendHandler) renderErrorModalWithErr(ctx *gin.Context, msg string, err error) {
	data := h.basePageData(ctx)
	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, errorPageTitle)
	data["Message"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, msg)
	data["Close"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Close")

	if detailedErr, ok := stderrors.AsType[*errors.DetailedError](err); ok {
		if detail := detailedErr.GetDetails(); detail != "" {
			data["Detail"] = detail
		}
	}

	ctx.HTML(http.StatusOK, "idp_error_modal.html", data)
}

// WebAuthnDevices renders the WebAuthn devices overview page.
func (h *FrontendHandler) WebAuthnDevices(ctx *gin.Context) {
	data := h.basePageData(ctx)

	_, _, userData, _, err := h.canonicalSelfServiceBackend(ctx)
	if err != nil || userData == nil {
		h.handleTwoFAHomeError(ctx, data, err, "")

		return
	}

	never := h.applyWebAuthnDevicesPageLabels(ctx, data)

	data["Devices"] = webAuthnDeviceRows(ctx, userData.WebAuthnUser, never)
	data["CSRFToken"] = csrf.Token(ctx)

	ctx.HTML(http.StatusOK, "idp_2fa_webauthn_devices.html", data)
}

// webAuthnDeviceRow is one credential as the WebAuthn devices page renders it.
type webAuthnDeviceRow struct {
	Name           string
	ID             string
	LastUsed       string
	RelyingParty   string
	NameEndpoint   string
	DeleteEndpoint string
	Foreign        bool
}

// applyWebAuthnDevicesPageLabels adds the localized labels and endpoints of the WebAuthn devices page and
// returns the localized "Never" label used for credentials without a last-use time.
func (h *FrontendHandler) applyWebAuthnDevicesPageLabels(ctx *gin.Context, data gin.H) string {
	never := frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Never")

	data["Title"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Security Keys (WebAuthn)")
	data["RegisteredDevices"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Registered Devices")
	data["DeviceName"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Device name")
	data["DeviceID"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Device ID")
	data["NoDevicesFound"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "No registered security keys found.")
	data["LastUsed"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Last used")
	data["Never"] = never
	data["Rename"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Rename")
	data["Save"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Save")
	data["Cancel"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Cancel")
	data["Delete"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Delete")
	data["DeleteConfirm"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Are you sure you want to delete this security key?")
	data["AddDevice"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Add new security key")
	data["BackTo2FA"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Back to 2FA Overview")
	data["UnnamedDevice"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Unnamed device")
	data["RegisteredFor"] = frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, "Registered for")
	data["BackTo2FAEndpoint"] = localizedPath(ctx, frontendSelfServiceHomePath)
	data["AddDeviceEndpoint"] = localizedPath(ctx, definitions.MFARoot+"/webauthn/register")

	return never
}

// webAuthnDeviceRows lists the user's credentials with their localized rename and delete endpoints.
// never is the localized label for a credential that was never used; a nil user yields no rows.
func webAuthnDeviceRows(ctx *gin.Context, user *backend.User, never string) []webAuthnDeviceRow {
	if user == nil {
		return nil
	}

	var devices []webAuthnDeviceRow

	for _, cred := range user.Credentials {
		lastUsed := never
		if !cred.LastUsed.IsZero() {
			lastUsed = cred.LastUsed.Format("2006-01-02 15:04:05")
		}

		encodedID := mfa.WebAuthnDeviceID(cred.ID)
		devices = append(devices, webAuthnDeviceRow{
			Name:           strings.TrimSpace(cred.Name),
			ID:             encodedID,
			LastUsed:       lastUsed,
			RelyingParty:   cred.RPID,
			Foreign:        !user.RelyingParty.Owns(&cred),
			NameEndpoint:   localizedPath(ctx, definitions.MFARoot+"/webauthn/device/"+encodedID+"/name"),
			DeleteEndpoint: localizedPath(ctx, definitions.MFARoot+"/webauthn/device/"+encodedID),
		})
	}

	return devices
}

// DeleteWebAuthnDevice removes a specific WebAuthn credential for the user.
func (h *FrontendHandler) DeleteWebAuthnDevice(ctx *gin.Context) {
	spanCtx, sp := h.tracer.Start(ctx.Request.Context(), "frontend.delete_webauthn_device")
	requestScope := util.NewHTTPRequestContextScope(spanCtx, &ctx.Request)

	defer requestScope.Restore()
	defer sp.End()

	if !h.authorizeCanonicalSelfServiceCaller(ctx, nil) {
		return
	}

	decodedID, ok := h.webAuthnDeviceID(ctx)
	if !ok {
		return
	}

	_, _, userData, _, err := h.canonicalSelfServiceBackend(ctx)
	if err != nil || userData == nil || userData.AuthState == nil || userData.WebAuthnUser == nil {
		h.renderErrorModal(ctx, notLoggedInMessage)

		return
	}

	targetIndex := findWebAuthnCredentialIndex(userData.WebAuthnUser, decodedID)
	if targetIndex == -1 {
		h.renderErrorModal(ctx, "Credential not found")

		return
	}

	targetCred := userData.WebAuthnUser.Credentials[targetIndex]
	if !userData.WebAuthnUser.RelyingParty.Owns(&targetCred) {
		h.renderErrorModal(ctx, foreignWebAuthnCredentialMessage)

		return
	}

	if err := h.deleteCanonicalWebAuthnCredential(userData.AuthState, &targetCred); err != nil {
		sp.RecordError(err)
		h.renderErrorModalWithErr(ctx, "Failed to delete credential", err)

		return
	}

	if userData.UsesRemoteWebAuthnAuthority() {
		h.finishRemoteWebAuthnAuthorityChange(userData)
		redirectWebAuthnDevices(ctx)

		return
	}

	h.finishLocalWebAuthnDeviceDelete(ctx, userData)
}

// webAuthnDeviceID decodes the URL credential ID for WebAuthn device mutations.
func (h *FrontendHandler) webAuthnDeviceID(ctx *gin.Context) ([]byte, bool) {
	id := ctx.Param("id")
	if id == "" {
		h.renderErrorModal(ctx, "Missing device ID")

		return nil, false
	}

	decodedID, err := mfa.ParseWebAuthnDeviceID(id)
	if err != nil {
		h.renderErrorModal(ctx, "Invalid device ID")

		return nil, false
	}

	return decodedID, true
}

// finishLocalWebAuthnDeviceDelete invalidates stale credential versions before refreshing the list.
func (h *FrontendHandler) finishLocalWebAuthnDeviceDelete(ctx *gin.Context, userData *UserBackendData) {
	h.finishRemoteWebAuthnAuthorityChange(userData)
	redirectWebAuthnDevices(ctx)
}

// UpdateWebAuthnDeviceName renames a specific WebAuthn credential for the user.
func (h *FrontendHandler) UpdateWebAuthnDeviceName(ctx *gin.Context) {
	spanCtx, sp := h.tracer.Start(ctx.Request.Context(), "frontend.update_webauthn_device_name")
	requestScope := util.NewHTTPRequestContextScope(spanCtx, &ctx.Request)

	defer requestScope.Restore()
	defer sp.End()

	decodedID, name, ok := h.webAuthnDeviceNameUpdate(ctx)
	if !ok {
		return
	}

	mutation := &mfaSelfServiceStepUpMutation{
		webAuthnCredentialID: ctx.Param("id"),
		webAuthnDeviceName:   name,
	}
	if !h.authorizeCanonicalSelfServiceCaller(ctx, mutation) {
		return
	}

	_, _, userData, _, err := h.canonicalSelfServiceBackend(ctx)
	if err != nil {
		sp.RecordError(err)
		h.renderWebAuthnDeviceNameUpdateFailure(ctx, &webAuthnDeviceNameUpdateFailure{
			err: err, message: notLoggedInMessage,
		})

		return
	}

	if failure := h.applyWebAuthnDeviceNameUpdate(ctx, decodedID, name, userData); failure != nil {
		if failure.err != nil {
			sp.RecordError(failure.err)
		}

		h.renderWebAuthnDeviceNameUpdateFailure(ctx, failure)

		return
	}

	redirectWebAuthnDevices(ctx)
}

// webAuthnDeviceNameUpdateFailure carries a public message and optional internal cause.
type webAuthnDeviceNameUpdateFailure struct {
	err     error
	message string
}

func (h *FrontendHandler) applyWebAuthnDeviceNameUpdate(
	ctx *gin.Context,
	decodedID []byte,
	name string,
	userData *UserBackendData,
) *webAuthnDeviceNameUpdateFailure {
	if userData == nil {
		return &webAuthnDeviceNameUpdateFailure{message: notLoggedInMessage}
	}

	if userData.WebAuthnUser == nil || userData.AuthState == nil {
		return &webAuthnDeviceNameUpdateFailure{message: "User not found"}
	}

	targetIndex := findWebAuthnCredentialIndex(userData.WebAuthnUser, decodedID)
	if targetIndex == -1 {
		return &webAuthnDeviceNameUpdateFailure{message: "Credential not found"}
	}

	oldCredential := userData.WebAuthnUser.Credentials[targetIndex]
	if !userData.WebAuthnUser.RelyingParty.Owns(&oldCredential) {
		return &webAuthnDeviceNameUpdateFailure{message: foreignWebAuthnCredentialMessage}
	}

	newCredential := oldCredential
	newCredential.Name = name

	if err := h.updateCanonicalWebAuthnCredential(userData.AuthState, &oldCredential, &newCredential); err != nil {
		return &webAuthnDeviceNameUpdateFailure{err: err, message: "Failed to update credential"}
	}

	if userData.UsesRemoteWebAuthnAuthority() {
		h.finishRemoteWebAuthnAuthorityChange(userData)

		return nil
	}

	h.finishLocalWebAuthnDeviceNameUpdate(ctx, userData, targetIndex, name)

	return nil
}

// renderWebAuthnDeviceNameUpdateFailure renders an interactive rename failure.
func (h *FrontendHandler) renderWebAuthnDeviceNameUpdateFailure(
	ctx *gin.Context,
	failure *webAuthnDeviceNameUpdateFailure,
) {
	if failure == nil {
		return
	}

	if failure.err != nil {
		h.renderErrorModalWithErr(ctx, failure.message, failure.err)

		return
	}

	h.renderErrorModal(ctx, failure.message)
}

// renderPendingWebAuthnDeviceNameError renders post-MFA continuation failures for browser and JSON transports.
func (h *FrontendHandler) renderPendingWebAuthnDeviceNameError(ctx *gin.Context, message string, err error) {
	if strings.Contains(ctx.GetHeader("Content-Type"), "application/json") {
		ctx.JSON(http.StatusInternalServerError, gin.H{
			frontChannelLogoutTaskStatusError: frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, message),
		})

		return
	}

	h.renderWebAuthnDeviceNameUpdateFailure(ctx, &webAuthnDeviceNameUpdateFailure{err: err, message: message})
}

// webAuthnDeviceNameUpdate validates form input for renaming a WebAuthn credential.
func (h *FrontendHandler) webAuthnDeviceNameUpdate(ctx *gin.Context) ([]byte, string, bool) {
	decodedID, ok := h.webAuthnDeviceID(ctx)
	if !ok {
		return nil, "", false
	}

	name := strings.TrimSpace(ctx.PostForm("name"))
	if name == "" {
		h.renderErrorModal(ctx, "Missing device name")

		return nil, "", false
	}

	if len([]rune(name)) > webAuthnDeviceNameMaxRunes {
		h.renderErrorModal(ctx, "Invalid device name")

		return nil, "", false
	}

	return decodedID, name, true
}

// findWebAuthnCredentialIndex returns the index of a credential by raw ID.
func findWebAuthnCredentialIndex(user *backend.User, decodedID []byte) int {
	return slices.IndexFunc(user.Credentials, func(credential mfa.PersistentCredential) bool {
		return bytes.Equal(credential.ID, decodedID)
	})
}

// finishLocalWebAuthnDeviceNameUpdate persists a local WebAuthn credential rename.
func (h *FrontendHandler) finishLocalWebAuthnDeviceNameUpdate(
	ctx *gin.Context,
	userData *UserBackendData,
	targetIndex int,
	name string,
) {
	userData.WebAuthnUser.Credentials[targetIndex].Name = name
	_ = backend.SaveWebAuthnToRedis(ctx.Request.Context(), h.deps.Logger, h.deps.Cfg, h.deps.Redis, h.webAuthnCacheTenant(), userData.WebAuthnUser, h.deps.Cfg.GetServer().GetTimeouts().GetRedisWrite())

	userData.AuthState.PurgeCacheFor(userData.Username)
}

// finishRemoteWebAuthnAuthorityChange invalidates local cache after an authority-owned mutation.
func (h *FrontendHandler) finishRemoteWebAuthnAuthorityChange(userData *UserBackendData) {
	if err := userData.AuthState.DropCachedWebAuthnUsers(userData.UniqueUserID); err != nil {
		level.Error(h.deps.Logger).Log(definitions.LogKeyMsg, "WebAuthn cache invalidation failed", definitions.LogKeyError, err)
	}

	userData.AuthState.PurgeCacheFor(userData.Username)
}

// redirectWebAuthnDevices returns browser and HTMX callers to the localized device list.
func redirectWebAuthnDevices(ctx *gin.Context) {
	redirectCanonicalBrowserMutation(ctx, localizedPath(ctx, frontendWebAuthnDevicesPath))
}

// renderUnavailableMFAError explains an unsatisfied method policy without exposing account or flow data.
func (h *FrontendHandler) renderUnavailableMFAError(ctx *gin.Context) {
	const reason = "no_eligible_mfa_method"

	if h.deps != nil && h.deps.Logger != nil {
		h.deps.Logger.Warn("MFA policy cannot be satisfied by enrolled methods", "reason", reason)
	}

	h.renderFrontendError(ctx, frontendErrorPage{
		code:    reason,
		title:   "Authentication method unavailable",
		message: "No registered authentication method meets this application's requirements. Please contact your administrator.",
		status:  http.StatusConflict,
	})
}
