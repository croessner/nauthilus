package idp

import (
	"net/http"
	"strings"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/idp"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/gin-gonic/gin"
)

// UserBackendData encapsulates information about a user's MFA status and backend data.
type UserBackendData struct {
	Username         string
	DisplayName      string
	UniqueUserID     string
	HaveTOTP         bool
	NumRecoveryCodes int
	HaveWebAuthn     bool
	WebAuthnUser     *backend.User
	AuthState        *core.AuthState
}

// UsesRemoteWebAuthnAuthority reports whether WebAuthn writes must stay authority-owned.
func (d *UserBackendData) UsesRemoteWebAuthnAuthority() bool {
	if d == nil || d.AuthState == nil {
		return false
	}

	return d.AuthState.Runtime.UsedPassDBBackend == definitions.BackendRemote ||
		!d.AuthState.Runtime.RemoteBackendRef.IsZero()
}

type webAuthnCredentialProvider interface {
	GetWebAuthnCredentials() ([]mfa.PersistentCredential, error)
}

type selectedBackendWebAuthnProvider struct {
	state *core.AuthState
}

// newBackendDataLookupRequest maps one bounded protocol context to the shared IdP application request.
func newBackendDataLookupRequest(
	username string,
	backendRef core.RemoteBackendRef,
	protocolContext core.IDPMFAProtocolContext,
) idp.MFAIdentityLookupRequest {
	return idp.MFAIdentityLookupRequest{
		ProtocolContext: protocolContext.Request,
		BackendRef:      backendRef,
		Username:        username,
		Protocol:        protocolContext.Protocol,
		OIDCClientID:    protocolContext.OIDCClientID,
		SAMLEntityID:    protocolContext.SAMLEntityID,
	}
}

// backendDataProtocolContext maps only protocol facts from a typed flow state.
func backendDataProtocolContext(
	state *flowdomain.State,
	fallbackProtocol string,
) core.IDPMFAProtocolContext {
	result := core.IDPMFAProtocolContext{Protocol: fallbackProtocol}
	if state == nil {
		return result
	}

	result.Protocol = flowIdentityProtocol(state)

	result.Request = flowIDPRequestContext(state)

	switch state.Protocol {
	case flowdomain.FlowProtocolOIDC:
		result.OIDCClientID = state.Metadata[flowdomain.FlowMetadataClientID]
	case flowdomain.FlowProtocolSAML:
		result.SAMLEntityID = state.Metadata[flowdomain.FlowMetadataSAMLEntityID]
	case flowdomain.FlowProtocolInternal:
	}

	return result
}

// flowIDPRequestContext returns the protocol request that a flow carries into backend lookups: grant type, redirect
// URI and requested scopes. It names no flow; login records add the flow reference themselves (idpRequestContext).
func flowIDPRequestContext(state *flowdomain.State) core.IDPRequestContext {
	return core.IDPRequestContext{
		GrantType:       state.GrantType,
		RedirectURI:     state.Metadata[flowdomain.FlowMetadataRedirectURI],
		RequestedScopes: strings.Fields(state.Metadata[flowdomain.FlowMetadataScope]),
	}
}

func (p selectedBackendWebAuthnProvider) GetWebAuthnCredentials() ([]mfa.PersistentCredential, error) {
	if p.state == nil {
		return nil, errors.ErrUnknownDatabaseBackend
	}

	return p.state.GetWebAuthnCredentialsFromSelectedBackend()
}

// GetUserBackendData performs backend lookups and returns encapsulated user data.
func (h *FrontendHandler) GetUserBackendData(ctx *gin.Context) (*UserBackendData, error) {
	username := h.backendDataUsername(ctx)
	if username == "" {
		return nil, nil
	}

	return h.getUserBackendDataForIdentity(
		ctx,
		newBackendDataLookupRequest(
			username,
			core.RemoteBackendRef{},
			core.IDPMFAProtocolContext{Protocol: definitions.ProtoIDP},
		),
	)
}

// getUserBackendDataForIdentity performs a no-auth lookup for one identity and
// materializes only the specialized state needed by MFA backend operations.
func (h *FrontendHandler) getUserBackendDataForIdentity(
	ctx *gin.Context,
	request idp.MFAIdentityLookupRequest,
) (*UserBackendData, error) {
	lookupCtx, restore := backendDataLookupContext(ctx)
	defer restore()

	lookup, err := idp.NewNauthilusIDP(h.deps).LookupMFAIdentity(lookupCtx, request)
	if err != nil {
		return nil, err
	}

	data := newUserBackendData(lookup.User, lookup.AuthState)

	if err = h.applyBackendMFAData(lookupCtx, data, lookup.AuthState); err != nil {
		return nil, err
	}

	h.scopeBackendDataWebAuthn(lookupCtx, data)

	return data, nil
}

// foreignWebAuthnCredentialMessage explains why the portal refuses to change a passkey of another relying party.
const foreignWebAuthnCredentialMessage = "This security key belongs to another sign-in domain and can only be managed there."

// webAuthnRelyingParty returns the WebAuthn relying party that serves ctx.
func (h *FrontendHandler) webAuthnRelyingParty(ctx *gin.Context) mfa.RelyingPartyScope {
	if h.webAuthnRelyingPartyResolver != nil {
		return h.webAuthnRelyingPartyResolver(ctx)
	}

	if ctx == nil || ctx.Request == nil {
		return ""
	}

	return core.WebAuthnRelyingPartyScope(ctx.Request.Context())
}

// scopeWebAuthnUser scopes user to the relying party that serves ctx and reports whether the user holds a passkey
// usable there. Tenants that share a user backend share its stored credentials, so only owned ones count.
func (h *FrontendHandler) scopeWebAuthnUser(ctx *gin.Context, user *backend.User) bool {
	if user == nil {
		return false
	}

	user.RelyingParty = h.webAuthnRelyingParty(ctx)

	return user.HasOwnedCredentials()
}

// scopeBackendDataWebAuthn limits the WebAuthn state of data to the relying party that serves ctx. The full
// credential list stays available for display, so the portal can label passkeys of other tenants.
func (h *FrontendHandler) scopeBackendDataWebAuthn(ctx *gin.Context, data *UserBackendData) {
	if data == nil || data.WebAuthnUser == nil {
		return
	}

	data.HaveWebAuthn = h.scopeWebAuthnUser(ctx, data.WebAuthnUser) && data.HaveWebAuthn
}

// backendDataLookupContext prevents no-auth backend-data lookups from parsing
// the body of the request that triggered the lookup, such as a WebAuthn finish
// JSON payload that has already been consumed by the assertion verifier.
func backendDataLookupContext(ctx *gin.Context) (*gin.Context, func()) {
	restore := func() {}
	if ctx == nil || ctx.Request == nil {
		return ctx, restore
	}

	contentType := ctx.GetHeader("Content-Type")
	if ctx.Request.Method != http.MethodPost ||
		!strings.HasPrefix(contentType, "application/json") && !strings.HasPrefix(contentType, "application/cbor") {
		return ctx, restore
	}

	originalRequest := ctx.Request
	originalMutationDisabled := ctx.GetBool(definitions.CtxPluginResponseMutationDisabledKey)
	request := originalRequest.Clone(originalRequest.Context())
	request.Method = http.MethodGet
	request.Body = http.NoBody
	request.ContentLength = 0
	request.Header = request.Header.Clone()
	request.Header.Del("Content-Type")
	ctx.Request = request
	ctx.Set(definitions.CtxPluginResponseMutationDisabledKey, true)

	restore = func() {
		ctx.Request = originalRequest
		ctx.Set(definitions.CtxPluginResponseMutationDisabledKey, originalMutationDisabled)
	}

	return ctx, restore
}

// backendDataUsername resolves the backend-data username from canonical state or bearer token.
func (h *FrontendHandler) backendDataUsername(ctx *gin.Context) string {
	if session := cookie.GetCanonicalSession(ctx); session != nil {
		if identity, authenticated := session.Identity(); authenticated {
			return identity.Account
		}
	}

	return h.backendDataUsernameFromBearer(ctx)
}

// backendDataUsernameFromBearer resolves the subject claim from a bearer token.
func (h *FrontendHandler) backendDataUsernameFromBearer(ctx *gin.Context) string {
	tokenString, ok := strings.CutPrefix(ctx.GetHeader("Authorization"), "Bearer ")
	if !ok {
		return ""
	}

	idpInstance := idp.NewNauthilusIDP(h.deps)

	claims, err := idpInstance.ValidateToken(ctx.Request.Context(), tokenString)
	if err != nil {
		return ""
	}

	sub, ok := claims["sub"].(string)
	if !ok {
		return ""
	}

	return sub
}

// newUserBackendData creates the backend-data DTO from an admitted detached identity.
func newUserBackendData(user *backend.User, authState *core.AuthState) *UserBackendData {
	if user == nil {
		return nil
	}

	return &UserBackendData{
		Username:     user.Name,
		DisplayName:  user.DisplayName,
		UniqueUserID: user.ID,
		AuthState:    authState,
	}
}

// applyBackendMFAData fills MFA state from public backends or legacy AuthState fields.
func (h *FrontendHandler) applyBackendMFAData(
	ctx *gin.Context,
	data *UserBackendData,
	authState *core.AuthState,
) error {
	loadedPublicMFA, err := h.applyPublicMFAState(ctx, data, authState)
	if err != nil {
		return err
	}

	if loadedPublicMFA {
		return nil
	}

	return h.applyLegacyBackendMFAData(ctx, data, authState)
}

// applyLegacyBackendMFAData fills MFA state from legacy AuthState getters. A failed WebAuthn credential lookup is
// returned, so callers never mistake it for a user without passkeys.
func (h *FrontendHandler) applyLegacyBackendMFAData(
	ctx *gin.Context,
	data *UserBackendData,
	authState *core.AuthState,
) error {
	if secret, ok := authState.GetTOTPSecretOk(); ok && secret != "" {
		data.HaveTOTP = true
	}

	codes := authState.GetTOTPRecoveryCodes()
	data.NumRecoveryCodes = len(codes)

	return h.resolveWebAuthnUser(ctx, data, selectedBackendWebAuthnProvider{state: authState})
}

func (h *FrontendHandler) applyPublicMFAState(ctx *gin.Context, data *UserBackendData, authState *core.AuthState) (bool, error) {
	if h == nil || data == nil || authState == nil {
		return false, nil
	}

	provider, ok := h.publicMFAStateProvider(authState)
	if !ok {
		return false, nil
	}

	state, err := provider.GetPublicMFAState(authState, true)
	if err != nil {
		return true, err
	}

	data.HaveTOTP = state.HasTOTP
	data.NumRecoveryCodes = state.RecoveryCodeCount
	data.HaveWebAuthn = state.HasWebAuthn && len(state.WebAuthnCredentials) > 0

	if data.HaveWebAuthn {
		user := &backend.User{
			ID:          data.UniqueUserID,
			Name:        data.Username,
			DisplayName: data.DisplayName,
			Credentials: state.WebAuthnCredentials,
		}
		data.WebAuthnUser = user

		if data.UniqueUserID != "" {
			return true, backend.SaveWebAuthnToRedis(
				ctx.Request.Context(),
				h.deps.Logger,
				h.deps.Cfg,
				h.deps.Redis,
				h.webAuthnCacheTenant(),
				user,
				h.deps.Cfg.GetServer().GetRedis().GetPosCacheTTL(),
			)
		}

		return true, nil
	}

	if data.UniqueUserID != "" {
		return true, backend.DeleteWebAuthnFromRedis(ctx.Request.Context(), h.deps.Logger, h.deps.Cfg, h.deps.Redis, h.webAuthnCacheTenant(), data.UniqueUserID)
	}

	return true, nil
}

func (h *FrontendHandler) publicMFAStateProvider(authState *core.AuthState) (core.PublicMFAStateProvider, bool) {
	if authState == nil {
		return nil, false
	}

	manager := authState.GetBackendManager(authState.Runtime.UsedPassDBBackend, authState.Runtime.BackendName)
	if manager == nil {
		return nil, false
	}

	provider, ok := manager.(core.PublicMFAStateProvider)

	return provider, ok
}

// resolveWebAuthnUser resolves WebAuthn credentials from cache or backend state. It returns the error of a failed
// backend lookup; a user without stored credentials is not an error.
func (h *FrontendHandler) resolveWebAuthnUser(
	ctx *gin.Context,
	data *UserBackendData,
	provider webAuthnCredentialProvider,
) error {
	if data == nil || provider == nil {
		return nil
	}

	if h.applyCachedWebAuthnUser(ctx, data) {
		return nil
	}

	credentials, err := provider.GetWebAuthnCredentials()
	if err != nil {
		return err
	}

	if len(credentials) == 0 {
		return nil
	}

	user := backendDataWebAuthnUser(data, credentials)
	data.WebAuthnUser = user
	data.HaveWebAuthn = true

	if data.UniqueUserID == "" {
		return nil
	}

	h.cacheWebAuthnUser(ctx, user)

	return nil
}

// webAuthnCacheTenant returns the tenant whose WebAuthn user cache this handler reads and writes: the tenant of its
// configuration view.
func (h *FrontendHandler) webAuthnCacheTenant() string {
	if h.deps == nil || h.deps.Cfg == nil {
		return config.DefaultTenantName
	}

	return h.deps.Cfg.GetIDP().TenantName()
}

// applyCachedWebAuthnUser loads WebAuthn credentials from Redis when available.
func (h *FrontendHandler) applyCachedWebAuthnUser(ctx *gin.Context, data *UserBackendData) bool {
	if data.UniqueUserID == "" {
		return false
	}

	user, err := backend.GetWebAuthnFromRedis(ctx.Request.Context(), h.deps.Cfg, h.deps.Logger, h.deps.Redis, h.webAuthnCacheTenant(), data.UniqueUserID)
	if err != nil || user == nil {
		return false
	}

	data.WebAuthnUser = user
	data.HaveWebAuthn = len(user.WebAuthnCredentials()) > 0

	return data.HaveWebAuthn
}

// backendDataWebAuthnUser creates a backend user for WebAuthn credential state.
func backendDataWebAuthnUser(data *UserBackendData, credentials []mfa.PersistentCredential) *backend.User {
	return &backend.User{
		ID:          data.UniqueUserID,
		Name:        data.Username,
		DisplayName: data.DisplayName,
		Credentials: credentials,
	}
}

// cacheWebAuthnUser stores resolved WebAuthn credentials in Redis best-effort.
func (h *FrontendHandler) cacheWebAuthnUser(ctx *gin.Context, user *backend.User) {
	if err := backend.SaveWebAuthnToRedis(
		ctx.Request.Context(),
		h.deps.Logger,
		h.deps.Cfg,
		h.deps.Redis,
		h.webAuthnCacheTenant(),
		user,
		h.deps.Cfg.GetServer().GetRedis().GetPosCacheTTL(),
	); err != nil {
		level.Warn(h.deps.Logger).Log(
			definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
			definitions.LogKeyMsg, "Failed to cache WebAuthn backend user data",
			definitions.LogKeyError, err,
		)
	}
}

// purgeMFACacheOnSuccess invalidates the canonical lookup account after a successful MFA write.
func (d *UserBackendData) purgeMFACacheOnSuccess(err *error) {
	if *err == nil {
		d.AuthState.PurgeCacheFor(d.Username)
	}
}
