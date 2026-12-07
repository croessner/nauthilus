// Copyright (C) 2024 Christian Roessner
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

package mfa_backchannel

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	servererrors "github.com/croessner/nauthilus/v4/server/errors"
	handlerdeps "github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/gin-gonic/gin"
)

// Handler exposes MFA and WebAuthn backchannel endpoints for the Lua proxy backend and other management clients. It
// changes MFA state in Lua, LDAP and native plugin backends.
// These endpoints are protected by the backchannel auth middleware (Basic/JWT).
type Handler struct {
	deps *handlerdeps.Deps
}

// New constructs the backchannel handler with injected dependencies.
func New(deps *handlerdeps.Deps) *Handler {
	return &Handler{deps: deps}
}

// Register provides the exported Register method.
func (h *Handler) Register(router gin.IRouter) {
	group := router.Group("/mfa-backchannel")
	mfaWrite := oidcbearer.RequireAnyScope(definitions.ScopeMFAWrite, definitions.ScopeAdmin)
	webauthnRead := oidcbearer.RequireAnyScope(definitions.ScopeWebAuthnRead, definitions.ScopeAdmin)
	webauthnWrite := oidcbearer.RequireAnyScope(definitions.ScopeWebAuthnWrite, definitions.ScopeAdmin)

	group.POST("/totp", mfaWrite, h.AddTOTP)
	group.DELETE("/totp", mfaWrite, h.DeleteTOTP)
	group.POST("/totp/recovery-codes", mfaWrite, h.AddRecoveryCodes)
	group.DELETE("/totp/recovery-codes", mfaWrite, h.DeleteRecoveryCodes)

	group.GET("/webauthn/credential", webauthnRead, h.GetWebAuthnCredential)
	group.POST("/webauthn/credential", webauthnWrite, h.SaveWebAuthnCredential)
	group.PUT("/webauthn/credential", webauthnWrite, h.UpdateWebAuthnCredential)
	group.DELETE("/webauthn/credential", webauthnWrite, h.DeleteWebAuthnCredential)

	group.POST("/webauthn/devices/list", webauthnRead, h.ListWebAuthnDevices)
	group.DELETE("/webauthn/devices", webauthnWrite, h.DeleteWebAuthnDevices)
}

type backendRequest struct {
	Backend           string `json:"backend"`
	BackendName       string `json:"backend_name"`
	ExternalSessionID string `json:"external_session_id"`
}

type totpRequest struct {
	backendRequest
	Username   string `json:"username"`
	TOTPSecret string `json:"totp_secret"`
}

type recoveryCodesRequest struct {
	backendRequest
	Username string   `json:"username"`
	Codes    []string `json:"codes"`
}

type webauthnRequest struct {
	backendRequest
	Username      string `json:"username"`
	Credential    string `json:"credential"`
	OldCredential string `json:"old_credential"`
}

type mfaBackendSelection struct {
	backendRef core.RemoteBackendRef
	name       string
	backend    definitions.Backend
}

// errMFABackchannelTenantInvalid is returned when a request names an unknown tenant or one its engine does not serve.
var errMFABackchannelTenantInvalid = errors.New(mfaBackchannelTenantInvalid)

// errMFABackchannelBackendUnsupported reports a backend type the management API cannot mutate; it is a client error.
var errMFABackchannelBackendUnsupported = errors.New("unsupported backend")

// buildAuthState admits the target identity of tenant and adds only operation-specific external-session context.
func (h *Handler) buildAuthState(
	ctx *gin.Context,
	selection mfaBackendSelection,
	tenant string,
	username string,
	externalSessionID string,
) (*core.AuthState, error) {
	if h.deps == nil {
		return nil, errors.New("handler dependencies are missing")
	}

	lookup, err := idp.NewNauthilusIDP(h.deps).LookupMFAIdentity(ctx, idp.MFAIdentityLookupRequest{
		BackendRef: selection.backendRef,
		Username:   username,
		Protocol:   definitions.ProtoIDP,
		Tenant:     tenant,
	})
	if err != nil {
		return nil, err
	}

	if lookup.User == nil || lookup.AuthState == nil || lookup.User.Name != strings.TrimSpace(username) {
		return nil, errors.New("MFA backchannel identity binding mismatch")
	}

	if !selection.matches(lookup.AuthState) {
		return nil, errors.New("MFA backchannel backend binding mismatch")
	}

	lookup.AuthState.ApplyContextData(core.NewAuthContext(core.WithExternalSessionID(externalSessionID)))

	return lookup.AuthState, nil
}

// newMFABackendSelection normalizes the explicit mutation target before identity admission.
func newMFABackendSelection(backendType string, backendName string) (mfaBackendSelection, error) {
	name := strings.TrimSpace(backendName)
	if name == "" {
		name = definitions.DefaultBackendName
	}

	typeName := strings.ToLower(strings.TrimSpace(backendType))
	if typeName == "" {
		typeName = definitions.BackendLuaName
	}

	backend, ok := mfaMutableBackends[typeName]
	if !ok {
		return mfaBackendSelection{}, errMFABackchannelBackendUnsupported
	}

	return mfaBackendSelection{
		backendRef: core.RemoteBackendRef{Type: typeName, Name: name, Protocol: definitions.ProtoIDP},
		name:       name,
		backend:    backend,
	}, nil
}

// mfaMutableBackends lists the backend kinds whose MFA state the management API changes. Lua is the default.
var mfaMutableBackends = map[string]definitions.Backend{
	definitions.BackendLuaName:    definitions.BackendLua,
	definitions.BackendLDAPName:   definitions.BackendLDAP,
	definitions.BackendPluginName: definitions.BackendPlugin,
}

// matches reports whether application admission resolved the exact requested mutation backend.
func (s mfaBackendSelection) matches(authState *core.AuthState) bool {
	if authState == nil || authState.Runtime.UsedPassDBBackend != s.backend {
		return false
	}

	return authState.EffectiveBackendName() == s.name
}

// requestTenant resolves the tenant of a management request like an auth request: the tenant header, else the
// listener default, else the default tenant. A Host-bound engine keeps its own tenant.
func (h *Handler) requestTenant(ctx *gin.Context) (string, error) {
	if h.deps == nil || h.deps.Cfg == nil {
		return "", nil
	}

	tenant, ok := tenancy.ResolveHTTP(ctx, h.deps.Cfg)
	if !ok {
		return "", errMFABackchannelTenantInvalid
	}

	return tenant, nil
}

// resolveBackend admits the identity in the request tenant and returns only its exact selected backend manager.
func (h *Handler) resolveBackend(ctx *gin.Context, backendType string, backendName string, username string, externalSessionID string) (core.BackendManager, *core.AuthState, error) {
	tenant, err := h.requestTenant(ctx)
	if err != nil {
		return nil, nil, err
	}

	selection, err := newMFABackendSelection(backendType, backendName)
	if err != nil {
		return nil, nil, err
	}

	authState, err := h.buildAuthState(ctx, selection, tenant, username, externalSessionID)
	if err != nil {
		return nil, nil, err
	}

	manager := authState.GetBackendManager(selection.backend, selection.name)
	if manager == nil {
		return nil, nil, errors.New("MFA backchannel backend unavailable")
	}

	return manager, authState, nil
}

// admitTarget resolves the target identity and its backend manager. On failure it writes the response itself and
// returns false: 400 for an invalid tenant or an unsupported backend type, 500 otherwise.
func (h *Handler) admitTarget(ctx *gin.Context, backendType string, backendName string, username string, externalSessionID string) (core.BackendManager, *core.AuthState, bool) {
	mgr, authState, err := h.resolveBackend(ctx, backendType, backendName, username, externalSessionID)
	if err == nil {
		return mgr, authState, true
	}

	status := http.StatusInternalServerError
	if errors.Is(err, errMFABackchannelTenantInvalid) || errors.Is(err, errMFABackchannelBackendUnsupported) {
		status = http.StatusBadRequest
	}

	ctx.JSON(status, gin.H{mfaBackchannelResponseKeyError: err.Error()})

	return nil, nil, false
}

// parseCredential decodes a credential and keeps its raw JSON.
func parseCredential(raw string) (*mfa.PersistentCredential, error) {
	var credential mfa.PersistentCredential
	if err := json.Unmarshal([]byte(raw), &credential); err != nil {
		return nil, err
	}

	return &credential, nil
}

// AddTOTP provides the exported AddTOTP method.
func (h *Handler) AddTOTP(ctx *gin.Context) {
	executeMFAMutation(h, ctx,
		func(p totpRequest) string {
			if p.Username == "" || p.TOTPSecret == "" {
				return "username and totp_secret are required"
			}

			return ""
		},
		func(mgr core.BackendManager, auth *core.AuthState, p totpRequest) error {
			return mgr.AddTOTPSecret(auth, core.NewTOTPSecret(p.TOTPSecret))
		},
	)
}

// mfaPayload is implemented by request types that carry backend routing and username information.
type mfaPayload interface {
	getBackend() string
	getBackendName() string
	getUsername() string
	getExternalSessionID() string
}

func (r totpRequest) getBackend() string                    { return r.Backend }
func (r totpRequest) getBackendName() string                { return r.BackendName }
func (r totpRequest) getUsername() string                   { return r.Username }
func (r totpRequest) getExternalSessionID() string          { return r.ExternalSessionID }
func (r recoveryCodesRequest) getBackend() string           { return r.Backend }
func (r recoveryCodesRequest) getBackendName() string       { return r.BackendName }
func (r recoveryCodesRequest) getUsername() string          { return r.Username }
func (r recoveryCodesRequest) getExternalSessionID() string { return r.ExternalSessionID }
func (r webauthnRequest) getBackend() string                { return r.Backend }
func (r webauthnRequest) getBackendName() string            { return r.BackendName }
func (r webauthnRequest) getUsername() string               { return r.Username }
func (r webauthnRequest) getExternalSessionID() string      { return r.ExternalSessionID }

// bindMFARequest binds and validates the JSON payload and admits its identity in the selected backend. It answers the
// request itself and reports false when the caller must stop.
// The validate function performs payload-specific checks (return error message or empty string).
func bindMFARequest[T mfaPayload](
	h *Handler,
	ctx *gin.Context,
	validate func(T) string,
) (T, core.BackendManager, *core.AuthState, bool) {
	var payload T

	if err := ctx.ShouldBindJSON(&payload); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{mfaBackchannelResponseKeyError: mfaBackchannelInvalidJSON})

		return payload, nil, nil, false
	}

	if msg := validate(payload); msg != "" {
		ctx.JSON(http.StatusBadRequest, gin.H{mfaBackchannelResponseKeyError: msg})

		return payload, nil, nil, false
	}

	mgr, authState, ok := h.admitTarget(ctx, payload.getBackend(), payload.getBackendName(), payload.getUsername(), payload.getExternalSessionID())
	if !ok {
		return payload, nil, nil, false
	}

	return payload, mgr, authState, true
}

// executeMFAOp binds and admits the request through bindMFARequest and executes the operation.
// The operate function receives the resolved backend manager, auth state, and the original payload.
func executeMFAOp[T mfaPayload](
	h *Handler,
	ctx *gin.Context,
	validate func(T) string,
	operate func(core.BackendManager, *core.AuthState, T) error,
) {
	payload, mgr, authState, ok := bindMFARequest(h, ctx, validate)
	if !ok {
		return
	}

	if err := operate(mgr, authState, payload); err != nil {
		ctx.JSON(mfaOperationStatus(err), gin.H{mfaBackchannelResponseKeyError: err.Error()})

		return
	}

	ctx.JSON(http.StatusOK, gin.H{mfaBackchannelResponseKeyStatus: mfaBackchannelStatusOK})
}

// mfaOperationStatus maps a failed backend operation to its HTTP status: 409 for a backend that owns enrollment and
// refuses caller-selected values, 500 for every other failure.
func mfaOperationStatus(err error) int {
	if errors.Is(err, servererrors.ErrBackendOwnsMFAEnrollment) {
		return http.StatusConflict
	}

	return http.StatusInternalServerError
}

// executeMFAMutation is executeMFAOp for operations that change the MFA state of the identity. A successful change
// purges the cached authentication of the identity, as the IdP and the authority do after their MFA changes.
func executeMFAMutation[T mfaPayload](
	h *Handler,
	ctx *gin.Context,
	validate func(T) string,
	operate func(core.BackendManager, *core.AuthState, T) error,
) {
	executeMFAOp(h, ctx, validate, purgingMFAMutation(operate))
}

// purgingMFAMutation wraps operate so that its success purges the cached authentication of the target identity in
// every tenant. A failed operation leaves the cache alone.
func purgingMFAMutation[T mfaPayload](
	operate func(core.BackendManager, *core.AuthState, T) error,
) func(core.BackendManager, *core.AuthState, T) error {
	return func(mgr core.BackendManager, auth *core.AuthState, payload T) error {
		if err := operate(mgr, auth, payload); err != nil {
			return err
		}

		auth.PurgeCache()

		return nil
	}
}

// requireUsername validates that the username field is present.
func requireUsername[T mfaPayload](p T) string {
	if p.getUsername() == "" {
		return mfaBackchannelUsernameRequired
	}

	return ""
}

// executeWebAuthnOp is a specialization of executeMFAOp for WebAuthn operations that
// need to parse a credential from the payload before calling the backend operation. The validate function must
// refuse a credential parseCredential cannot decode, so parsing never fails after admission. A successful change
// invalidates the cached WebAuthn user of the identity.
func executeWebAuthnOp(
	h *Handler,
	ctx *gin.Context,
	validate func(webauthnRequest) string,
	operate func(core.BackendManager, *core.AuthState, *mfa.PersistentCredential) error,
) {
	executeMFAOp(h, ctx, validate,
		func(mgr core.BackendManager, auth *core.AuthState, p webauthnRequest) error {
			credential, err := parseCredential(p.Credential)
			if err != nil {
				return err
			}

			if err = operate(mgr, auth, credential); err != nil {
				return err
			}

			return auth.InvalidateWebAuthnUser()
		},
	)
}

// DeleteTOTP provides the exported DeleteTOTP method.
func (h *Handler) DeleteTOTP(ctx *gin.Context) {
	executeMFAMutation(h, ctx,
		requireUsername[totpRequest],
		func(mgr core.BackendManager, auth *core.AuthState, _ totpRequest) error {
			return mgr.DeleteTOTPSecret(auth)
		},
	)
}

// AddRecoveryCodes provides the exported AddRecoveryCodes method.
func (h *Handler) AddRecoveryCodes(ctx *gin.Context) {
	executeMFAMutation(h, ctx,
		func(p recoveryCodesRequest) string {
			if p.Username == "" || len(p.Codes) == 0 {
				return "username and codes are required"
			}

			return ""
		},
		func(mgr core.BackendManager, auth *core.AuthState, p recoveryCodesRequest) error {
			return mgr.AddTOTPRecoveryCodes(auth, mfa.NewTOTPRecovery(p.Codes))
		},
	)
}

// DeleteRecoveryCodes provides the exported DeleteRecoveryCodes method.
func (h *Handler) DeleteRecoveryCodes(ctx *gin.Context) {
	executeMFAMutation(h, ctx,
		requireUsername[recoveryCodesRequest],
		func(mgr core.BackendManager, auth *core.AuthState, _ recoveryCodesRequest) error {
			return mgr.DeleteTOTPRecoveryCodes(auth)
		},
	)
}

// GetWebAuthnCredential provides the exported GetWebAuthnCredential method.
func (h *Handler) GetWebAuthnCredential(ctx *gin.Context) {
	username := ctx.Query("username")
	if username == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{mfaBackchannelResponseKeyError: mfaBackchannelUsernameRequired})

		return
	}

	mgr, authState, ok := h.admitTarget(ctx, ctx.Query("backend"), ctx.Query("backend_name"), username, ctx.Query("external_session_id"))
	if !ok {
		return
	}

	credentials, err := mgr.GetWebAuthnCredentials(authState)
	if err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{mfaBackchannelResponseKeyError: err.Error()})

		return
	}

	encoded := make([]string, 0, len(credentials))
	for _, credential := range credentials {
		credBytes, err := json.Marshal(credential)
		if err != nil {
			ctx.JSON(http.StatusInternalServerError, gin.H{mfaBackchannelResponseKeyError: err.Error()})

			return
		}

		encoded = append(encoded, string(credBytes))
	}

	ctx.JSON(http.StatusOK, gin.H{"credentials": encoded})
}

// SaveWebAuthnCredential provides the exported SaveWebAuthnCredential method.
func (h *Handler) SaveWebAuthnCredential(ctx *gin.Context) {
	executeWebAuthnOp(h, ctx,
		validateWebAuthnCredentialPayload,
		func(mgr core.BackendManager, auth *core.AuthState, cred *mfa.PersistentCredential) error {
			return mgr.SaveWebAuthnCredential(auth, cred)
		},
	)
}

// UpdateWebAuthnCredential provides the exported UpdateWebAuthnCredential method.
func (h *Handler) UpdateWebAuthnCredential(ctx *gin.Context) {
	var payload webauthnRequest
	if err := ctx.ShouldBindJSON(&payload); err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{mfaBackchannelResponseKeyError: mfaBackchannelInvalidJSON})

		return
	}

	if payload.Username == "" || payload.Credential == "" || payload.OldCredential == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{mfaBackchannelResponseKeyError: "username, credential, and old_credential are required"})

		return
	}

	mgr, authState, ok := h.admitTarget(ctx, payload.Backend, payload.BackendName, payload.Username, payload.ExternalSessionID)
	if !ok {
		return
	}

	credential, err := parseCredential(payload.Credential)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{mfaBackchannelResponseKeyError: mfaBackchannelCredentialJSONRequired})

		return
	}

	oldCredential, err := parseCredential(payload.OldCredential)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, gin.H{mfaBackchannelResponseKeyError: "old_credential must be valid JSON"})

		return
	}

	if err := mgr.UpdateWebAuthnCredential(authState, oldCredential, credential); err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{mfaBackchannelResponseKeyError: err.Error()})

		return
	}

	if err := authState.InvalidateWebAuthnUser(); err != nil {
		ctx.JSON(http.StatusInternalServerError, gin.H{mfaBackchannelResponseKeyError: err.Error()})

		return
	}

	ctx.JSON(http.StatusOK, gin.H{mfaBackchannelResponseKeyStatus: mfaBackchannelStatusOK})
}

// DeleteWebAuthnCredential provides the exported DeleteWebAuthnCredential method.
func (h *Handler) DeleteWebAuthnCredential(ctx *gin.Context) {
	executeWebAuthnOp(h, ctx,
		validateWebAuthnCredentialPayload,
		func(mgr core.BackendManager, auth *core.AuthState, cred *mfa.PersistentCredential) error {
			return mgr.DeleteWebAuthnCredential(auth, cred)
		},
	)
}

// validateWebAuthnCredentialPayload verifies the shared username and credential requirements, including that the
// credential decodes.
func validateWebAuthnCredentialPayload(payload webauthnRequest) string {
	if payload.Username == "" || payload.Credential == "" {
		return mfaBackchannelUsernameCredentialRequired
	}

	if _, err := parseCredential(payload.Credential); err != nil {
		return mfaBackchannelCredentialJSONRequired
	}

	return ""
}
