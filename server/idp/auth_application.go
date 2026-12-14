// Copyright (C) 2026 Christian Rößner
// SPDX-License-Identifier: GPL-3.0-or-later

package idp

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
)

const (
	idpAuthApplicationEntryPointField = "entry_point"
	idpAuthApplicationListener        = "http.idp"
	idpAuthApplicationUnsupported     = "unsupported"
)

// errIDPAuthApplicationNeedsRequest refuses an operation whose context carries no HTTP request.
var errIDPAuthApplicationNeedsRequest = errors.New("idp auth application requires an HTTP request")

// idpAuthApplicationRequest contains one host-selected authentication or identity operation.
type idpAuthApplicationRequest struct {
	attributeRequest *core.IdentityAttributeRequest
	// clients answers for the OIDC client of this request in place of the resolver of the bridge. A caller that
	// holds or memoizes the client sets it, so that the owner of the client is not read a second time.
	clients         clientregistry.ClientResolver
	protocolContext core.IDPRequestContext
	backendRef      core.RemoteBackendRef
	username        string
	password        string
	oidcClientID    string
	samlEntityID    string
	protocol        string
	tenant          string
	entryPoint      core.AuthnEntryPoint
}

// idpAuthApplicationBridge adapts IdP operations to the shared authentication application boundary.
type idpAuthApplicationBridge struct {
	application core.AuthApplicationService
	// clients resolves the OIDC client of a request, whose facts the bridge hands to the application.
	clients clientregistry.ClientResolver
	deps    *deps.Deps
}

// MFAIdentityLookupRequest contains bounded host-owned input for a specialized factor-backend lookup.
type MFAIdentityLookupRequest struct {
	ProtocolContext core.IDPRequestContext
	BackendRef      core.RemoteBackendRef
	Username        string
	Protocol        string
	OIDCClientID    string
	SAMLEntityID    string
	// Tenant names the tenant whose identity is looked up; empty means the tenant of the serving configuration.
	Tenant string
}

// MFAIdentityLookup contains admitted identity data and its non-evaluating specialized state.
type MFAIdentityLookup struct {
	User      *backend.User
	AuthState *core.AuthState
}

// newIDPAuthApplicationBridge binds one IdP instance to its injected shared application service and to the
// resolver of its clients.
func newIDPAuthApplicationBridge(d *deps.Deps, clients clientregistry.ClientResolver) *idpAuthApplicationBridge {
	bridge := &idpAuthApplicationBridge{deps: d, clients: clients}
	if d != nil {
		bridge.application = d.AuthApplication
	}

	return bridge
}

// authenticate invokes the admitted password-authentication operation exactly once.
func (b *idpAuthApplicationBridge) authenticate(
	ctx *gin.Context,
	request idpAuthApplicationRequest,
) (*core.AuthOutcome, core.AuthInput, error) {
	return b.run(ctx, core.AuthModeAuthenticate, request)
}

// lookupIdentity invokes the admitted no-password identity operation exactly once.
func (b *idpAuthApplicationBridge) lookupIdentity(
	ctx *gin.Context,
	request idpAuthApplicationRequest,
) (*core.AuthOutcome, core.AuthInput, error) {
	return b.run(ctx, core.AuthModeLookupIdentity, request)
}

// run validates and invokes exactly one shared application operation.
func (b *idpAuthApplicationBridge) run(
	ctx *gin.Context,
	mode core.AuthMode,
	request idpAuthApplicationRequest,
) (*core.AuthOutcome, core.AuthInput, error) {
	input, err := b.input(ctx, mode, request)
	if err != nil {
		return nil, core.AuthInput{}, err
	}

	switch mode {
	case core.AuthModeAuthenticate:
		outcome, callErr := b.application.Authenticate(ctx.Request.Context(), input)

		return outcome, input, callErr
	case core.AuthModeLookupIdentity:
		outcome, callErr := b.application.LookupIdentity(ctx.Request.Context(), input)

		return outcome, input, callErr
	default:
		return nil, core.AuthInput{}, &core.AuthInputError{Field: "mode", Reason: idpAuthApplicationUnsupported}
	}
}

// input builds one detached transport-neutral application request from server-observed values.
func (b *idpAuthApplicationBridge) input(
	ctx *gin.Context,
	mode core.AuthMode,
	request idpAuthApplicationRequest,
) (core.AuthInput, error) {
	if err := b.validate(ctx, mode, request); err != nil {
		return core.AuthInput{}, err
	}

	client, err := b.oidcClientFacts(ctx, request)
	if err != nil {
		return core.AuthInput{}, err
	}

	credentials := core.NewCredentials(core.WithUsername(request.username))
	method := ""

	if mode == core.AuthModeAuthenticate {
		credentials = core.NewCredentials(
			core.WithUsername(request.username),
			core.WithPassword(secret.New(request.password)),
		)
		method = definitions.AuthMethodPassword
	}

	return core.AuthInput{
		Credentials: credentials,
		Context:     b.authContext(ctx, request, method),
		IDP: core.NewAuthIDPContext(request.protocolContext, request.attributeRequest, request.backendRef).
			WithOIDCClient(client),
		CorrelationID: ctx.GetString(definitions.CtxGUIDKey),
		Mode:          mode,
		EntryPoint:    request.entryPoint,
		Service:       definitions.ServIDP,
	}, nil
}

// validate rejects missing dependencies, ambiguous protocol bindings, and unsupported host entry selections.
func (b *idpAuthApplicationBridge) validate(
	ctx *gin.Context,
	mode core.AuthMode,
	request idpAuthApplicationRequest,
) error {
	if b == nil || b.deps == nil || b.application == nil {
		return fmt.Errorf("%w: idp auth application", core.ErrAuthApplicationDependencyMissing)
	}

	if b.deps.Cfg == nil {
		return fmt.Errorf("%w: cfg", core.ErrAuthApplicationDependencyMissing)
	}

	if ctx == nil || ctx.Request == nil {
		return errIDPAuthApplicationNeedsRequest
	}

	if strings.TrimSpace(request.username) == "" {
		return &core.AuthInputError{Field: "username", Reason: "required"}
	}

	if request.oidcClientID != "" && request.samlEntityID != "" {
		return fmt.Errorf("idp auth application protocol binding is ambiguous")
	}

	if !idpEntrySupportsOperation(request.entryPoint, mode) {
		return &core.AuthInputError{Field: idpAuthApplicationEntryPointField, Reason: "unsupported"}
	}

	return validateIDPEntryBinding(request)
}

// authContext maps safe request and protocol facts without carrying browser state.
func (b *idpAuthApplicationBridge) authContext(
	ctx *gin.Context,
	request idpAuthApplicationRequest,
	method string,
) core.AuthContext {
	clientIP, clientPort, peer := b.clientEndpoint(ctx)
	localIP, localPort := splitIDPEndpoint(ctx.Request.Host)
	protocol := idpApplicationProtocol(request)

	return core.NewAuthContext(
		core.WithMethod(method),
		core.WithUserAgent(ctx.Request.UserAgent()),
		core.WithClientIP(clientIP),
		core.WithClientPort(clientPort),
		core.WithLocalIP(localIP),
		core.WithLocalPort(localPort),
		core.WithProtocol(protocol),
		core.WithOIDCCID(request.oidcClientID),
		core.WithSAMLEntityID(request.samlEntityID),
		core.WithTenant(b.requestTenant(request)),
		core.WithAuthTransportContext(core.AuthTransportContext{
			Kind:       definitions.ServIDP,
			Listener:   idpAuthApplicationListener,
			HTTPMethod: ctx.Request.Method,
			HTTPRoute:  idpApplicationRoute(ctx),
			Peer:       peer,
			Protected:  ctx.Request.TLS != nil,
		}),
		core.WithRequestMetadata(core.SanitizeHTTPMetadata(ctx.Request.Header, b.blockedHeaderNames()...)),
	)
}

// clientEndpoint returns trusted client facts and the immediate peer independently.
func (b *idpAuthApplicationBridge) clientEndpoint(ctx *gin.Context) (string, string, string) {
	peer, port := splitIDPEndpoint(ctx.Request.RemoteAddr)
	clientIP := util.RequestClientIPWithConfig(ctx, b.deps.Cfg, b.deps.Logger)

	if clientIP == "" {
		clientIP = peer
	}

	return clientIP, port, peer
}

// blockedHeaderNames returns the configured headers that never cross into request metadata: the password-bearing
// headers and the tenant header, whose value is decided by the adapter, not by the caller.
func (b *idpAuthApplicationBridge) blockedHeaderNames() []string {
	if b == nil || b.deps == nil || b.deps.Cfg == nil {
		return nil
	}

	return []string{
		b.deps.Cfg.GetPassword(),
		b.deps.Cfg.GetPasswordEncoded(),
		b.deps.Cfg.GetServer().GetDefaultHTTPRequestHeader().GetTenant(),
	}
}

// oidcClientFacts resolves the OIDC client of a request and describes it for policy scripts and plugins, which
// otherwise see only the clients of the file. An unknown client has no facts. An owner that cannot answer fails
// the operation, so that no decision runs on half the facts; the failure is logged here, because the browser
// only gets the generic failure page. A request that names its tenant gets none either: the resolver holds the
// clients of the serving configuration, not those of the named tenant, and the auth pipeline then reads the file
// of that tenant itself. The caller has validated the HTTP request.
func (b *idpAuthApplicationBridge) oidcClientFacts(
	ctx *gin.Context,
	request idpAuthApplicationRequest,
) (*core.OIDCClientFacts, error) {
	clients := request.clients
	if clients == nil {
		clients = b.clients
	}

	if request.oidcClientID == "" || request.tenant != "" || clients == nil {
		return nil, nil
	}

	client, err := clients.Resolve(ctx.Request.Context(), request.oidcClientID)
	if errors.Is(err, clientregistry.ErrNotFound) {
		return nil, nil
	}

	if err != nil {
		if b.deps.Logger != nil {
			b.deps.Logger.Error(
				"Resolving the OIDC client of an authentication request failed",
				definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
				definitions.LogKeyOIDCCID, request.oidcClientID,
				definitions.LogKeyError, err,
			)
		}

		return nil, fmt.Errorf("resolve the OIDC client of the request: %w", err)
	}

	return core.NewOIDCClientFacts(client), nil
}

// requestTenant returns the tenant an operation named, else the tenant of the serving configuration view.
func (b *idpAuthApplicationBridge) requestTenant(request idpAuthApplicationRequest) string {
	if request.tenant != "" {
		return request.tenant
	}

	return b.deps.Cfg.GetIDP().TenantName()
}

// splitIDPEndpoint separates one observed host and optional port without forwarded-header interpretation.
func splitIDPEndpoint(address string) (string, string) {
	trimmed := strings.TrimSpace(address)

	host, port, err := net.SplitHostPort(trimmed)
	if err == nil {
		return strings.TrimSpace(host), strings.TrimSpace(port)
	}

	return trimmed, ""
}

// idpApplicationRoute returns the matched route or its request-path fallback.
func idpApplicationRoute(ctx *gin.Context) string {
	if route := ctx.FullPath(); route != "" {
		return route
	}

	if ctx.Request.URL != nil {
		return ctx.Request.URL.Path
	}

	return ""
}

// idpApplicationProtocol derives the concrete protocol from a host binding.
func idpApplicationProtocol(request idpAuthApplicationRequest) string {
	if protocol := strings.TrimSpace(request.protocol); protocol != "" {
		return protocol
	}

	if request.oidcClientID != "" {
		return definitions.ProtoOIDC
	}

	if request.samlEntityID != "" {
		return definitions.ProtoSAML
	}

	return definitions.ProtoIDP
}

// idpEntrySupportsOperation enforces the closed host entry and operation matrix before application admission.
func idpEntrySupportsOperation(entryPoint core.AuthnEntryPoint, mode core.AuthMode) bool {
	switch entryPoint {
	case core.AuthnEntryIDPInternal,
		core.AuthnEntryIDPOIDCAuthorizationCode,
		core.AuthnEntryIDPOIDCDeviceCode,
		core.AuthnEntryIDPSAML:
		return mode == core.AuthModeAuthenticate || mode == core.AuthModeLookupIdentity
	case core.AuthnEntryIDPDelayedIdentity,
		core.AuthnEntryIDPMasterFactor,
		core.AuthnEntryIDPMFABackend,
		core.AuthnEntryIDPPasskeyIdentity:
		return mode == core.AuthModeLookupIdentity
	default:
		return false
	}
}

// validateIDPEntryBinding proves the host-selected entry agrees with the bounded protocol identity.
func validateIDPEntryBinding(request idpAuthApplicationRequest) error {
	switch request.entryPoint {
	case core.AuthnEntryIDPInternal:
		return validateInternalIDPEntryBinding(request)
	case core.AuthnEntryIDPOIDCAuthorizationCode:
		return validateOIDCIDPEntryBinding(request, definitions.OIDCFlowAuthorizationCode, "authorization-code")
	case core.AuthnEntryIDPOIDCDeviceCode:
		return validateOIDCIDPEntryBinding(request, definitions.OIDCFlowDeviceCode, "device-code")
	case core.AuthnEntryIDPSAML:
		return validateSAMLIDPEntryBinding(request)
	case core.AuthnEntryIDPDelayedIdentity, core.AuthnEntryIDPMasterFactor:
		return validateProtocolBoundIDPEntryBinding(request)
	case core.AuthnEntryIDPMFABackend, core.AuthnEntryIDPPasskeyIdentity:
		// MFA backend and passkey lookups may be protocol-bound or internal (the self-service portal has no peer);
		// the general request validation already rejects two peers.
		return nil
	default:
		return &core.AuthInputError{Field: idpAuthApplicationEntryPointField, Reason: idpAuthApplicationUnsupported}
	}
}

// validateInternalIDPEntryBinding rejects external protocol identities on the internal entry.
func validateInternalIDPEntryBinding(request idpAuthApplicationRequest) error {
	if request.oidcClientID != "" || request.samlEntityID != "" {
		return fmt.Errorf("internal idp entry has an external protocol binding")
	}

	return nil
}

// validateOIDCIDPEntryBinding requires one OIDC client and its exact grant family.
func validateOIDCIDPEntryBinding(request idpAuthApplicationRequest, grantType string, label string) error {
	if request.oidcClientID == "" || request.samlEntityID != "" || request.protocolContext.GrantType != grantType {
		return fmt.Errorf("OIDC %s entry binding is incomplete", label)
	}

	return nil
}

// validateSAMLIDPEntryBinding requires one SAML service-provider identity only.
func validateSAMLIDPEntryBinding(request idpAuthApplicationRequest) error {
	if request.samlEntityID == "" || request.oidcClientID != "" {
		return fmt.Errorf("SAML entry binding is incomplete")
	}

	return nil
}

// validateProtocolBoundIDPEntryBinding requires exactly one external protocol identity.
func validateProtocolBoundIDPEntryBinding(request idpAuthApplicationRequest) error {
	if (request.oidcClientID == "") == (request.samlEntityID == "") {
		return fmt.Errorf("protocol-bound idp identity entry is incomplete")
	}

	return nil
}

// idpAuthenticationEntry selects a closed authenticate profile from host-owned protocol state.
func idpAuthenticationEntry(oidcClientID string, samlEntityID string, request core.IDPRequestContext) (core.AuthnEntryPoint, error) {
	if oidcClientID != "" {
		switch request.GrantType {
		case definitions.OIDCFlowAuthorizationCode:
			return core.AuthnEntryIDPOIDCAuthorizationCode, nil
		case definitions.OIDCFlowDeviceCode:
			return core.AuthnEntryIDPOIDCDeviceCode, nil
		default:
			return core.AuthnEntryDefault, fmt.Errorf("unsupported OIDC authentication flow %q", request.GrantType)
		}
	}

	if samlEntityID != "" {
		return core.AuthnEntryIDPSAML, nil
	}

	return core.AuthnEntryIDPInternal, nil
}

// idpOIDCLookupEntry selects a closed OIDC identity profile from host-owned flow state.
func idpOIDCLookupEntry(request core.IDPRequestContext) (core.AuthnEntryPoint, error) {
	switch request.GrantType {
	case definitions.OIDCFlowAuthorizationCode:
		return core.AuthnEntryIDPOIDCAuthorizationCode, nil
	case definitions.OIDCFlowDeviceCode:
		return core.AuthnEntryIDPOIDCDeviceCode, nil
	default:
		return core.AuthnEntryDefault, fmt.Errorf("unsupported OIDC identity flow %q", request.GrantType)
	}
}

// backendUserFromAuthOutcome maps one successful detached application outcome to IdP identity data.
// ErrMFAIdentityUnknown reports an identity lookup that the backends answered without an account; temporary failures
// and incomplete answers return other errors.
var ErrMFAIdentityUnknown = errors.New("idp identity lookup did not return a successful account")

func backendUserFromAuthOutcome(outcome *core.AuthOutcome) (*backend.User, error) {
	if outcome != nil && outcome.Decision == core.AuthDecisionFail {
		return nil, ErrMFAIdentityUnknown
	}

	if outcome == nil || outcome.Decision != core.AuthDecisionOK || strings.TrimSpace(outcome.Account) == "" {
		return nil, fmt.Errorf("idp identity lookup did not return a successful account")
	}

	return backendUserFromOutcomeIdentity(outcome), nil
}

// backendUserFromOutcomeIdentity detaches all identity values from one application outcome.
func backendUserFromOutcomeIdentity(outcome *core.AuthOutcome) *backend.User {
	if outcome == nil || strings.TrimSpace(outcome.Account) == "" {
		return nil
	}

	user := backend.NewUser(outcome.Account, outcome.DisplayName, outcome.UniqueUserID)
	user.Attributes = outcome.Attributes.Clone()
	user.Groups = append([]string(nil), outcome.Groups...)
	user.GroupDistinguishedNames = append([]string(nil), outcome.GroupDistinguishedNames...)
	user.TOTPSecretField = outcome.TOTPSecretField
	user.TOTPRecoveryField = outcome.TOTPRecoveryField

	return user
}

// authFailureFromOutcome maps one detached terminal application outcome to the IdP response boundary.
func authFailureFromOutcome(outcome *core.AuthOutcome) error {
	if outcome == nil {
		return core.ErrAuthOutcomeMissing
	}

	if outcome.Decision == core.AuthDecisionOK {
		return nil
	}

	if outcome.Decision != core.AuthDecisionFail && outcome.Decision != core.AuthDecisionTempFail {
		return fmt.Errorf("idp authentication returned unsupported decision %q", outcome.Decision)
	}

	return NewAuthFailureError(
		fmt.Errorf("authentication failed with decision: %s", outcome.Decision),
		AuthFailureStatus{
			MessageResolver:         outcome.MessageResolver,
			StatusMessage:           outcome.StatusMessage,
			I18NKey:                 outcome.StatusMessageI18NKey,
			ResponseLanguage:        outcome.ResponseLanguage,
			PolicyTerminal:          outcome.PolicyTerminal,
			DelayedResponseEligible: outcome.DelayedResponseEligible,
		},
	)
}

// LookupMFAIdentity admits an identity lookup before materializing specialized factor-backend state.
func (n *NauthilusIDP) LookupMFAIdentity(
	ctx *gin.Context,
	request MFAIdentityLookupRequest,
) (MFAIdentityLookup, error) {
	if n == nil || n.authApplication == nil {
		return MFAIdentityLookup{}, fmt.Errorf("%w: idp auth application", core.ErrAuthApplicationDependencyMissing)
	}

	applicationRequest := idpAuthApplicationRequest{
		protocolContext: request.ProtocolContext,
		backendRef:      request.BackendRef,
		username:        request.Username,
		oidcClientID:    request.OIDCClientID,
		samlEntityID:    request.SAMLEntityID,
		protocol:        request.Protocol,
		tenant:          request.Tenant,
		entryPoint:      core.AuthnEntryIDPMFABackend,
	}

	outcome, input, err := n.authApplication.lookupIdentity(ctx, applicationRequest)
	if err != nil {
		return MFAIdentityLookup{}, err
	}

	user, err := backendUserFromAuthOutcome(outcome)
	if err != nil {
		return MFAIdentityLookup{}, err
	}

	authState, err := core.NewIDPSpecializedAuthState(ctx, n.deps.Auth(), input, outcome)
	if err != nil {
		return MFAIdentityLookup{}, err
	}

	return MFAIdentityLookup{User: user, AuthState: authState}, nil
}
