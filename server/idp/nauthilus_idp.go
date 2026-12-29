// Copyright (C) 2025 Christian Rößner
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
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	"github.com/croessner/nauthilus/v4/server/idp/oidckeys"
	"github.com/croessner/nauthilus/v4/server/idp/signing"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// NauthilusIDP provides the canonical OIDC and SAML identity services.
type NauthilusIDP struct {
	deps            *deps.Deps
	storage         *RedisTokenStorage
	tracer          monittrace.Tracer
	keyMgr          *oidckeys.Manager
	tokenGen        TokenGenerator
	dynamicClients  *dcr.Repository
	authApplication *idpAuthApplicationBridge
	// clients resolves a client from every owner; see NewClientResolver.
	clients clientregistry.ClientResolver
	// resources is the resource registry kept for dependencies bound to a configuration snapshot; see
	// ResourceRegistry.
	resources *ResourceRegistry
	// resourcesOnce guards the one build of resources. It makes the provider a value that must not be copied.
	resourcesOnce sync.Once
	// keepResources says that the configuration is a bound snapshot, so the registry is built once and kept.
	keepResources bool
}

var (
	// ErrTokenIssuerMismatch indicates a JWT whose iss claim names another issuer, for example another tenant.
	ErrTokenIssuerMismatch = errors.New("token issuer mismatch")
	// ErrInvalidRefreshToken indicates the submitted refresh token was unknown or expired.
	ErrInvalidRefreshToken = errors.New("invalid refresh token")
	// ErrRefreshTokenClientMismatch indicates the refresh token was not issued to the requesting client.
	ErrRefreshTokenClientMismatch = errors.New("refresh token client mismatch")
	// errStateOfFormerClient refuses a token or a session that no client owns any more: its client was deleted,
	// or it is older than the client that carries the identifier now.
	errStateOfFormerClient = errors.New("the client this was issued to no longer exists")
	// errSelfServiceMasterUserLogin is the cause of a master-user login refused on the self-service portal.
	errSelfServiceMasterUserLogin = errors.New("master-user login is not available on the self-service portal")
)

// NewNauthilusIDP creates a new instance of NauthilusIDP.
func NewNauthilusIDP(d *deps.Deps) *NauthilusIDP {
	dynamicClients := newDynamicClientRepository(d)

	clients := d.ClientResolver
	if clients == nil {
		clients = newClientResolver(d, dynamicClients)
	}

	return &NauthilusIDP{
		deps: d,
		storage: NewRedisTokenStorageWithConfig(
			d.Redis, config.IdentityKeyPrefix(d.Cfg), d.Cfg, dcr.NewSlogAuditor(d.Logger),
		),
		tracer:          monittrace.New("nauthilus/idp"),
		keyMgr:          oidckeys.NewManager(d),
		tokenGen:        NewDefaultTokenGenerator(),
		dynamicClients:  dynamicClients,
		authApplication: newIDPAuthApplicationBridge(d, clients),
		clients:         clients,
		keepResources:   d.FileViewsBound(),
	}
}

// newDynamicClientRepository returns the repository of the dynamically registered clients of the configuration
// the dependencies carry.
func newDynamicClientRepository(d *deps.Deps) *dcr.Repository {
	lifecycle := d.Cfg.GetIDP().OIDC.DynamicClientRegistration.GetLifecycle()

	return dcr.NewRepository(d.Redis, config.IdentityKeyPrefix(d.Cfg), lifecycle, dcr.NewSlogAuditor(d.Logger))
}

// NewClientResolver returns the resolver over every owner of the OIDC clients of the configuration the
// dependencies carry: the file first, then the managed clients, then dynamic client registration. The
// composition root builds it once for the handler dependencies of a tenant, so the identity providers built
// per request over them share it.
func NewClientResolver(d *deps.Deps) clientregistry.ClientResolver {
	return newClientResolver(d, newDynamicClientRepository(d))
}

// newClientResolver builds the resolver over the file clients of the dependencies and a repository of
// dynamically registered clients. The file lookup and the registration policy are read from the configuration
// of the dependencies on every resolution, so they agree when unbound dependencies are handed another one; the
// repository keeps the key prefix and the lifecycle of its construction.
func newClientResolver(d *deps.Deps, dynamicClients *dcr.Repository) clientregistry.ClientResolver {
	owners := make([]clientregistry.ClientResolver, 0, 2)

	// The managed clients answer from memory, so they come before the owner that reads Redis.
	if managed := d.ManagedClientSource(); managed != nil {
		owners = append(owners, managed)
	}

	owners = append(owners, dcr.NewClientSource(dynamicClients, func() *config.IDPSection { return d.Cfg.GetIDP() }))

	return clientregistry.NewResolver(clientregistry.LookupFunc(d.FindFileClient), owners...)
}

// GetKeyManager returns the OIDC key manager.
func (n *NauthilusIDP) GetKeyManager() *oidckeys.Manager {
	return n.keyMgr
}

// FilterScopes filters the requested scopes against the allowed scopes for the client.
func (n *NauthilusIDP) FilterScopes(client *config.OIDCClient, requestedScopes []string) []string {
	allowed := client.GetAllowedScopes()
	impliedScopes := client.GetImpliedScopes()
	allowedMap := allowedScopeSet(allowed)
	filtered, seen := filterRequestedScopes(requestedScopes, allowedMap, len(impliedScopes))

	return n.appendImpliedScopes(filtered, seen, allowedMap, impliedScopes, oidcClientID(client))
}

// allowedScopeSet builds the normalized allowed-scope lookup.
func allowedScopeSet(allowed []string) map[string]struct{} {
	allowedMap := make(map[string]struct{}, len(allowed))
	for _, s := range allowed {
		scope := strings.TrimSpace(s)
		if scope == "" {
			continue
		}

		allowedMap[scope] = struct{}{}
	}

	return allowedMap
}

// filterRequestedScopes returns requested scopes allowed for the client.
func filterRequestedScopes(requestedScopes []string, allowedMap map[string]struct{}, impliedCount int) ([]string, map[string]struct{}) {
	filtered := make([]string, 0, len(requestedScopes)+impliedCount)
	seen := make(map[string]struct{}, len(requestedScopes)+impliedCount)

	for _, rs := range requestedScopes {
		scope := strings.TrimSpace(rs)
		if scope == "" {
			continue
		}

		if _, ok := allowedMap[scope]; !ok {
			continue
		}

		if _, exists := seen[scope]; exists {
			continue
		}

		seen[scope] = struct{}{}
		filtered = append(filtered, scope)
	}

	return filtered, seen
}

// appendImpliedScopes appends valid implied scopes and logs invalid client configuration.
func (n *NauthilusIDP) appendImpliedScopes(
	filtered []string,
	seen map[string]struct{},
	allowedMap map[string]struct{},
	impliedScopes []string,
	clientID string,
) []string {
	for _, implied := range impliedScopes {
		scope := strings.TrimSpace(implied)
		if scope == "" {
			continue
		}

		if _, ok := allowedMap[scope]; !ok {
			if n != nil && n.deps != nil && n.deps.Logger != nil {
				n.deps.Logger.Warn(
					"Ignoring implied scope not listed in client allowed scopes",
					"client_id", clientID,
					"scope", scope,
				)
			}

			continue
		}

		if _, exists := seen[scope]; exists {
			continue
		}

		seen[scope] = struct{}{}
		filtered = append(filtered, scope)
	}

	return filtered
}

// oidcClientID returns the configured client id for logging.
func oidcClientID(client *config.OIDCClient) string {
	if client == nil {
		return ""
	}

	return client.ClientID
}

// FindClient returns the file-owned OIDC client with the given ID. It never sees a client of another source.
func (n *NauthilusIDP) FindClient(clientID string) (*config.OIDCClient, bool) {
	return n.deps.FindFileClient(clientID)
}

// FindOperatorClient returns the OIDC client with the given ID that an operator set up, from the file or from
// the managed clients. It costs no request to a store and never sees a dynamically registered client.
func (n *NauthilusIDP) FindOperatorClient(clientID string) (*config.OIDCClient, bool) {
	return n.deps.FindOperatorClient(clientID)
}

// ResolveClient returns the client with the given ID from whichever owner knows it: the file, the managed
// clients, or dynamic client registration, which is resolved authoritatively. An error that matches clientregistry.ErrNotFound
// means that no owner knows the ID; any other error means that an owner could not answer.
func (n *NauthilusIDP) ResolveClient(ctx context.Context, clientID string) (*config.OIDCClient, error) {
	return n.clients.Resolve(ctx, clientID)
}

// TouchDynamicClient records activity after successful protocol validation.
func (n *NauthilusIDP) TouchDynamicClient(ctx context.Context, client *config.OIDCClient, operation string) error {
	if client == nil || !client.IsDynamic() {
		return nil
	}

	if err := n.dynamicClients.Touch(ctx, client.ClientID); err != nil {
		n.auditDynamicClient(ctx, operation, "failed", "touch_failed", client)

		return err
	}

	n.auditDynamicClient(ctx, operation, "success", "validated_use", client)

	return nil
}

// auditDynamicClient records bounded profile use without user or redirect metadata.
func (n *NauthilusIDP) auditDynamicClient(ctx context.Context, operation string, outcome string, reason string, client *config.OIDCClient) {
	dcr.NewSlogAuditor(n.deps.Logger).Record(ctx, dcr.AuditEvent{
		Operation: operation,
		Outcome:   outcome,
		Reason:    reason,
		ClientID:  client.ClientID,
		Profile:   client.DynamicProfile,
	})
}

// FindSAMLServiceProvider returns a SAML service provider by its entity ID.
func (n *NauthilusIDP) FindSAMLServiceProvider(entityID string) (*config.SAML2ServiceProvider, bool) {
	return n.deps.FindServiceProvider(entityID)
}

// IsDelayedResponse returns true if delayed response is enabled for the given client.
// OIDC clients are resolved authoritatively so dynamic clients inherit the registration profile setting;
// an unresolvable client keeps the immediate failure presentation.
func (n *NauthilusIDP) IsDelayedResponse(ctx context.Context, clientID string, samlEntityID string) bool {
	return n.newPasswordProtocolBinding(ctx, clientID, samlEntityID).delayedResponse()
}

// IsPasswordlessLoginEnabled reports whether the OIDC client or SAML service provider of a login allows signing in
// with a security key instead of the password. OIDC clients are resolved authoritatively, so dynamic clients follow
// their registration profile; an unresolvable peer never allows it. Callers still check the relying party and the
// MFA policy of the flow. Call it on the identity provider of the serving tenant: an instance built from the global
// configuration sees only the global default and the global clients.
func (n *NauthilusIDP) IsPasswordlessLoginEnabled(ctx context.Context, clientID string, samlEntityID string) bool {
	return n.newPasswordProtocolBinding(ctx, clientID, samlEntityID).passwordlessLogin()
}

// ValidateRedirectURI checks if the given redirect URI is valid for the client.
func (n *NauthilusIDP) ValidateRedirectURI(client *config.OIDCClient, redirectURI string) bool {
	if client == nil {
		return false
	}

	if client.IsOpenClient() {
		return dcr.MatchOpenRedirectURI(client.RedirectURIs, redirectURI)
	}

	if client.IsDynamic() {
		return dcr.MatchRedirectURI(client.RedirectURIs, redirectURI)
	}

	return validateRedirectURIAgainstAllowList(client.RedirectURIs, redirectURI)
}

// ValidatePostLogoutRedirectURI checks if the given post-logout redirect URI is valid for the client.
func (n *NauthilusIDP) ValidatePostLogoutRedirectURI(client *config.OIDCClient, redirectURI string) bool {
	if redirectURI == "" {
		return true
	}

	return slices.Contains(client.PostLogoutRedirectURIs, redirectURI)
}

// IssueTokens generates tokens for the given OIDC session.
// Per OIDC Core 1.0 §3.1.2.1, an ID token is only issued when the "openid" scope is present.
// Without "openid", this behaves as a pure OAuth 2.0 token response (access_token only).
func (n *NauthilusIDP) IssueTokens(ctx context.Context, session *OIDCSession) (string, string, string, time.Duration, error) {
	return n.IssueTokensWithOptions(ctx, session, TokenIssueOptions{})
}

// IssueTokensWithOptions generates tokens like IssueTokens. Requested resources narrow only the issued
// access token; they must be a subset of the session's granted resources (ErrInvalidTarget otherwise).
func (n *NauthilusIDP) IssueTokensWithOptions(
	ctx context.Context,
	session *OIDCSession,
	options TokenIssueOptions,
) (string, string, string, time.Duration, error) {
	client, err := n.ResolveClient(ctx, session.ClientID)
	if err != nil {
		return "", "", "", 0, fmt.Errorf("client not found")
	}

	accessResources, err := n.grantAccessTokenResources(client, session, options)
	if err != nil {
		return "", "", "", 0, err
	}

	if client.IsDynamic() {
		if err := n.validateDynamicSessionPolicy(client, session); err != nil {
			return "", "", "", 0, err
		}
	}

	epoch, err := n.storage.DynamicUserEpoch(ctx, session.UserID)
	if err != nil {
		return "", "", "", 0, fmt.Errorf("load token revocation epoch: %w", err)
	}

	session.DynamicUserEpoch = epoch

	return n.issueTokensForClient(ctx, client, session, "", accessResources)
}

// validateDynamicSessionPolicy rejects stale sessions after operator-policy narrowing.
func (n *NauthilusIDP) validateDynamicSessionPolicy(client *config.OIDCClient, session *OIDCSession) error {
	if client == nil || session == nil || !client.IsDynamic() {
		return nil
	}

	if client.RequiredMFALevel > session.RequiredMFALevel {
		return fmt.Errorf("dynamic client policy changed; authorization must restart")
	}

	return n.validateDynamicScopePolicy(client, session.Scopes)
}

// validateDynamicScopePolicy rejects granted scopes or refresh capability the current dynamic policy no longer allows.
func (n *NauthilusIDP) validateDynamicScopePolicy(client *config.OIDCClient, scopes []string) error {
	if !slices.Equal(n.FilterScopes(client, scopes), scopes) {
		return fmt.Errorf("dynamic client policy changed; authorization must restart")
	}

	if slices.Contains(scopes, definitions.ScopeOfflineAccess) && !client.SupportsGrantType(dcr.GrantRefreshToken) {
		return fmt.Errorf("dynamic client refresh policy changed; authorization must restart")
	}

	return nil
}

// issueTokensForClient issues ID, access, and refresh tokens; accessResources narrows only the access token.
func (n *NauthilusIDP) issueTokensForClient(
	ctx context.Context,
	client *config.OIDCClient,
	session *OIDCSession,
	persistedRefreshToken string,
	accessResources []string,
) (string, string, string, time.Duration, error) {
	markClientSource(session, client)

	if client.IsOpenClient() {
		return n.issueOpenClientTokens(ctx, client, session, accessResources)
	}

	idTokenString, accessTokenString, accessTokenLifetime, err := n.issueIDAndAccessTokens(ctx, client, session, accessResources)
	if err != nil {
		return "", "", "", 0, err
	}

	refreshTokenString := ""
	hasOfflineAccess := slices.Contains(session.Scopes, definitions.ScopeOfflineAccess)

	if hasOfflineAccess {
		if client.IsDynamic() {
			refreshTokenString, err = n.storeInitialDynamicRefreshToken(ctx, client, session, accessTokenString)
			if err != nil {
				_ = n.storage.DeleteAccessToken(ctx, accessTokenString)

				return "", "", "", 0, err
			}

			return idTokenString, accessTokenString, refreshTokenString, accessTokenLifetime, nil
		}

		refreshTokenString, err = n.storeRefreshTokenSession(ctx, client, persistedRefreshToken, session, accessTokenString)
		if err != nil {
			return "", "", "", 0, err
		}

		if persistedRefreshToken != "" {
			refreshTokenString = ""
		}
	}

	return idTokenString, accessTokenString, refreshTokenString, accessTokenLifetime, nil
}

// storeInitialDynamicRefreshToken creates the first rotating token and family pointer.
func (n *NauthilusIDP) storeInitialDynamicRefreshToken(ctx context.Context, client *config.OIDCClient, session *OIDCSession, accessToken string) (string, error) {
	refreshToken, err := n.tokenGen.GenerateToken(definitions.OIDCTokenPrefixRefreshToken)
	if err != nil {
		return "", fmt.Errorf("failed to generate refresh token: %w", err)
	}

	familyID, err := n.tokenGen.GenerateToken("dcr_family_")
	if err != nil {
		return "", fmt.Errorf("failed to generate refresh family: %w", err)
	}

	session.AccessToken = accessToken
	session.RefreshFamilyID = familyID

	if err := n.storage.StoreInitialDynamicRefreshToken(ctx, refreshToken, session, client.RefreshTokenLifetime); err != nil {
		return "", fmt.Errorf("failed to store dynamic refresh token: %w", err)
	}

	return refreshToken, nil
}

// issueIDAndAccessTokens signs the ID token and issues the access token. A narrowed resource set is
// applied to a copy of the session, so the caller's session keeps the full grant for refresh storage.
func (n *NauthilusIDP) issueIDAndAccessTokens(
	ctx context.Context,
	client *config.OIDCClient,
	session *OIDCSession,
	accessResources []string,
) (string, string, time.Duration, error) {
	_, sp := n.tracer.Start(ctx, "idp.issue_tokens",
		attribute.String("client_id", session.ClientID),
		attribute.String("user_id", session.UserID),
	)
	defer sp.End()

	accessTokenLifetime := client.AccessTokenLifetime
	if accessTokenLifetime == 0 {
		accessTokenLifetime = n.deps.Cfg.GetIDP().OIDC.GetDefaultAccessTokenLifetime()
	}

	issuer := n.deps.Cfg.GetIDP().OIDC.Issuer

	signer, err := n.keyMgr.GetActiveSigner(ctx, "")
	if err != nil {
		return "", "", 0, fmt.Errorf("failed to get active signing key: %w", err)
	}

	now := time.Now()

	idTokenString, err := n.issueIDToken(session, signer, issuer, now, accessTokenLifetime)
	if err != nil {
		sp.RecordError(err)

		return "", "", 0, err
	}

	// Access Token
	accessSession := session.withAccessTokenResources(accessResources)
	accessTokenLifetime = n.capHostedAccessTokenLifetime(accessTokenLifetime, accessSession.AccessTokenResources)

	if err = n.bindAccountSubject(ctx, client, session, accessTokenLifetime); err != nil {
		sp.RecordError(err)

		return "", "", 0, err
	}

	tokenIssuer := NewTokenIssuer(issuer, signer, accessSession, n.storage, n.tokenGen)
	accessTokenType := client.GetAccessTokenType(n.deps.Cfg.GetIDP().OIDC.GetAccessTokenType())

	var accessTokenString string

	if accessTokenType == accessTokenTypeOpaque {
		accessTokenString, _, err = tokenIssuer.IssueOpaque(ctx, accessTokenLifetime)
	} else {
		accessTokenString, _, err = tokenIssuer.IssueJWT(ctx, accessTokenLifetime)
	}

	if err != nil {
		sp.RecordError(err)

		return "", "", 0, err
	}

	session.AccessTokenIssuedAt, session.AccessTokenExpiresAt = accessSession.AccessTokenIssuedAt, accessSession.AccessTokenExpiresAt

	return idTokenString, accessTokenString, accessTokenLifetime, nil
}

// bindAccountSubject makes the session's subject reachable by an account-scoped flush before any user token
// leaves the IdP. The binding covers the access token and, with offline access, the refresh token lifetime.
func (n *NauthilusIDP) bindAccountSubject(ctx context.Context, client *config.OIDCClient, session *OIDCSession, accessTokenLifetime time.Duration) error {
	bindingLifetime := accessTokenLifetime
	if slices.Contains(session.Scopes, definitions.ScopeOfflineAccess) {
		bindingLifetime = max(bindingLifetime, n.refreshTokenLifetime(client))
	}

	if err := n.storage.BindAccountSubject(ctx, session, bindingLifetime); err != nil {
		return fmt.Errorf("bind token subject to account: %w", err)
	}

	return nil
}

// refreshTokenLifetime returns the client's refresh token lifetime or the configured default.
func (n *NauthilusIDP) refreshTokenLifetime(client *config.OIDCClient) time.Duration {
	if client.RefreshTokenLifetime != 0 {
		return client.RefreshTokenLifetime
	}

	return n.deps.Cfg.GetIDP().OIDC.GetDefaultRefreshTokenLifetime()
}

func (n *NauthilusIDP) issueIDToken(
	session *OIDCSession,
	signer signing.Signer,
	issuer string,
	now time.Time,
	accessTokenLifetime time.Duration,
) (string, error) {
	if !slices.Contains(session.Scopes, definitions.ScopeOpenID) {
		return "", nil
	}

	idClaims := jwt.MapClaims{
		oidcClaimIssuer:    issuer,
		oidcClaimSubject:   session.UserID,
		oidcClaimAudience:  session.ClientID,
		oidcClaimExpiresAt: now.Add(accessTokenLifetime).Unix(),
		oidcClaimIssuedAt:  now.Unix(),
		"auth_time":        session.AuthTime.Unix(),
	}

	if session.Nonce != "" {
		idClaims["nonce"] = session.Nonce
	}

	copyCustomIDTokenClaims(idClaims, session.IDTokenClaims)

	idTokenString, err := signer.Sign(idClaims)
	if err != nil {
		return "", fmt.Errorf("failed to sign ID token: %w", err)
	}

	return idTokenString, nil
}

func (n *NauthilusIDP) storeRefreshTokenSession(
	ctx context.Context,
	client *config.OIDCClient,
	refreshToken string,
	session *OIDCSession,
	accessToken string,
) (string, error) {
	if refreshToken == "" {
		generatedRefreshToken, err := n.tokenGen.GenerateToken(definitions.OIDCTokenPrefixRefreshToken)
		if err != nil {
			return "", fmt.Errorf("failed to generate refresh token: %w", err)
		}

		refreshToken = generatedRefreshToken
	}

	refreshTokenLifetime := n.refreshTokenLifetime(client)

	// Link the access token to the refresh token session so it can be
	// invalidated during token rotation or reuse.
	session.AccessToken = accessToken

	err := n.storage.StoreRefreshToken(ctx, refreshToken, session, refreshTokenLifetime)
	if err != nil {
		return "", fmt.Errorf("failed to store refresh token: %w", err)
	}

	return refreshToken, nil
}

// IssueClientCredentialsToken generates an access token for the Client Credentials Grant.
// Per RFC 6749 §4.4, only an access token is returned (no id_token, no refresh_token).
func (n *NauthilusIDP) IssueClientCredentialsToken(ctx context.Context, clientID string, scopes []string) (string, time.Duration, error) {
	_, sp := n.tracer.Start(ctx, "idp.issue_client_credentials_token",
		attribute.String("client_id", clientID),
	)
	defer sp.End()

	// A service client is one an operator set up, in the file or through the management API.
	client, ok := n.FindOperatorClient(clientID)
	if !ok {
		return "", 0, fmt.Errorf("client not found")
	}

	if !client.SupportsGrantType(definitions.OIDCFlowClientCredentials) {
		return "", 0, fmt.Errorf("client does not support client_credentials grant type")
	}

	if !client.HasConfidentialClientAuth() {
		return "", 0, fmt.Errorf("client_credentials requires confidential client authentication")
	}

	resource, err := classifyClientCredentialsScopes(scopes)
	if err != nil {
		return "", 0, err
	}

	accessTokenLifetime := client.AccessTokenLifetime

	if accessTokenLifetime == 0 {
		accessTokenLifetime = n.deps.Cfg.GetIDP().OIDC.GetDefaultAccessTokenLifetime()
	}

	issuer := n.deps.Cfg.GetIDP().OIDC.Issuer

	signer, err := n.keyMgr.GetActiveSigner(ctx, "")
	if err != nil {
		sp.RecordError(err)

		return "", 0, fmt.Errorf("failed to get active signing key: %w", err)
	}

	// Build a service-token session without browser or user-flow state.
	session := &OIDCSession{
		ClientID:            clientID,
		UserID:              clientID,
		Scopes:              slices.Clone(scopes),
		AuthTime:            time.Now(),
		AccessTokenAudience: resource.audience(),
		AccessTokenIssuer:   issuer,
		AccessTokenClaims:   make(map[string]any),
		ServiceToken:        true,
	}

	markClientSource(session, client)

	epoch, err := n.storage.DynamicUserEpoch(ctx, session.UserID)
	if err != nil {
		return "", 0, fmt.Errorf("load token revocation epoch: %w", err)
	}

	session.DynamicUserEpoch = epoch

	// Access Token
	tokenIssuer := NewTokenIssuer(issuer, signer, session, n.storage, n.tokenGen)
	accessTokenType := client.GetAccessTokenType(n.deps.Cfg.GetIDP().OIDC.GetAccessTokenType())

	var accessTokenString string

	if accessTokenType == accessTokenTypeOpaque {
		accessTokenString, _, err = tokenIssuer.IssueOpaque(ctx, accessTokenLifetime)
	} else {
		accessTokenString, _, err = tokenIssuer.IssueJWT(ctx, accessTokenLifetime)
	}

	if err != nil {
		sp.RecordError(err)

		return "", 0, err
	}

	return accessTokenString, accessTokenLifetime, nil
}

// ExchangeRefreshToken exchanges a refresh token for a new set of tokens.
func (n *NauthilusIDP) ExchangeRefreshToken(ctx context.Context, refreshToken string, clientID string) (*OIDCSession, string, string, string, time.Duration, error) {
	return n.ExchangeRefreshTokenWithOptions(ctx, refreshToken, clientID, TokenIssueOptions{})
}

// ExchangeRefreshTokenWithOptions exchanges a refresh token like ExchangeRefreshToken. Requested resources
// narrow only the new access token and must lie inside the stored grant, which is never widened.
func (n *NauthilusIDP) ExchangeRefreshTokenWithOptions(
	ctx context.Context,
	refreshToken string,
	clientID string,
	options TokenIssueOptions,
) (*OIDCSession, string, string, string, time.Duration, error) {
	_, sp := n.tracer.Start(ctx, "idp.exchange_refresh_token",
		attribute.String("client_id", clientID),
	)
	defer sp.End()

	if strings.HasPrefix(clientID, dcr.ClientIDPrefix) {
		return n.exchangeDynamicRefreshToken(ctx, refreshToken, clientID, options)
	}

	session, err := n.storage.GetRefreshToken(ctx, refreshToken)
	if err != nil {
		return nil, "", "", "", 0, fmt.Errorf("%w", ErrInvalidRefreshToken)
	}

	if session.ClientID != clientID {
		return nil, "", "", "", 0, fmt.Errorf("%w", ErrRefreshTokenClientMismatch)
	}

	client, resolveErr := n.ResolveClient(ctx, clientID)
	if resolveErr != nil {
		return nil, "", "", "", 0, fmt.Errorf("client not found")
	}

	// A rotated refresh token inherits the time of the authorization it goes back to.
	if !client.OwnsStateFrom(session.GrantedAt) {
		return nil, "", "", "", 0, fmt.Errorf("%w: %w", ErrInvalidRefreshToken, errStateOfFormerClient)
	}

	accessResources, err := n.grantAccessTokenResources(client, session, options)
	if err != nil {
		return nil, "", "", "", 0, err
	}

	rotateRefreshTokens := client.GetRevokeRefreshToken(n.deps.Cfg.GetIDP().OIDC.GetRevokeRefreshToken())

	consumedSession, consumeErr := n.storage.ConsumeRefreshToken(ctx, refreshToken, session)
	if consumeErr != nil {
		return nil, "", "", "", 0, fmt.Errorf("%w: %v", ErrInvalidRefreshToken, consumeErr)
	}

	session = consumedSession

	// Invalidate the access token that was last bound to this refresh token
	// session before issuing the replacement access token.
	if err := n.invalidateOldAccessToken(ctx, session, client); err != nil {
		return nil, "", "", "", 0, fmt.Errorf("invalidate previous access token: %w", err)
	}

	// Clear the old access token reference before issuing new tokens.
	session.AccessToken = ""

	persistedRefreshToken := ""
	if !rotateRefreshTokens {
		persistedRefreshToken = refreshToken
	}

	idToken, accessToken, newRefreshToken, expiresIn, issueErr := n.issueTokensForClient(ctx, client, session, persistedRefreshToken, accessResources)
	if issueErr != nil {
		return nil, "", "", "", 0, issueErr
	}

	return session, idToken, accessToken, newRefreshToken, expiresIn, nil
}

// refreshTokenRefused reports a storage answer that means the refresh token is no longer good, not that Redis failed.
func refreshTokenRefused(err error) bool {
	return errors.Is(err, redis.Nil) || errors.Is(err, ErrDynamicRefreshTokenReuse) || errors.Is(err, ErrDynamicTokenRevoked)
}

// loadDynamicRefreshGrant loads a dynamic refresh session and checks that its client and the current
// profile policy still permit a refresh, before any token state changes.
func (n *NauthilusIDP) loadDynamicRefreshGrant(ctx context.Context, refreshToken string, clientID string) (*OIDCSession, *config.OIDCClient, error) {
	session, err := n.storage.GetDynamicRefreshToken(ctx, refreshToken)
	if err != nil {
		if refreshTokenRefused(err) {
			return nil, nil, fmt.Errorf("%w: %w", ErrInvalidRefreshToken, err)
		}

		return nil, nil, err
	}

	if session.ClientID != clientID {
		return nil, nil, fmt.Errorf("%w", ErrRefreshTokenClientMismatch)
	}

	client, err := n.ResolveClient(ctx, clientID)
	if err != nil || !client.IsDynamic() || !client.SupportsGrantType(dcr.GrantRefreshToken) || session.RefreshFamilyID == "" {
		return nil, nil, fmt.Errorf("client not found")
	}

	if err := n.validateDynamicSessionPolicy(client, session); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidRefreshToken, err)
	}

	return session, client, nil
}

// exchangeDynamicRefreshToken rotates a public-native refresh family atomically.
func (n *NauthilusIDP) exchangeDynamicRefreshToken(
	ctx context.Context,
	refreshToken string,
	clientID string,
	options TokenIssueOptions,
) (*OIDCSession, string, string, string, time.Duration, error) {
	session, client, err := n.loadDynamicRefreshGrant(ctx, refreshToken, clientID)
	if err != nil {
		return nil, "", "", "", 0, err
	}

	if client.IsOpenClient() {
		return n.exchangeOpenRefreshToken(ctx, refreshToken, client, session, options)
	}

	accessResources, err := n.grantAccessTokenResources(client, session, options)
	if err != nil {
		return nil, "", "", "", 0, err
	}

	if err := n.invalidateOldAccessToken(ctx, session, client); err != nil {
		return nil, "", "", "", 0, fmt.Errorf("invalidate previous access token: %w", err)
	}

	session.AccessToken = ""

	idToken, accessToken, expiresIn, err := n.issueIDAndAccessTokens(ctx, client, session, accessResources)
	if err != nil {
		return nil, "", "", "", 0, err
	}

	newRefreshToken, err := n.tokenGen.GenerateToken(definitions.OIDCTokenPrefixRefreshToken)
	if err != nil {
		_ = n.storage.DeleteAccessToken(ctx, accessToken)

		return nil, "", "", "", 0, err
	}

	session.AccessToken = accessToken
	if err := n.storage.RotateDynamicRefreshToken(ctx, refreshToken, newRefreshToken, session, client.RefreshTokenLifetime); err != nil {
		_ = n.storage.DeleteAccessToken(ctx, accessToken)

		if refreshTokenRefused(err) {
			return nil, "", "", "", 0, fmt.Errorf("%w: %w", ErrInvalidRefreshToken, err)
		}

		return nil, "", "", "", 0, err
	}

	if err := n.TouchDynamicClient(ctx, client, "refresh_exchange"); err != nil {
		_ = n.storage.DeleteAccessToken(ctx, accessToken)
		_ = n.storage.DeleteDynamicRefreshToken(ctx, newRefreshToken)

		return nil, "", "", "", 0, err
	}

	return session, idToken, accessToken, newRefreshToken, expiresIn, nil
}

// invalidateOldAccessToken removes the previous access token that was linked
// to the refresh token session. For opaque tokens it deletes the Redis entry;
// for JWT tokens it adds the token to a denylist with the remaining lifetime.
// The caller passes the already resolved client so static and dynamic clients share one path.
func (n *NauthilusIDP) invalidateOldAccessToken(ctx context.Context, session *OIDCSession, client *config.OIDCClient) error {
	oldAccessToken := session.AccessToken

	if oldAccessToken == "" {
		return nil
	}

	// Opaque tokens do not contain dots; JWT tokens always do.
	if !strings.Contains(oldAccessToken, ".") {
		return n.storage.DeleteAccessToken(ctx, oldAccessToken)
	}

	// JWT token: add to denylist with the client's access token lifetime
	// as a conservative upper bound for the remaining validity.
	if client == nil {
		return fmt.Errorf("client not found")
	}

	ttl := client.AccessTokenLifetime

	if ttl == 0 {
		ttl = n.deps.Cfg.GetIDP().OIDC.GetDefaultAccessTokenLifetime()
	}

	return n.storage.DenyJWTAccessToken(ctx, oldAccessToken, ttl)
}

// IssueLogoutToken generates a logout token for the given client and user.
func (n *NauthilusIDP) IssueLogoutToken(ctx context.Context, clientID string, userID string) (string, error) {
	_, sp := n.tracer.Start(ctx, "idp.issue_logout_token",
		attribute.String("client_id", clientID),
		attribute.String("user_id", userID),
	)
	defer sp.End()

	signer, err := n.keyMgr.GetActiveSigner(ctx, "")
	if err != nil {
		return "", err
	}

	issuer := n.deps.Cfg.GetIDP().OIDC.Issuer

	jwtID, err := n.tokenGen.GenerateToken("")
	if err != nil {
		return "", fmt.Errorf("failed to generate logout token id: %w", err)
	}

	claims := jwt.MapClaims{
		oidcClaimIssuer:   issuer,
		oidcClaimSubject:  userID,
		oidcClaimAudience: clientID,
		oidcClaimIssuedAt: time.Now().Unix(),
		"jti":             jwtID,
		"events": map[string]any{
			"http://schemas.openid.net/event/backchannel-logout": map[string]any{},
		},
	}

	return signer.Sign(claims)
}

// ValidateToken parses and validates an access token (JWT or opaque).
func (n *NauthilusIDP) ValidateToken(ctx context.Context, tokenString string) (jwt.MapClaims, error) {
	ctx, sp := n.tracer.Start(ctx, "idp.validate_token")
	defer sp.End()

	// Heuristic: JWT tokens always contain dots. Opaque tokens (KSUIDs) do not.
	if !strings.Contains(tokenString, ".") {
		return n.opaqueTokenClaims(ctx, sp, tokenString, "idp.validate_token.opaque.redis_get", func(token *OpaqueAccessToken, session *OIDCSession) jwt.MapClaims {
			return token.ClaimsFromSession(session)
		}, nil)
	}

	// Fallback to JWT. Verify first so malformed input cannot force Redis denylist reads.
	verifyCtx, verifySpan := n.tracer.Start(ctx, "idp.validate_token.jwt.verify")

	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		return n.resolveJWTPublicKey(verifyCtx, token)
	})
	if err != nil {
		verifySpan.RecordError(err)
	}

	verifySpan.End()

	if err != nil {
		sp.RecordError(err)

		return nil, err
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		if !userAccessTokenIssuerMatches(claims, n.deps.Cfg.GetIDP().OIDC.Issuer, false) {
			sp.RecordError(ErrTokenIssuerMismatch)

			return nil, ErrTokenIssuerMismatch
		}

		if claims[definitions.ClaimTokenType] == definitions.TokenTypeAccessToken {
			if err := n.validateJWTAccessTokenState(ctx, tokenString, claims); err != nil {
				sp.RecordError(err)

				return nil, err
			}
		}

		if sub, ok := claims["sub"].(string); ok {
			sp.SetAttributes(attribute.String("sub", sub))
		}

		return claims, nil
	}

	return nil, fmt.Errorf("invalid token")
}

// validateJWTAccessTokenState enforces user-wide revocation, the explicit denylist,
// and the current policy of dynamic clients.
func (n *NauthilusIDP) validateJWTAccessTokenState(ctx context.Context, tokenString string, claims jwt.MapClaims) error {
	if err := n.validateAccessTokenUserEpoch(ctx, claims); err != nil {
		return err
	}

	if err := n.validateDynamicJWTAccessToken(ctx, claims); err != nil {
		return err
	}

	denyCtx, denySpan := n.tracer.Start(ctx, "idp.validate_token.jwt.denylist")
	defer denySpan.End()

	denied, err := n.storage.IsJWTAccessTokenDenied(denyCtx, tokenString)
	if err != nil {
		denySpan.RecordError(err)

		return tokenStateReadError(fmt.Errorf("validate access token revocation: %w", err))
	}

	if denied {
		err := fmt.Errorf("access token has been revoked")
		denySpan.RecordError(err)

		return err
	}

	return nil
}

// validateDynamicJWTAccessToken gives JWT access tokens of dynamic clients the same fail-closed
// checks as opaque tokens: the client must still be active, the scopes must still be allowed,
// and the token lifetime must not exceed the current policy.
func (n *NauthilusIDP) validateDynamicJWTAccessToken(ctx context.Context, claims jwt.MapClaims) error {
	clientID, ok := AccessTokenIssuingClient(claims)
	if !ok {
		if accessTokenMayBelongToDynamicClient(claims) {
			return fmt.Errorf("access token has no resolvable issuing client")
		}

		return nil
	}

	if !strings.HasPrefix(clientID, dcr.ClientIDPrefix) {
		return n.validateManagedJWTAccessToken(ctx, claims)
	}

	client, err := n.ResolveClient(ctx, clientID)
	if err != nil {
		return dynamicClientResolveError(err)
	}

	// MFA is enforced at authorization and re-checked on refresh against the stored session;
	// a JWT carries no MFA level, so only scope and lifetime policy are re-validated here.
	scopeValue, _ := claims[oidcClaimScope].(string)
	if err := n.validateDynamicScopePolicy(client, strings.Fields(scopeValue)); err != nil {
		return err
	}

	issuedAt, issuedOK := claims[oidcClaimIssuedAt].(float64)
	expiresAt, expiresOK := claims[oidcClaimExpiresAt].(float64)

	if !issuedOK || !expiresOK || time.Duration(expiresAt-issuedAt)*time.Second > client.AccessTokenLifetime {
		return fmt.Errorf("dynamic access token has invalid lifetime metadata")
	}

	return nil
}

// markClientSource marks the session of a managed client, so that its tokens carry their source.
func markClientSource(session *OIDCSession, client *config.OIDCClient) {
	session.ManagedClient = client.IsManaged()
}

// validateManagedJWTAccessToken applies the validity rule of managed clients to a JWT access token. A token of a
// user names its client as the authorized party, a service token names it in client_id. A token with neither
// claim was issued before the claims existed, when no managed client could hold a token.
func (n *NauthilusIDP) validateManagedJWTAccessToken(ctx context.Context, claims jwt.MapClaims) error {
	clientID, _ := claims[definitions.ClaimAuthorizedParty].(string)
	if clientID == "" {
		clientID, _ = claims[definitions.ClaimClientID].(string)
	}

	if clientID == "" {
		return nil
	}

	issuedAt, _ := claims[oidcClaimIssuedAt].(float64)
	source, _ := claims[definitions.ClaimClientSource].(string)

	return n.validateManagedClientState(ctx, clientID, time.Unix(int64(issuedAt), 0), source == definitions.ClientSourceManaged)
}

// validateManagedSessionState applies the validity rule of managed clients to the session behind an opaque
// access token, a service token included: a managed client an operator gave the client credentials grant holds
// service tokens, which end with the client as the tokens of its users do.
func (n *NauthilusIDP) validateManagedSessionState(ctx context.Context, session *OIDCSession) error {
	return n.validateManagedClientState(ctx, session.ClientID, session.AccessTokenIssuedAt, session.ManagedClient)
}

// validateManagedClientState ends what was issued to a managed client that is gone. Where managed clients
// exist, an identifier outside the file and outside dynamic registration can only be a managed one: its
// client has to resolve, and it has to be the client the state was issued to and not a later one under the
// same identifier. That rule replaces a sweep through the runtime state when a client is deleted. A provider
// without managed clients cannot tell a live managed client from a deleted one: it refuses what carries the mark
// of a managed client and keeps accepting the rest, as before.
func (n *NauthilusIDP) validateManagedClientState(ctx context.Context, clientID string, issuedAt time.Time, managed bool) error {
	if n.deps.ManagedClientSource() == nil {
		if managed {
			return fmt.Errorf("%w: managed clients are off", errStateOfFormerClient)
		}

		return nil
	}

	if _, owned := n.deps.FindFileClient(clientID); owned {
		return nil
	}

	client, err := n.ResolveClient(ctx, clientID)
	if err != nil {
		return fmt.Errorf("%w: %w", errStateOfFormerClient, err)
	}

	if !client.OwnsStateFrom(issuedAt) {
		return errStateOfFormerClient
	}

	return nil
}

// validateAccessTokenUserEpoch rejects access tokens issued before a user-wide revocation.
func (n *NauthilusIDP) validateAccessTokenUserEpoch(ctx context.Context, claims jwt.MapClaims) error {
	tokenType, _ := claims[definitions.ClaimTokenType].(string)
	if tokenType != definitions.TokenTypeAccessToken {
		return nil
	}

	subject, subjectOK := claims[oidcClaimSubject].(string)

	epoch, epochOK := claims[definitions.ClaimUserTokenEpoch].(string)
	if !subjectOK || subject == "" || !epochOK || epoch == "" {
		return fmt.Errorf("access token revocation epoch is missing")
	}

	currentEpoch, err := n.storage.DynamicUserEpoch(ctx, subject)
	if err != nil {
		return tokenStateReadError(fmt.Errorf("load access token revocation epoch: %w", err))
	}

	if !isCurrentSubjectEpoch(epoch, currentEpoch) {
		return fmt.Errorf("access token has been revoked")
	}

	return nil
}

// ValidateTokenForUserInfo validates an access token and returns IDTokenClaims suitable for the UserInfo endpoint.
// For opaque tokens it reads the IDTokenClaims from the stored session.
// For JWT tokens it falls back to standard JWT validation (claims are already embedded in the token).
func (n *NauthilusIDP) ValidateTokenForUserInfo(ctx context.Context, tokenString string) (jwt.MapClaims, error) {
	ctx, sp := n.tracer.Start(ctx, "idp.validate_token_for_userinfo")
	defer sp.End()

	// Heuristic: JWT tokens always contain dots. Opaque tokens (KSUIDs) do not.
	if !strings.Contains(tokenString, ".") {
		return n.opaqueTokenClaims(ctx, sp, tokenString, "idp.validate_token_for_userinfo.opaque.redis_get", func(token *OpaqueAccessToken, session *OIDCSession) jwt.MapClaims {
			return token.UserInfoClaimsFromSession(session)
		}, validateUserInfoSession)
	}

	// For JWT access tokens, fall back to standard validation.
	claims, err := n.ValidateToken(ctx, tokenString)
	if err != nil {
		return nil, err
	}

	if !isAccessTokenClaims(claims) {
		return nil, fmt.Errorf("invalid token type for userinfo")
	}

	if !claimsIncludeScope(claims, definitions.ScopeOpenID) {
		return nil, fmt.Errorf("missing openid scope")
	}

	return claims, nil
}

// validateUserInfoSession requires the OIDC scope before releasing UserInfo claims.
func validateUserInfoSession(session *OIDCSession) error {
	if session == nil || !slices.Contains(session.Scopes, definitions.ScopeOpenID) {
		return fmt.Errorf("missing openid scope")
	}

	return nil
}

// isAccessTokenClaims reports whether JWT claims represent an API access token.
func isAccessTokenClaims(claims jwt.MapClaims) bool {
	tokenType, ok := claims[definitions.ClaimTokenType].(string)

	return ok && tokenType == definitions.TokenTypeAccessToken
}

// claimsIncludeScope reports whether a space-delimited scope claim contains a value.
func claimsIncludeScope(claims jwt.MapClaims, expectedScope string) bool {
	scopeValue, ok := claims[oidcClaimScope].(string)
	if !ok {
		return false
	}

	for scope := range strings.SplitSeq(scopeValue, " ") {
		if scope == expectedScope {
			return true
		}
	}

	return false
}

// opaqueTokenClaims loads an opaque access-token session and maps it to endpoint-specific claims.
func (n *NauthilusIDP) opaqueTokenClaims(
	ctx context.Context,
	parentSpan trace.Span,
	tokenString string,
	spanName string,
	buildClaims func(*OpaqueAccessToken, *OIDCSession) jwt.MapClaims,
	validateSession func(*OIDCSession) error,
) (jwt.MapClaims, error) {
	lookupCtx, lookupSpan := n.tracer.Start(ctx, spanName)

	session, err := n.storage.GetAccessTokenAuthoritative(lookupCtx, tokenString)
	if err != nil {
		lookupSpan.RecordError(err)
		parentSpan.RecordError(err)
	}

	lookupSpan.End()

	if err == nil && session != nil {
		if strings.HasPrefix(session.ClientID, dcr.ClientIDPrefix) {
			client, resolveErr := n.ResolveClient(ctx, session.ClientID)
			if resolveErr != nil {
				parentSpan.RecordError(resolveErr)

				return nil, dynamicClientResolveError(resolveErr)
			}

			if policyErr := n.validateDynamicSessionPolicy(client, session); policyErr != nil {
				parentSpan.RecordError(policyErr)

				return nil, policyErr
			}

			if lifetimeErr := validateDynamicAccessTokenLifetime(session, client.AccessTokenLifetime, time.Now()); lifetimeErr != nil {
				return nil, lifetimeErr
			}
		} else if stateErr := n.validateManagedSessionState(ctx, session); stateErr != nil {
			parentSpan.RecordError(stateErr)

			return nil, stateErr
		}

		if validateSession != nil {
			if err := validateSession(session); err != nil {
				parentSpan.RecordError(err)

				return nil, err
			}
		}

		token := NewOpaqueAccessToken(session, n.storage, n.tokenGen, 0)

		return buildClaims(token, session), nil
	}

	return nil, opaqueTokenLookupError(err)
}

// validateDynamicAccessTokenLifetime fail-closes missing, corrupt, narrowed, or expired lifetime metadata.
func validateDynamicAccessTokenLifetime(session *OIDCSession, currentLifetime time.Duration, now time.Time) error {
	if session == nil || session.AccessTokenIssuedAt.IsZero() || session.AccessTokenExpiresAt.IsZero() {
		return fmt.Errorf("dynamic access token has missing lifetime metadata")
	}

	currentExpiryCeiling := session.AccessTokenIssuedAt.Add(currentLifetime)
	if !session.AccessTokenExpiresAt.After(session.AccessTokenIssuedAt) || session.AccessTokenExpiresAt.After(currentExpiryCeiling) ||
		!now.Before(session.AccessTokenExpiresAt) {
		return fmt.Errorf("dynamic access token has invalid lifetime metadata")
	}

	return nil
}

// resolveJWTPublicKey returns the public key for verifying a JWT based on its algorithm and kid header.
func (n *NauthilusIDP) resolveJWTPublicKey(ctx context.Context, token *jwt.Token) (any, error) {
	kid, _ := token.Header["kid"].(string)

	_, sp := n.tracer.Start(ctx, "idp.validate_token.jwt.key_resolve",
		attribute.String("alg", fmt.Sprint(token.Header["alg"])),
		attribute.String("kid", kid),
	)

	defer sp.End()

	switch token.Method.(type) {
	case *jwt.SigningMethodRSA:
		key, err := n.resolveRSAPublicKey(ctx, kid)
		if err != nil {
			sp.RecordError(err)
		}

		return key, signingKeyLookupError(err)
	case *jwt.SigningMethodEd25519:
		key, err := n.resolveEdDSAPublicKey(ctx, kid)
		if err != nil {
			sp.RecordError(err)
		}

		return key, signingKeyLookupError(err)
	default:
		err := fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		sp.RecordError(err)

		return nil, err
	}
}

// resolveRSAPublicKey finds the RSA public key matching the given kid.
func (n *NauthilusIDP) resolveRSAPublicKey(ctx context.Context, kid string) (any, error) {
	if kid != "" {
		return n.keyMgr.VerificationKeyByID(ctx, signing.AlgorithmRS256, kid)
	}

	// Fallback: the active key, read without the signing path's key generation.
	return n.keyMgr.ActiveVerificationKey(ctx, signing.AlgorithmRS256)
}

// resolveEdDSAPublicKey finds the Ed25519 public key matching the given kid.
func (n *NauthilusIDP) resolveEdDSAPublicKey(ctx context.Context, kid string) (any, error) {
	if kid != "" {
		return n.keyMgr.VerificationKeyByID(ctx, signing.AlgorithmEdDSA, kid)
	}

	// Fallback: the active EdDSA key, read without the signing path's key generation.
	return n.keyMgr.ActiveVerificationKey(ctx, signing.AlgorithmEdDSA)
}

// PasswordAuthentication is the typed password-authentication result used by canonical browser flows.
type PasswordAuthentication struct {
	User          *backend.User
	MFAUser       *backend.User
	BackendRef    core.RemoteBackendRef
	MFABackendRef core.RemoteBackendRef
	// DelayedResponse reports that this failed attempt must use the delayed login-failure presentation.
	DelayedResponse bool
}

// AuthenticateWithBackend authenticates without reading or writing browser session state.
func (n *NauthilusIDP) AuthenticateWithBackend(
	ctx *gin.Context,
	username string,
	password string,
	oidcCID string,
	samlEntityID string,
	protocolContext core.IDPRequestContext,
) (PasswordAuthentication, error) {
	if n == nil || n.authApplication == nil {
		return PasswordAuthentication{}, fmt.Errorf("%w: idp auth application", core.ErrAuthApplicationDependencyMissing)
	}

	typedContext := protocolContext
	typedContext.RequestedScopes = append([]string(nil), protocolContext.RequestedScopes...)

	entryPoint, err := idpAuthenticationEntry(oidcCID, samlEntityID, typedContext)
	if err != nil {
		return PasswordAuthentication{}, err
	}

	if refusal := n.refuseSelfServiceMasterUserLogin(ctx, entryPoint, username); refusal != nil {
		return PasswordAuthentication{}, refusal
	}

	if ctx == nil || ctx.Request == nil {
		return PasswordAuthentication{}, errIDPAuthApplicationNeedsRequest
	}

	binding := n.newPasswordProtocolBinding(ctx.Request.Context(), oidcCID, samlEntityID)

	outcome, _, err := n.authApplication.authenticate(ctx, idpAuthApplicationRequest{
		clients:         binding,
		protocolContext: typedContext,
		username:        username,
		password:        password,
		oidcClientID:    oidcCID,
		samlEntityID:    samlEntityID,
		entryPoint:      entryPoint,
	})
	if err != nil {
		return PasswordAuthentication{}, err
	}

	result, err := passwordAuthenticationFromOutcome(outcome)
	if err == nil {
		err = authFailureFromOutcome(outcome)
	}

	delayed := err != nil && delayedPasswordFailureEligible(err) && binding.delayedResponse()

	if delayed {
		if hydrated, lookupErr := n.lookupPasswordIdentity(
			ctx, username, binding, core.AuthnEntryIDPDelayedIdentity, typedContext,
		); lookupErr == nil {
			result = hydrated
		} else if n.deps.Logger != nil {
			n.deps.Logger.Warn(
				"Delayed password identity lookup failed",
				definitions.LogKeyError, lookupErr,
			)
		}
	}

	if result.User != nil {
		bound, bindErr := n.bindPasswordMFAIdentity(
			ctx, username, binding, typedContext, result,
		)
		if bindErr != nil {
			if err == nil {
				return PasswordAuthentication{}, bindErr
			}

			if n.deps.Logger != nil {
				n.deps.Logger.Warn(
					"Delayed password MFA identity lookup failed",
					definitions.LogKeyError, bindErr,
				)
			}
		} else {
			result = bound
		}
	}

	result.DelayedResponse = delayed

	return result, err
}

// passwordAuthenticationFromOutcome projects admitted identity and backend ownership from an application outcome.
func passwordAuthenticationFromOutcome(outcome *core.AuthOutcome) (PasswordAuthentication, error) {
	if outcome == nil {
		return PasswordAuthentication{}, core.ErrAuthOutcomeMissing
	}

	result := PasswordAuthentication{
		User:       backendUserFromOutcomeIdentity(outcome),
		BackendRef: outcome.RemoteBackendRef,
	}
	if outcome.Decision == core.AuthDecisionOK && result.User == nil {
		return PasswordAuthentication{}, fmt.Errorf("successful password authentication returned no identity")
	}

	return result, nil
}

func delayedPasswordFailureEligible(err error) bool {
	var failure *AuthFailureError

	return errors.As(err, &failure) && failure.Status.DelayedResponseEligible
}

// bindPasswordMFAIdentity separates the asserted target from the account proving MFA.
func (n *NauthilusIDP) bindPasswordMFAIdentity(
	ctx *gin.Context,
	username string,
	binding *passwordProtocolBinding,
	protocolContext core.IDPRequestContext,
	result PasswordAuthentication,
) (PasswordAuthentication, error) {
	if result.User == nil {
		return PasswordAuthentication{}, fmt.Errorf("password MFA identity: target user is missing")
	}

	result.MFAUser = result.User
	result.MFABackendRef = result.BackendRef

	target, master, masterLogin := n.masterUserLogin(username)
	if !masterLogin {
		return result, nil
	}

	if target != result.User.Name {
		return PasswordAuthentication{}, sessionstate.ErrBindingMismatch
	}

	factor, err := n.lookupPasswordIdentity(
		ctx, master, binding, core.AuthnEntryIDPMasterFactor, protocolContext,
	)
	if err != nil {
		return PasswordAuthentication{}, err
	}

	if factor.User == nil || factor.User.Name != master || factor.User.ID == "" || factor.BackendRef.IsZero() {
		return PasswordAuthentication{}, sessionstate.ErrBindingMismatch
	}

	result.MFAUser = factor.User
	result.MFABackendRef = factor.BackendRef

	return result, nil
}

// lookupPasswordIdentity resolves one explicit account without password verification or browser state.
// The binding supplies the peer's attribute request so repeated lookups share one client resolution.
func (n *NauthilusIDP) lookupPasswordIdentity(
	ctx *gin.Context,
	username string,
	binding *passwordProtocolBinding,
	entryPoint core.AuthnEntryPoint,
	protocolContext core.IDPRequestContext,
) (PasswordAuthentication, error) {
	if n == nil || n.authApplication == nil || ctx == nil || ctx.Request == nil {
		return PasswordAuthentication{}, fmt.Errorf("identity lookup unavailable")
	}

	attributeRequest, err := binding.identityAttributes(protocolContext)
	if err != nil {
		return PasswordAuthentication{}, err
	}

	typedContext := protocolContext
	typedContext.RequestedScopes = append([]string(nil), protocolContext.RequestedScopes...)

	outcome, _, err := n.authApplication.lookupIdentity(ctx, idpAuthApplicationRequest{
		attributeRequest: attributeRequest,
		clients:          binding,
		protocolContext:  typedContext,
		username:         username,
		oidcClientID:     binding.oidcClientID,
		samlEntityID:     binding.samlEntityID,
		entryPoint:       entryPoint,
	})
	if err != nil {
		return PasswordAuthentication{}, err
	}

	if err := authFailureFromOutcome(outcome); err != nil {
		return PasswordAuthentication{}, err
	}

	return passwordAuthenticationFromOutcome(outcome)
}

// refuseSelfServiceMasterUserLogin keeps master-user logins off the self-service portal. The portal manages the second
// factors of one account; a master login would separate that account from the one proving MFA, so it fails as an
// ordinary immediate invalid login before any password check, and no success is recorded first. The refusal records no
// brute-force attempt either: no password is checked, so a master-format name guesses nothing on the portal.
func (n *NauthilusIDP) refuseSelfServiceMasterUserLogin(
	ctx *gin.Context,
	entryPoint core.AuthnEntryPoint,
	username string,
) error {
	if entryPoint != core.AuthnEntryIDPInternal {
		return nil
	}

	target, master, masterLogin := n.masterUserLogin(username)
	if !masterLogin {
		return nil
	}

	n.logSelfServiceMasterUserRefusal(ctx, target, master)

	return NewAuthFailureError(errSelfServiceMasterUserLogin, AuthFailureStatus{})
}

// logSelfServiceMasterUserRefusal records a refused master-user portal login at info. The refusal writes no login
// record and no brute-force count, so this line is its only trace; ctx may be nil outside an HTTP request.
func (n *NauthilusIDP) logSelfServiceMasterUserRefusal(ctx *gin.Context, target string, master string) {
	if n.deps.Logger == nil {
		return
	}

	guid, clientIP := "", ""

	if ctx != nil && ctx.Request != nil {
		guid = ctx.GetString(definitions.CtxGUIDKey)
		clientIP = util.RequestClientIPWithConfig(ctx, n.deps.Cfg, n.deps.Logger)
	}

	n.deps.Logger.Info(
		"Refused master-user login on the self-service portal",
		definitions.LogKeyGUID, guid,
		definitions.LogKeyClientIP, clientIP,
		definitions.LogKeyUsername, target,
		"master_user", master,
	)
}

// masterUserLogin splits username into target and master account when it uses the enabled master-user format.
func (n *NauthilusIDP) masterUserLogin(username string) (target string, master string, ok bool) {
	server := n.deps.Cfg.GetServer()
	if server == nil || !server.GetMasterUser().IsEnabled() {
		return "", "", false
	}

	return config.ParseMasterUserLogin(username, server.GetMasterUser().GetUserFormat())
}

// GetUserByUsernameForOIDCClaims retrieves user data needed for OIDC claim materialization.
func (n *NauthilusIDP) GetUserByUsernameForOIDCClaims(
	ctx *gin.Context,
	username string,
	client *config.OIDCClient,
	scopes []string,
) (*backend.User, error) {
	if client == nil {
		return nil, fmt.Errorf("OIDC user lookup unavailable: client is nil")
	}

	return n.GetUserByUsernameForOIDCClaimsCanonical(
		ctx,
		username,
		client,
		scopes,
		core.RemoteBackendRef{},
		core.IDPRequestContext{
			GrantType:       definitions.OIDCFlowDeviceCode,
			RequestedScopes: append([]string(nil), scopes...),
		},
	)
}

// GetUserByUsernameForOIDCClaimsCanonical loads OIDC claim material through only typed request state.
func (n *NauthilusIDP) GetUserByUsernameForOIDCClaimsCanonical(
	ctx *gin.Context,
	username string,
	client *config.OIDCClient,
	scopes []string,
	backendRef core.RemoteBackendRef,
	protocolContext core.IDPRequestContext,
) (*backend.User, error) {
	if n == nil || ctx == nil || ctx.Request == nil || client == nil {
		return nil, fmt.Errorf("canonical OIDC user lookup unavailable")
	}

	effectiveScopes := n.deps.Cfg.GetIDP().OIDC.GetEffectiveCustomScopes(client)
	attributeRequest := core.NewOIDCIdentityAttributeRequest(client, scopes, effectiveScopes)
	n.requestHostedResourceGroups(attributeRequest, client)

	typedContext := protocolContext
	typedContext.RequestedScopes = append([]string(nil), protocolContext.RequestedScopes...)

	entryPoint, err := idpOIDCLookupEntry(typedContext)
	if err != nil {
		return nil, err
	}

	outcome, _, err := n.authApplication.lookupIdentity(ctx, idpAuthApplicationRequest{
		attributeRequest: attributeRequest,
		clients:          resolvedClient(client),
		protocolContext:  typedContext,
		backendRef:       backendRef,
		username:         username,
		oidcClientID:     client.ClientID,
		entryPoint:       entryPoint,
	})
	if err != nil {
		return nil, err
	}

	if err := authFailureFromOutcome(outcome); err != nil {
		return nil, err
	}

	return backendUserFromAuthOutcome(outcome)
}

// GetUserByUsernameForSAMLCanonical loads SAML attributes through only typed request state.
func (n *NauthilusIDP) GetUserByUsernameForSAMLCanonical(
	ctx *gin.Context,
	username string,
	spConfig *config.SAML2ServiceProvider,
	backendRef core.RemoteBackendRef,
	protocolContext core.IDPRequestContext,
) (*backend.User, error) {
	if n == nil || ctx == nil || ctx.Request == nil || spConfig == nil {
		return nil, fmt.Errorf("canonical SAML user lookup unavailable")
	}

	attributeRequest := core.NewSAMLIdentityAttributeRequest(spConfig)
	typedContext := protocolContext
	typedContext.RequestedScopes = append([]string(nil), protocolContext.RequestedScopes...)

	outcome, _, err := n.authApplication.lookupIdentity(ctx, idpAuthApplicationRequest{
		attributeRequest: attributeRequest,
		protocolContext:  typedContext,
		backendRef:       backendRef,
		username:         username,
		samlEntityID:     spConfig.EntityID,
		entryPoint:       core.AuthnEntryIDPSAML,
	})
	if err != nil {
		return nil, err
	}

	if err := authFailureFromOutcome(outcome); err != nil {
		return nil, err
	}

	return backendUserFromAuthOutcome(outcome)
}

// GetClaims retrieves user attributes and maps them to OIDC/SAML claims for a specific client.

// GetClaims provides the exported GetClaims method.
func (n *NauthilusIDP) GetClaims(ctx *gin.Context, user *backend.User, client any, scopes []string) (map[string]any, map[string]any, error) {
	idTokenClaims := map[string]any{
		oidcClaimSubject:     user.ID,
		"name":               user.DisplayName,
		"preferred_username": user.Name,
	}
	accessTokenClaims := make(map[string]any)

	// Map attributes from backend using claim mappings when client is OIDCClient.
	if oidcClient, ok := client.(*config.OIDCClient); ok {
		effectiveCustomScopes := n.deps.Cfg.GetIDP().OIDC.GetEffectiveCustomScopes(oidcClient)

		// We need an AuthState to use FillIDTokenClaims
		// We can create a lightweight AuthState just for mapping
		authRaw := core.NewAuthStateFromContextWithDeps(ctx, n.deps.Auth())

		auth, ok := authRaw.(*core.AuthState)
		if !ok || auth == nil {
			return nil, nil, fmt.Errorf("failed to create AuthState for mapping")
		}

		if auth.Runtime.GUID == "" {
			auth.Runtime.GUID = ctx.GetString(definitions.CtxGUIDKey)
		}

		auth.ReplaceAllAttributes(user.Attributes)
		auth.SetResolvedGroups(user.Groups, user.GroupDistinguishedNames)

		auth.FillIDTokenClaims(&oidcClient.IDTokenClaims, idTokenClaims, scopes, effectiveCustomScopes)
		auth.FillAccessTokenClaims(&oidcClient.AccessTokenClaims, accessTokenClaims, scopes, effectiveCustomScopes)
	}

	return idTokenClaims, accessTokenClaims, nil
}
