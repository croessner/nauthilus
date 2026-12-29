// Copyright (C) 2026 Christian Rößner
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

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// introspectionOutcome names how one token introspection ended. It is the outcome label of the introspection
// metric and a field of the introspection notice, so its values stay few and fixed.
type introspectionOutcome string

const (
	introspectionActive         introspectionOutcome = "active"
	introspectionMissingToken   introspectionOutcome = "missing_token"
	introspectionInvalidToken   introspectionOutcome = "invalid_token"
	introspectionNotAccessToken introspectionOutcome = "not_access_token"
	introspectionNotPermitted   introspectionOutcome = "not_permitted"
	introspectionUnavailable    introspectionOutcome = "unavailable"
	introspectionInvalidClient  introspectionOutcome = "invalid_client"

	// logKeyIntrospectionOutcome is the notice field that carries the introspectionOutcome.
	logKeyIntrospectionOutcome = "introspection_outcome"

	// idpFlowIntrospect is the IdP flow name of a token introspection in notices.
	idpFlowIntrospect = "introspect"
)

// finishIntrospection reports one finished introspection as a notice and a count. The notice names the client
// that authenticated, or the one a refused caller presented; the count names only an authenticated client, so
// that a caller cannot add label values.
func (h *OIDCHandler) finishIntrospection(ctx *gin.Context, client *config.OIDCClient, outcome introspectionOutcome) {
	caller, label := oidcTokenRequestClientID(ctx), definitions.NotAvailable
	if client != nil {
		caller, label = client.ClientID, h.metricClientID(client)
	}

	stats.GetMetrics().GetIdpTokenIntrospectionsTotal().WithLabelValues(label, string(outcome)).Inc()
	h.logCompletedOIDCFlowRequest(ctx, idpFlowIntrospect, "", caller, logKeyIntrospectionOutcome, string(outcome))
}

// oidcClientResolver resolves a static or dynamic client by its id.
type oidcClientResolver func(ctx context.Context, clientID string) (*config.OIDCClient, error)

// accessTokenIntrospectionPolicy decides whether an authenticated client may see a validated access token.
type accessTokenIntrospectionPolicy struct {
	resources     *idp.ResourceRegistry
	resolveClient oidcClientResolver
}

// introspectionPolicy binds the introspection decision to the current resource registry and client lookup.
func (h *OIDCHandler) introspectionPolicy() accessTokenIntrospectionPolicy {
	return accessTokenIntrospectionPolicy{resources: h.idp.ResourceRegistry(), resolveClient: h.idp.ResolveClient}
}

// allows binds tokens to their recipient, an explicitly authorized backchannel inspector, or a resource
// server with delegated user-token introspection authority.
func (p accessTokenIntrospectionPolicy) allows(ctx context.Context, caller *config.OIDCClient, claims jwt.MapClaims) bool {
	// Introspection authority is a privilege of clients an operator set up; a dynamically registered client
	// never holds it.
	if !caller.IsOperatorOwned() {
		return false
	}

	if p.addresses(caller, claims) {
		return true
	}

	if caller.AllowsBackchannelIntrospection() && oidcbearer.IsBackchannelAccessToken(claims) {
		return true
	}

	return p.allowsDelegatedUserToken(ctx, caller, claims)
}

// addresses reports whether the client is a recipient of the token. An audience that is a registered resource means the
// resource, even if a client has the same name: a managed client can be created with the host name of a mail server.
// The client that got the token stays a recipient.
func (p accessTokenIntrospectionPolicy) addresses(caller *config.OIDCClient, claims jwt.MapClaims) bool {
	if !oidcbearer.HasAudience(claims, caller.ClientID) {
		return false
	}

	issuingClientID, ok := idp.AccessTokenIssuingClient(claims)

	return ok && issuingClientID == caller.ClientID || !p.resources.Holds(caller.ClientID)
}

// allowsDelegatedUserToken applies token_introspection to user access tokens of other clients. A token
// bound to resources is visible only to the owner of one of them; a plain token only when its issuing
// client is allowlisted. An issuing client that cannot be resolved denies the request.
func (p accessTokenIntrospectionPolicy) allowsDelegatedUserToken(ctx context.Context, caller *config.OIDCClient, claims jwt.MapClaims) bool {
	if !caller.AllowsTokenIntrospection() || !isUserAccessToken(claims) {
		return false
	}

	issuingClientID, ok := idp.AccessTokenIssuingClient(claims)
	if !ok {
		return false
	}

	resources, ok := idp.AccessTokenResourceAudiences(claims, issuingClientID)
	if !ok {
		return false
	}

	token := idp.IntrospectedUserToken{Resources: resources}

	if len(resources) == 0 {
		if p.resolveClient == nil {
			return false
		}

		issuing, err := p.resolveClient(ctx, issuingClientID)
		if err != nil || issuing == nil {
			return false
		}

		token.IssuingClient = issuing
	}

	return p.resources.MayIntrospect(caller, token)
}

// isUserAccessToken accepts access tokens that carry no service-token discriminator and no Nauthilus API audience.
func isUserAccessToken(claims jwt.MapClaims) bool {
	if !oidcbearer.HasTokenType(claims, definitions.TokenTypeAccessToken) {
		return false
	}

	if _, service := claims[definitions.ClaimClientID]; service {
		return false
	}

	return !oidcbearer.HasAudience(claims, definitions.AudienceBackchannelAPI) &&
		!oidcbearer.HasAudience(claims, definitions.AudiencePolicyAPI)
}
