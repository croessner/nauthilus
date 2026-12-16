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
	"fmt"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
)

// passwordProtocolBinding is the OIDC client or SAML service provider of one password attempt, or the IdP's own
// self-service portal, which has no peer. It resolves an OIDC client lazily and at most once, so dynamic clients cost
// one authoritative repository read per attempt however many decisions consult the binding.
type passwordProtocolBinding struct {
	ctx            context.Context
	idp            *NauthilusIDP
	client         *config.OIDCClient
	clientErr      error
	oidcClientID   string
	samlEntityID   string
	clientResolved bool
	// selfService binds the attempt to the self-service portal explicitly; a binding without peers is otherwise
	// incomplete.
	selfService bool
}

// newPasswordProtocolBinding binds one password attempt to its protocol peer without resolving it yet.
func (n *NauthilusIDP) newPasswordProtocolBinding(
	ctx context.Context,
	oidcClientID string,
	samlEntityID string,
) *passwordProtocolBinding {
	return &passwordProtocolBinding{
		ctx:          ctx,
		idp:          n,
		oidcClientID: oidcClientID,
		samlEntityID: samlEntityID,
	}
}

// newSelfServiceProtocolBinding binds one attempt to the IdP's own self-service portal, which has no protocol peer.
func (n *NauthilusIDP) newSelfServiceProtocolBinding(ctx context.Context) *passwordProtocolBinding {
	return &passwordProtocolBinding{ctx: ctx, idp: n, selfService: true}
}

// oidcClient returns the memoized authoritative resolution of the bound OIDC client,
// including a resolution error, so one attempt never mixes two resolution results.
func (b *passwordProtocolBinding) oidcClient() (*config.OIDCClient, error) {
	if !b.clientResolved {
		b.client, b.clientErr = b.idp.ResolveClient(b.ctx, b.oidcClientID)
		b.clientResolved = true
	}

	return b.client, b.clientErr
}

// Resolve answers for the bound OIDC client with the memoized resolution, so that every reader of one attempt
// shares one read of the client's owner. The binding knows no other client.
func (b *passwordProtocolBinding) Resolve(_ context.Context, clientID string) (*config.OIDCClient, error) {
	if clientID == "" || clientID != b.oidcClientID {
		return nil, clientregistry.ErrNotFound
	}

	return b.oidcClient()
}

// resolvedClient answers for a client its caller already holds, without asking any owner.
func resolvedClient(client *config.OIDCClient) clientregistry.ClientResolver {
	return clientregistry.ResolverFunc(func(_ context.Context, clientID string) (*config.OIDCClient, error) {
		if client == nil || clientID != client.ClientID {
			return nil, clientregistry.ErrNotFound
		}

		return client, nil
	})
}

// delayedResponse reports whether the bound peer enables delayed login-failure presentation.
// An unresolvable peer keeps the immediate presentation.
func (b *passwordProtocolBinding) delayedResponse() bool {
	if b.oidcClientID != "" {
		if client, err := b.oidcClient(); err == nil {
			return client.IsDelayedResponse()
		}
	}

	if b.samlEntityID != "" {
		if serviceProvider, ok := b.idp.FindSAMLServiceProvider(b.samlEntityID); ok {
			return serviceProvider.IsDelayedResponse()
		}
	}

	return false
}

// passwordlessLogin reports whether the bound peer allows signing in with a security key instead of the password.
// An unset peer setting inherits the identity default, and the self-service portal follows it directly; an
// unresolvable or missing peer never allows it. Unlike delayedResponse, an OIDC client that fails to resolve does not
// fall through to a SAML entity ID: the stricter answer wins, because this setting widens how a user may sign in.
func (b *passwordProtocolBinding) passwordlessLogin() bool {
	defaultValue := b.idp.deps.Cfg.GetIDP().WebAuthn.GetPasswordlessLogin()

	if b.selfService {
		return defaultValue
	}

	if b.oidcClientID != "" {
		client, err := b.oidcClient()

		return err == nil && client.GetPasswordlessLogin(defaultValue)
	}

	if b.samlEntityID != "" {
		serviceProvider, ok := b.idp.FindSAMLServiceProvider(b.samlEntityID)

		return ok && serviceProvider.GetPasswordlessLogin(defaultValue)
	}

	return false
}

// identityAttributes builds the attribute request an identity lookup must satisfy for the bound peer. The
// self-service portal releases no attributes, so its lookups request none, like its password logins.
func (b *passwordProtocolBinding) identityAttributes(
	protocolContext core.IDPRequestContext,
) (*core.IdentityAttributeRequest, error) {
	if b.selfService {
		return nil, nil
	}

	if b.oidcClientID != "" {
		client, err := b.oidcClient()
		if err != nil {
			return nil, err
		}

		effectiveScopes := b.idp.deps.Cfg.GetIDP().OIDC.GetEffectiveCustomScopes(client)

		return core.NewOIDCIdentityAttributeRequest(
			client, protocolContext.RequestedScopes, effectiveScopes,
		), nil
	}

	if b.samlEntityID != "" {
		serviceProvider, ok := b.idp.FindSAMLServiceProvider(b.samlEntityID)
		if !ok {
			return nil, fmt.Errorf("identity lookup SAML service provider not found")
		}

		return core.NewSAMLIdentityAttributeRequest(serviceProvider), nil
	}

	return nil, fmt.Errorf("identity lookup protocol binding is missing")
}
