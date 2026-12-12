// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"errors"

	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/gin-gonic/gin"
)

// ErrPasskeyIdentityUnavailable reports that a passwordless login cannot resolve the named account: the protocol peer
// or, for the self-service portal, the identity default does not allow passwordless login, a protocol-bound lookup
// has no or two peers, or the name is a master-user login. Callers must answer it exactly like an unknown account.
var ErrPasskeyIdentityUnavailable = errors.New("passkey identity unavailable")

// LookupPasskeyIdentity resolves the account a passwordless login names, without a password, through the dedicated
// passkey lookup entry bound to exactly one OIDC client or SAML service provider. The account itself is the MFA
// identity; master-user logins are refused because a security key cannot stand in for the master's password. The
// result reuses PasswordAuthentication although no password was checked. Refusals return before any backend lookup,
// so they are faster than an unknown account; callers must not rely on uniform latency. Call it on the IdP of the
// serving tenant.
func (n *NauthilusIDP) LookupPasskeyIdentity(
	ctx *gin.Context,
	username string,
	oidcClientID string,
	samlEntityID string,
	protocolContext core.IDPRequestContext,
) (PasswordAuthentication, error) {
	if n == nil || ctx == nil || ctx.Request == nil || (oidcClientID == "") == (samlEntityID == "") {
		return PasswordAuthentication{}, ErrPasskeyIdentityUnavailable
	}

	return n.lookupPasskeyIdentity(
		ctx, username, n.newPasswordProtocolBinding(ctx.Request.Context(), oidcClientID, samlEntityID), protocolContext,
	)
}

// LookupSelfServicePasskeyIdentity resolves the account a passwordless login to the self-service portal names, like
// LookupPasskeyIdentity but without a protocol peer: the portal follows the identity default for passwordless login
// and requests no attributes. Call it on the IdP of the serving tenant.
func (n *NauthilusIDP) LookupSelfServicePasskeyIdentity(
	ctx *gin.Context,
	username string,
	protocolContext core.IDPRequestContext,
) (PasswordAuthentication, error) {
	if n == nil || ctx == nil || ctx.Request == nil {
		return PasswordAuthentication{}, ErrPasskeyIdentityUnavailable
	}

	return n.lookupPasskeyIdentity(ctx, username, n.newSelfServiceProtocolBinding(ctx.Request.Context()), protocolContext)
}

// IsSelfServicePasswordlessLoginEnabled reports whether the self-service portal of the serving tenant allows signing in
// with a security key instead of the password. The portal has no peer, so it follows the identity default.
func (n *NauthilusIDP) IsSelfServicePasswordlessLoginEnabled() bool {
	return n != nil && n.newSelfServiceProtocolBinding(context.Background()).passwordlessLogin()
}

// lookupPasskeyIdentity resolves username through the passkey lookup entry of binding once the binding allows
// passwordless login and the name is no master-user login. The account itself is the MFA identity.
func (n *NauthilusIDP) lookupPasskeyIdentity(
	ctx *gin.Context,
	username string,
	binding *passwordProtocolBinding,
	protocolContext core.IDPRequestContext,
) (PasswordAuthentication, error) {
	if !binding.passwordlessLogin() {
		return PasswordAuthentication{}, ErrPasskeyIdentityUnavailable
	}

	if _, _, masterLogin := n.masterUserLogin(username); masterLogin {
		return PasswordAuthentication{}, ErrPasskeyIdentityUnavailable
	}

	result, err := n.lookupPasswordIdentity(ctx, username, binding, core.AuthnEntryIDPPasskeyIdentity, protocolContext)
	if err != nil {
		return PasswordAuthentication{}, err
	}

	result.MFAUser = result.User
	result.MFABackendRef = result.BackendRef

	return result, nil
}
