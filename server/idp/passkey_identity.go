// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"errors"

	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/gin-gonic/gin"
)

// ErrPasskeyIdentityUnavailable reports that a passwordless login cannot resolve the named account: the protocol peer
// does not allow passwordless login, no peer is bound, or the name is a master-user login. Callers must answer it
// exactly like an unknown account.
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

	binding := n.newPasswordProtocolBinding(ctx.Request.Context(), oidcClientID, samlEntityID)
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
