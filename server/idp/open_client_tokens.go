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
	stderrors "errors"
	"fmt"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	"github.com/redis/go-redis/v9"
)

// The refresh tokens of open clients follow draft-ietf-mailmaint-oauth-public, section 6.4. A renewal replaces the
// token, but the answer may never arrive. So the previous token yields the same successor again until the successor, or
// an access token issued with it, is used. From then on the previous token proves a copy, and its use ends the
// authorization with all its tokens.

const (
	// openRefreshGrace bounds how long a lost answer can be repeated. A device may be asleep for some days.
	openRefreshGrace = 7 * 24 * time.Hour
	// openRefreshRotationAttempts bounds how often a request starts over because another one rotated the token first.
	openRefreshRotationAttempts = 3
	// openRefreshFamilyReserve keeps the traces of an authorization beyond its last refresh token, at least as long as
	// an access token that a repeated answer issued shortly before the end.
	openRefreshFamilyReserve = config.OIDCOpenClientMaximumAccessTokenLifetime
	// openRefreshFamilyPrefix starts the part of a refresh token that names its authorization.
	openRefreshFamilyPrefix = "dcr_family_"
	// openRefreshFamilySeparator stands between the random part of a refresh token and its authorization.
	openRefreshFamilySeparator = "."
)

// errRefreshTokenJustRotated reports that a concurrent request replaced the presented refresh token.
var errRefreshTokenJustRotated = stderrors.New("refresh token was rotated by a concurrent request")

const confirmRefreshSuccessorScript = `
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
if redis.call('HGET', KEYS[2], 'successor') == ARGV[1] then redis.call('DEL', KEYS[2]) end
return 1
`

const revokeRefreshFamilyScript = `
local active = redis.call('GET', KEYS[1])
if not active or active == ARGV[3] then return 0 end
redis.call('DEL', ARGV[1] .. active)
redis.call('DEL', KEYS[1], KEYS[2])
redis.call('SET', KEYS[3], '1', 'PX', ARGV[2])
return 1
`

// issueOpenClientTokens issues the first tokens of an authorization. The refresh token exists before the access token,
// so that the access token can name both its authorization and the refresh token it came with.
func (n *NauthilusIDP) issueOpenClientTokens(
	ctx context.Context,
	client *config.OIDCClient,
	session *OIDCSession,
	accessResources []string,
) (string, string, string, time.Duration, error) {
	family, err := n.tokenGen.GenerateToken(openRefreshFamilyPrefix)
	if err != nil {
		return "", "", "", 0, fmt.Errorf("failed to generate refresh family: %w", err)
	}

	session.RefreshFamilyID = n.storage.refreshFamilyReference(family)

	refreshToken, err := n.newOpenRefreshToken(session, family)
	if err != nil {
		return "", "", "", 0, err
	}

	idToken, accessToken, expiresIn, err := n.issueIDAndAccessTokens(ctx, client, session, accessResources)
	if err != nil {
		return "", "", "", 0, err
	}

	if err := n.storage.StoreInitialDynamicRefreshToken(ctx, refreshToken, session, client.RefreshTokenLifetime); err != nil {
		_ = n.storage.DeleteAccessToken(ctx, accessToken)

		return "", "", "", 0, fmt.Errorf("failed to store dynamic refresh token: %w", err)
	}

	return idToken, accessToken, refreshToken, expiresIn, nil
}

// newOpenRefreshToken creates a refresh token for the authorization of a session and notes it as the current one. Only
// the token carries the name of the authorization; the session and the Redis keys know its digest.
func (n *NauthilusIDP) newOpenRefreshToken(session *OIDCSession, family string) (string, error) {
	token, err := n.tokenGen.GenerateToken(definitions.OIDCTokenPrefixRefreshToken)
	if err != nil {
		return "", fmt.Errorf("failed to generate refresh token: %w", err)
	}

	token += openRefreshFamilySeparator + family
	session.RefreshReference = n.storage.dynamicTokenReference(token)

	return token, nil
}

// exchangeOpenRefreshToken renews the tokens of an open client. The previous access token stays good until it expires:
// other connections of the program may still use it.
func (n *NauthilusIDP) exchangeOpenRefreshToken(
	ctx context.Context,
	refreshToken string,
	client *config.OIDCClient,
	session *OIDCSession,
	options TokenIssueOptions,
) (*OIDCSession, string, string, string, time.Duration, error) {
	for range openRefreshRotationAttempts {
		accessResources, err := n.grantAccessTokenResources(client, session, options)
		if err != nil {
			return nil, "", "", "", 0, err
		}

		idToken, accessToken, newRefreshToken, expiresIn, err := n.renewOpenTokens(ctx, refreshToken, client, session, accessResources)
		if err == nil {
			err = n.TouchDynamicClient(ctx, client, "refresh_exchange")
		}

		if err == nil {
			return session, idToken, accessToken, newRefreshToken, expiresIn, nil
		}

		if accessToken != "" {
			_ = n.storage.DeleteAccessToken(ctx, accessToken)
		}

		if !stderrors.Is(err, errRefreshTokenJustRotated) {
			return nil, "", "", "", 0, openRefreshError(err)
		}

		if session, err = n.storage.GetDynamicRefreshToken(ctx, refreshToken); err != nil {
			return nil, "", "", "", 0, openRefreshError(err)
		}
	}

	return nil, "", "", "", 0, errRefreshTokenJustRotated
}

// openRefreshError separates a refresh token that is no longer good from a failure of the store, after which the
// program tries again with the same token.
func openRefreshError(err error) error {
	if refreshTokenRefused(err) {
		return fmt.Errorf("%w: %w", ErrInvalidRefreshToken, err)
	}

	return err
}

// renewOpenTokens answers one renewal: with a new refresh token, or with the one that already replaced the presented
// token. An access token it returns together with an error was issued and must be deleted.
func (n *NauthilusIDP) renewOpenTokens(
	ctx context.Context,
	refreshToken string,
	client *config.OIDCClient,
	session *OIDCSession,
	accessResources []string,
) (idToken string, accessToken string, newRefreshToken string, expiresIn time.Duration, err error) {
	repeated := session.refreshSuccessor != ""
	newRefreshToken = session.refreshSuccessor

	if !repeated {
		if newRefreshToken, err = n.newOpenRefreshToken(session, refreshFamilyOf(refreshToken)); err != nil {
			return "", "", "", 0, err
		}
	}

	idToken, accessToken, expiresIn, err = n.issueIDAndAccessTokens(ctx, client, session, accessResources)
	if err != nil {
		return "", "", "", 0, err
	}

	if repeated {
		// The presented token may have been superseded meanwhile. Only the state after issuing counts.
		_, err = n.storage.GetDynamicRefreshToken(ctx, refreshToken)
	} else {
		err = n.storage.RotateDynamicRefreshToken(ctx, refreshToken, newRefreshToken, session, client.RefreshTokenLifetime)
	}

	return idToken, accessToken, newRefreshToken, expiresIn, err
}

// refreshFamilyOf returns the authorization a refresh token of an open client names, or an empty string.
func refreshFamilyOf(token string) string {
	_, family, _ := strings.Cut(token, openRefreshFamilySeparator)
	if !strings.HasPrefix(family, openRefreshFamilyPrefix) {
		return ""
	}

	return family
}

// refreshFamilyReference hides an authorization name from Redis keys.
func (s *RedisTokenStorage) refreshFamilyReference(family string) string {
	return s.redis.GetSecurityManager().IndexDigest("oidc-dynamic-refresh-family", family)
}

// refreshLocators returns the references under which the owner of a refresh token is found: the token itself and, for
// an open client, its authorization. The latter outlives the trace of a single token.
func (s *RedisTokenStorage) refreshLocators(token string) []string {
	references := []string{s.dynamicTokenReference(token)}

	if family := refreshFamilyOf(token); family != "" {
		references = append(references, s.refreshFamilyReference(family))
	}

	return references
}

// refreshFamilyLifetime returns how long the traces of an authorization live after the refresh token was issued.
func refreshFamilyLifetime(token string, lifetime time.Duration) time.Duration {
	if refreshFamilyOf(token) == "" {
		return lifetime
	}

	return lifetime + openRefreshFamilyReserve
}

// resolveRefreshOwner finds the subject slot of a refresh token. The reference of the token itself may be missing
// although the token is good, because it is written to another slot than the token: then the authorization leads there.
func (s *RedisTokenStorage) resolveRefreshOwner(ctx context.Context, token string) (owner oidcSubjectKeys, err error) {
	for _, reference := range s.refreshLocators(token) {
		if owner, err = s.resolveTokenOwner(ctx, reference); !stderrors.Is(err, redis.Nil) {
			return owner, err
		}
	}

	return owner, err
}

// rememberedSuccessor returns the encrypted refresh token to repeat after a lost answer, or an empty string for a
// client whose tokens end at once.
func (s *RedisTokenStorage) rememberedSuccessor(token string) (string, error) {
	if refreshFamilyOf(token) == "" {
		return "", nil
	}

	return s.redis.GetSecurityManager().Encrypt(token)
}

// decodeRefreshSuccessor returns the session of the token that replaced the presented one, together with that token.
func (s *RedisTokenStorage) decodeRefreshSuccessor(owner oidcSubjectKeys, result []any) (*OIDCSession, error) {
	if len(result) != 4 {
		return nil, fmt.Errorf("missing refresh token successor")
	}

	encrypted, ok := result[3].(string)
	if !ok {
		return nil, fmt.Errorf("invalid refresh token successor")
	}

	session, err := s.decodeResolvedDynamicRefresh(owner, result[:3])
	if err != nil {
		return nil, err
	}

	session.refreshSuccessor, err = s.redis.GetSecurityManager().Decrypt(encrypted)

	return session, err
}

// confirmRefreshSuccessor notes the use of a token of an open client: the program received the refresh token that came
// with it, so the one before is superseded. It rejects the tokens of a revoked authorization.
func (s *RedisTokenStorage) confirmRefreshSuccessor(ctx context.Context, owner oidcSubjectKeys, session *OIDCSession) error {
	if session.RefreshReference == "" || session.RefreshFamilyID == "" {
		return nil
	}

	valid, err := s.redis.GetWriteHandle().Eval(ctx, confirmRefreshSuccessorScript, []string{
		owner.entry(oidcDynamicRefreshRevoked, session.RefreshFamilyID),
		owner.entry(oidcDynamicRefreshGrace, session.RefreshFamilyID),
	}, session.RefreshReference).Int64()
	if err != nil {
		return tokenStateReadError(err)
	}

	if valid != 1 {
		return ErrDynamicTokenRevoked
	}

	return nil
}

// revokeForgottenRefreshToken handles a refresh token without a trace of its own. If it names an authorization that is
// still alive, it is one of its earlier tokens, and the authorization ends. The name is as secret as the token. The
// current token has no trace either once it has expired; it proves nothing.
func (s *RedisTokenStorage) revokeForgottenRefreshToken(ctx context.Context, owner oidcSubjectKeys, token string) error {
	family := refreshFamilyOf(token)
	if family == "" {
		return redis.Nil
	}

	family = s.refreshFamilyReference(family)

	revoked, err := s.redis.GetWriteHandle().Eval(ctx, revokeRefreshFamilyScript, []string{
		owner.entry(oidcDynamicRefreshFamily, family),
		owner.entry(oidcDynamicRefreshGrace, family),
		owner.entry(oidcDynamicRefreshRevoked, family),
	}, owner.entry(oidcRefreshTokenKeyKind, ""), oidcDynamicRefreshRevokedTTL.Milliseconds(), s.dynamicTokenReference(token)).Int64()
	if err != nil {
		return err
	}

	if revoked != 1 {
		return redis.Nil
	}

	s.auditor.Record(ctx, dcr.AuditEvent{
		Operation: auditRefreshReplay, Outcome: dcr.AuditOutcomeRevoked, Reason: refreshAncestorReuse, Profile: dcr.ProfileOpenClientV1,
	})

	return ErrDynamicRefreshTokenReuse
}
