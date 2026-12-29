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

package dcr

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

// RuntimePolicy revalidates stored registrations against current operator policy.
type RuntimePolicy struct {
	registration config.OIDCDynamicClientRegistrationConfig
	mfaLevels    map[string]int
}

// NewRuntimePolicy creates a current-policy dynamic-client resolver.
func NewRuntimePolicy(registration config.OIDCDynamicClientRegistrationConfig, mfaLevels map[string]int) RuntimePolicy {
	return RuntimePolicy{registration: registration, mfaLevels: mfaLevels}
}

// Resolve rejects retired records and only materializes privileges still allowed today.
func (p RuntimePolicy) Resolve(record *DynamicClientRecord) (*config.OIDCClient, error) { //nolint:gocyclo
	if record == nil || !knownProfile(record.Profile) || record.ProfileVersion != p.registration.GetProfileVersion() {
		return nil, ErrCorrupt
	}

	if !p.registration.Enabled || !p.registration.AcceptsProfile(record.Profile) || !validStoredMetadata(record) {
		return nil, ErrNotFound
	}

	allowedScopes := append(append([]string(nil), p.registration.RequiredScopes...), p.registration.OptionalScopes...)
	currentScopes := slices.DeleteFunc(splitScope(record.Scope), func(scope string) bool {
		return !slices.Contains(allowedScopes, scope)
	})

	if !p.holdsRequiredScopes(record.Profile, currentScopes) {
		return nil, ErrNotFound
	}

	grantTypes := append([]string(nil), record.GrantTypes...)
	if !p.registration.AllowRefreshTokens {
		grantTypes = slices.DeleteFunc(grantTypes, func(grantType string) bool { return grantType == GrantRefreshToken })
		currentScopes = slices.DeleteFunc(currentScopes, func(scope string) bool { return scope == definitions.ScopeOfflineAccess })
	}

	hasRefresh := slices.Contains(grantTypes, GrantRefreshToken)
	hasOfflineAccess := slices.Contains(currentScopes, definitions.ScopeOfflineAccess)

	if hasRefresh != hasOfflineAccess {
		return nil, ErrNotFound
	}

	client := record.OIDCClient()
	client.Scopes = currentScopes
	client.OptionalScopes = append([]string(nil), currentScopes...)
	client.GrantTypes = grantTypes
	client.RequiredMFALevel = max(record.RequiredMFALevel, p.registration.RequiredMFALevel)

	// Configuration lists are read-only; consumers own any mutable enrollment state.
	client.RequireMFA = p.registration.RequireMFA
	client.SupportedMFA = p.registration.SupportedMFA

	if err := config.ValidateRequiredMFALevel("dynamic_client.required_mfa_level", client.RequiredMFALevel, client.SupportedMFA, p.mfaLevels); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotFound, err)
	}

	client.AccessTokenLifetime = minimumPositiveDuration(record.AccessTokenTTL, p.registration.GetAccessTokenLifetimeFor(record.Profile))
	client.RefreshTokenLifetime = minimumPositiveDuration(record.RefreshTokenTTL, p.registration.GetRefreshTokenLifetime())
	p.applyProfileIssuance(client, currentScopes)

	return client, nil
}

// holdsRequiredScopes reports whether a registration holds every scope the operator imposes. The open profile imposes
// none: its programs register for what they want.
func (p RuntimePolicy) holdsRequiredScopes(profile string, scopes []string) bool {
	return profile == ProfileOpenClientV1 || !slices.ContainsFunc(p.registration.RequiredScopes, func(required string) bool {
		return !slices.Contains(scopes, required)
	})
}

// applyProfileIssuance materializes current token format, consent, login-failure presentation, passwordless login,
// claim mappings, and implied scopes.
// Implied scopes are limited to scopes registered for the client so authorization never widens them.
func (p RuntimePolicy) applyProfileIssuance(client *config.OIDCClient, registeredScopes []string) {
	client.AccessTokenType = p.registration.GetAccessTokenType()
	client.SkipConsent = p.registration.SkipConsent
	client.DelayedResponse = p.registration.DelayedResponse
	client.PasswordlessLogin = config.CloneOptionalBool(p.registration.PasswordlessLogin)
	client.IDTokenClaims = config.IDTokenClaims{Mappings: slices.Clone(p.registration.IDTokenClaims.Mappings)}
	client.AccessTokenClaims = config.AccessTokenClaims{Mappings: slices.Clone(p.registration.AccessTokenClaims.Mappings)}
	client.ImpliedScopes = slices.DeleteFunc(slices.Clone(p.registration.ImpliedScopes), func(scope string) bool {
		return !slices.Contains(registeredScopes, scope)
	})

	if client.IsOpenClient() {
		applyOpenIssuance(client)
	}
}

// applyOpenIssuance keeps the promises of the open profile whatever the shared settings say: consent is always asked,
// every login yields a refresh token, and an access token is opaque, so that it ends with its authorization.
func applyOpenIssuance(client *config.OIDCClient) {
	client.SkipConsent = false
	client.AccessTokenType = accessTokenTypeOpaque

	if !slices.Contains(client.ImpliedScopes, definitions.ScopeOfflineAccess) {
		client.ImpliedScopes = append(client.ImpliedScopes, definitions.ScopeOfflineAccess)
	}
}

// knownProfile reports whether a stored profile name is one this program ever wrote.
func knownProfile(profile string) bool {
	return profile == ProfileMailClientV1 || profile == ProfileOpenClientV1
}

// validStoredMetadata verifies immutable effective-profile invariants.
func validStoredMetadata(record *DynamicClientRecord) bool {
	if !strings.HasPrefix(record.ClientID, ClientIDPrefix) || !slices.Equal(record.ResponseTypes, []string{ResponseTypeCode}) ||
		!validSet(record.GrantTypes, []string{GrantAuthorizationCode, GrantRefreshToken}) ||
		!slices.Contains(record.GrantTypes, GrantAuthorizationCode) || !uniqueStrings(splitScope(record.Scope)) ||
		record.TokenEndpointAuthMethod != TokenEndpointAuthMethodNone || record.ApplicationType != ApplicationTypeNative ||
		record.SubjectType != SubjectTypePublic || record.IDTokenSignedResponseAlg != IDTokenSigningAlgorithm {
		return false
	}

	validate := validateRedirectURIs
	if record.Profile == ProfileOpenClientV1 {
		validate = validateOpenRedirectURIs
	}

	_, redirectErr := validate(record.RedirectURIs, len(record.RedirectURIs), 8_192)

	return redirectErr == nil
}

// minimumPositiveDuration returns the narrower positive duration.
func minimumPositiveDuration(stored time.Duration, current time.Duration) time.Duration {
	if stored <= 0 || current < stored {
		return current
	}

	return stored
}
