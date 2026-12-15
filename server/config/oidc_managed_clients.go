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

package config

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

const (
	oidcManagedClientsPath = "identity.oidc.managed_clients."

	oidcManagedKeyAllowedRedirectURIs         = "allowed_redirect_uris"
	oidcManagedKeyMaximumAccessTokenLifetime  = "maximum_access_token_lifetime"
	oidcManagedKeyMaximumRefreshTokenLifetime = "maximum_refresh_token_lifetime"
	oidcManagedKeyDeletionGracePeriod         = "deletion_grace_period"

	oidcManagedDefaultMaximumAccessTokenLifetime  = time.Hour
	oidcManagedDefaultMaximumRefreshTokenLifetime = 30 * 24 * time.Hour
	oidcManagedDefaultDeletionGracePeriod         = 15 * time.Minute
)

// OIDCManagedClientsConfig switches managed OIDC clients on for one identity section and bounds what the
// management API may create there. The bounds are file-owned on purpose: a credential that may write clients
// must not be able to widen them.
type OIDCManagedClientsConfig struct {
	// AllowedRedirectURIs lists the patterns a redirect URI of a managed client has to lie within.
	AllowedRedirectURIs []string `mapstructure:"allowed_redirect_uris"`
	// AllowedPostLogoutRedirectURIs lists the patterns for post-logout redirect URIs and front-channel logout
	// URIs. Without it the patterns of AllowedRedirectURIs apply.
	AllowedPostLogoutRedirectURIs []string `mapstructure:"allowed_post_logout_redirect_uris"`
	// AllowedBackchannelLogoutURIs lists the patterns for back-channel logout URIs, which make the server send
	// requests. Without it no managed client may carry one.
	AllowedBackchannelLogoutURIs []string `mapstructure:"allowed_backchannel_logout_uris"`
	// AllowedScopes lists the scopes a managed client may ask for. Without it every scope the provider
	// supports is allowed, except the scopes of Nauthilus itself.
	AllowedScopes []string `mapstructure:"allowed_scopes"`
	// AllowedGrantTypes lists the grant types a managed client may use.
	AllowedGrantTypes []string `mapstructure:"allowed_grant_types"`
	// IDTokenClaims and AccessTokenClaims are the claim mappings of every managed client. A client cannot
	// bring its own, because a mapping releases backend attributes.
	IDTokenClaims               IDTokenClaims     `mapstructure:"id_token_claims" validate:"omitempty"`
	AccessTokenClaims           AccessTokenClaims `mapstructure:"access_token_claims" validate:"omitempty"`
	MaximumAccessTokenLifetime  time.Duration     `mapstructure:"maximum_access_token_lifetime"`
	MaximumRefreshTokenLifetime time.Duration     `mapstructure:"maximum_refresh_token_lifetime"`
	// DeletionGracePeriod is how long the identifier of a deleted client stays unusable.
	DeletionGracePeriod time.Duration `mapstructure:"deletion_grace_period"`
	Enabled             bool          `mapstructure:"enabled"`
}

// GetAllowedGrantTypes returns the grant types a managed client may use: the configured ones, or the
// authorization code and refresh token grants.
func (c OIDCManagedClientsConfig) GetAllowedGrantTypes() []string {
	if len(c.AllowedGrantTypes) > 0 {
		return c.AllowedGrantTypes
	}

	return []string{definitions.OIDCFlowAuthorizationCode, definitions.OIDCFlowRefreshToken}
}

// GetMaximumAccessTokenLifetime returns the longest access token lifetime of a managed client.
func (c OIDCManagedClientsConfig) GetMaximumAccessTokenLifetime() time.Duration {
	return defaultDuration(c.MaximumAccessTokenLifetime, oidcManagedDefaultMaximumAccessTokenLifetime)
}

// GetMaximumRefreshTokenLifetime returns the longest refresh token lifetime of a managed client.
func (c OIDCManagedClientsConfig) GetMaximumRefreshTokenLifetime() time.Duration {
	return defaultDuration(c.MaximumRefreshTokenLifetime, oidcManagedDefaultMaximumRefreshTokenLifetime)
}

// GetDeletionGracePeriod returns how long the identifier of a deleted client stays unusable.
func (c OIDCManagedClientsConfig) GetDeletionGracePeriod() time.Duration {
	return defaultDuration(c.DeletionGracePeriod, oidcManagedDefaultDeletionGracePeriod)
}

// GetPostLogoutRedirectPatterns returns the pattern texts for post-logout and front-channel logout URIs.
func (c OIDCManagedClientsConfig) GetPostLogoutRedirectPatterns() []string {
	if len(c.AllowedPostLogoutRedirectURIs) > 0 {
		return c.AllowedPostLogoutRedirectURIs
	}

	return c.AllowedRedirectURIs
}

// ManagedClientScopes returns the scopes a managed client of the section may ask for: the configured list, or
// every scope the provider supports that is not a scope of Nauthilus itself.
func (o *OIDCConfig) ManagedClientScopes() []string {
	if o == nil {
		return nil
	}

	if len(o.ManagedClients.AllowedScopes) > 0 {
		return o.ManagedClients.AllowedScopes
	}

	scopes := make([]string, 0, len(o.GetScopesSupported())+len(o.CustomScopes))

	for scope := range o.supportedScopeSet() {
		if !strings.HasPrefix(scope, definitions.ScopeNauthilusPrefix) {
			scopes = append(scopes, scope)
		}
	}

	slices.Sort(scopes)

	return scopes
}

// supportedScopeSet returns the scopes the provider of the section knows: the supported list and the custom
// scopes of the section.
func (o *OIDCConfig) supportedScopeSet() map[string]bool {
	supported := make(map[string]bool, len(o.GetScopesSupported())+len(o.CustomScopes))
	for _, scope := range o.GetScopesSupported() {
		supported[scope] = true
	}

	for index := range o.CustomScopes {
		supported[o.CustomScopes[index].Name] = true
	}

	return supported
}

// validateIDPOIDCManagedClients checks the switch and the bounds of managed clients of one identity section.
func (f *FileSettings) validateIDPOIDCManagedClients() error {
	if f == nil || f.IDP == nil || !f.IDP.OIDC.ManagedClients.Enabled {
		return nil
	}

	oidc := &f.IDP.OIDC
	managed := oidc.ManagedClients

	if !oidc.Enabled {
		return NewValidationProblem("identity.oidc.enabled", "must be enabled when managed clients are enabled")
	}

	if !f.GetEtcd().IsEnabled() {
		return NewValidationProblem(oidcManagedClientsPath+"enabled", "needs the managed resource store: set storage.etcd.endpoints")
	}

	if len(managed.AllowedRedirectURIs) == 0 {
		return NewValidationProblem(oidcManagedClientsPath+oidcManagedKeyAllowedRedirectURIs, "must list at least one pattern")
	}

	for _, patterns := range []struct {
		key   string
		texts []string
	}{
		{oidcManagedKeyAllowedRedirectURIs, managed.AllowedRedirectURIs},
		{"allowed_post_logout_redirect_uris", managed.AllowedPostLogoutRedirectURIs},
		{"allowed_backchannel_logout_uris", managed.AllowedBackchannelLogoutURIs},
	} {
		if err := validateOIDCRedirectPatterns(oidcManagedClientsPath+patterns.key, patterns.texts); err != nil {
			return err
		}
	}

	if err := validateOIDCManagedGrantTypes(managed.AllowedGrantTypes); err != nil {
		return err
	}

	if err := validateOIDCManagedScopes(oidc); err != nil {
		return err
	}

	return validateOIDCManagedDurations(managed)
}

// validateOIDCRedirectPatterns reports the first pattern of a list that does not parse.
func validateOIDCRedirectPatterns(path string, texts []string) error {
	for index, text := range texts {
		if _, err := ParseOIDCRedirectURIPattern(text); err != nil {
			return NewValidationProblem(fmt.Sprintf("%s[%d]", path, index), err.Error())
		}
	}

	return nil
}

// validateOIDCManagedGrantTypes admits the two grants of a user-facing client. The client credentials grant
// stays with the clients of the file: a client the API can create must never become a service caller.
func validateOIDCManagedGrantTypes(grantTypes []string) error {
	for index, grantType := range grantTypes {
		if grantType != definitions.OIDCFlowAuthorizationCode && grantType != definitions.OIDCFlowRefreshToken {
			return NewValidationProblem(
				fmt.Sprintf("%sallowed_grant_types[%d]", oidcManagedClientsPath, index),
				"must be authorization_code or refresh_token",
			)
		}
	}

	return nil
}

// validateOIDCManagedScopes requires every allowed scope to be known to the provider and keeps the scopes of
// Nauthilus itself out.
func validateOIDCManagedScopes(oidc *OIDCConfig) error {
	supported := oidc.supportedScopeSet()

	for index, scope := range oidc.ManagedClients.AllowedScopes {
		path := fmt.Sprintf("%sallowed_scopes[%d]", oidcManagedClientsPath, index)

		if strings.HasPrefix(scope, definitions.ScopeNauthilusPrefix) {
			return NewValidationProblem(path, "must not be a scope of Nauthilus itself")
		}

		if !supported[scope] {
			return NewValidationProblem(path, fmt.Sprintf("scope %q is not supported by the provider", scope))
		}
	}

	return nil
}

// validateOIDCManagedDurations refuses negative durations and a grace period shorter than the lifetime of an
// authorization code, which the grace period has to outlast.
func validateOIDCManagedDurations(managed OIDCManagedClientsConfig) error {
	for key, value := range map[string]time.Duration{
		oidcManagedKeyMaximumAccessTokenLifetime:  managed.MaximumAccessTokenLifetime,
		oidcManagedKeyMaximumRefreshTokenLifetime: managed.MaximumRefreshTokenLifetime,
		oidcManagedKeyDeletionGracePeriod:         managed.DeletionGracePeriod,
	} {
		if value < 0 {
			return NewValidationProblem(oidcManagedClientsPath+key, "must not be negative")
		}
	}

	if minimum := definitions.ManagedClientMinimumDeletionGrace; managed.GetDeletionGracePeriod() < minimum {
		return NewValidationProblem(oidcManagedClientsPath+oidcManagedKeyDeletionGracePeriod, fmt.Sprintf("must be at least %s", minimum))
	}

	return nil
}
