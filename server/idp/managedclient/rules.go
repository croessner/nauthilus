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

package managedclient

import (
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

// Rules is what a managed client of one tenant has to keep: the bounds of the configuration file and the facts
// of the identity section a record is checked against. It is built once from the configuration the process
// started with; identity is bound to a restart, so the rules never change while the process runs.
type Rules struct {
	section     *config.IDPSection
	file        clientregistry.StaticClients
	scopes      map[string]bool
	tenant      string
	redirects   []config.OIDCRedirectURIPattern
	postLogout  []config.OIDCRedirectURIPattern
	backchannel []config.OIDCRedirectURIPattern
	grantTypes  []string
}

// NewRules returns the rules of a tenant, or nil when managed clients are off for it. The patterns were
// validated when the configuration was loaded; one that does not parse here admits nothing.
func NewRules(tenant *config.Tenant) *Rules {
	section := tenant.IDP()
	managed := section.OIDC.ManagedClients

	if !section.OIDC.Enabled || !managed.Enabled {
		return nil
	}

	rules := &Rules{
		section:     section,
		file:        clientregistry.NewStaticClients(section.OIDC.Clients),
		scopes:      map[string]bool{},
		tenant:      tenant.Name(),
		redirects:   parsePatterns(managed.AllowedRedirectURIs),
		postLogout:  parsePatterns(managed.GetPostLogoutRedirectPatterns()),
		backchannel: parsePatterns(managed.AllowedBackchannelLogoutURIs),
		grantTypes:  slices.Clone(managed.GetAllowedGrantTypes()),
	}

	for _, scope := range section.OIDC.ManagedClientScopes() {
		rules.scopes[scope] = true
	}

	return rules
}

// parsePatterns returns the patterns of a list of texts and leaves out what does not parse.
func parsePatterns(texts []string) []config.OIDCRedirectURIPattern {
	patterns := make([]config.OIDCRedirectURIPattern, 0, len(texts))

	for _, text := range texts {
		if pattern, err := config.ParseOIDCRedirectURIPattern(text); err == nil {
			patterns = append(patterns, pattern)
		}
	}

	return patterns
}

// Tenant returns the effective name of the tenant the rules belong to.
func (r *Rules) Tenant() string {
	return r.tenant
}

// GracePeriod returns how long the identifier of a deleted client stays unusable.
func (r *Rules) GracePeriod() time.Duration {
	return r.section.OIDC.ManagedClients.GetDeletionGracePeriod()
}

// FileOwned reports whether a client of the configuration file carries an identifier.
func (r *Rules) FileOwned(clientID string) bool {
	_, owned := r.file.Lookup(clientID)

	return owned
}

// FileIDs returns the identifiers of the clients of the configuration file.
func (r *Rules) FileIDs() []string {
	ids := make([]string, 0, len(r.section.OIDC.Clients))

	for index := range r.section.OIDC.Clients {
		ids = append(ids, r.section.OIDC.Clients[index].ClientID)
	}

	return ids
}

// Build returns the client the protocol paths use for a valid resource. Lifetimes are bounded here as well as
// in the check, so that a default of the provider above the bound does not pass through a record that names
// no lifetime.
func (r *Rules) Build(clientID string, resource *Resource) *config.OIDCClient {
	oidc := &r.section.OIDC
	managed := oidc.ManagedClients

	return &config.OIDCClient{
		Name:                              resource.Name,
		ClientID:                          clientID,
		ClientSecretDigest:                config.OIDCClientSecretDigest(resource.ClientSecretDigest),
		ClientPublicKey:                   resource.ClientPublicKey,
		ClientPublicKeyAlgorithm:          resource.ClientPublicKeyAlgorithm,
		RedirectURIs:                      slices.Clone(resource.RedirectURIs),
		Scopes:                            slices.Clone(resource.Scopes),
		GrantTypes:                        slices.Clone(resource.GrantTypes),
		RequireMFA:                        slices.Clone(resource.RequireMFA),
		SupportedMFA:                      slices.Clone(resource.SupportedMFA),
		RequiredMFALevel:                  resource.RequiredMFALevel,
		PostLogoutRedirectURIs:            slices.Clone(resource.PostLogoutRedirectURIs),
		BackChannelLogoutURI:              resource.BackChannelLogoutURI,
		FrontChannelLogoutURI:             resource.FrontChannelLogoutURI,
		FrontChannelLogoutSessionRequired: resource.FrontChannelLogoutSessionRequired,
		AccessTokenType:                   resource.AccessTokenType,
		TokenEndpointAuthMethod:           resource.TokenEndpointAuthMethod,
		IDTokenClaims:                     config.IDTokenClaims{Mappings: slices.Clone(managed.IDTokenClaims.Mappings)},
		AccessTokenClaims:                 config.AccessTokenClaims{Mappings: slices.Clone(managed.AccessTokenClaims.Mappings)},
		AccessTokenLifetime: boundedLifetime(
			seconds(resource.AccessTokenLifetime), oidc.GetDefaultAccessTokenLifetime(), managed.GetMaximumAccessTokenLifetime(),
		),
		RefreshTokenLifetime: boundedLifetime(
			seconds(resource.RefreshTokenLifetime), oidc.GetDefaultRefreshTokenLifetime(), managed.GetMaximumRefreshTokenLifetime(),
		),
		RequirePKCE:  resource.RequirePKCE,
		Source:       config.OIDCClientSourceManaged,
		ManagedSince: resource.CreatedAt,
	}
}

// boundedLifetime returns the lifetime of a client, or the default of the provider when the client names
// none, and never more than the bound.
func boundedLifetime(lifetime, fallback, maximum time.Duration) time.Duration {
	if lifetime <= 0 {
		lifetime = fallback
	}

	return min(lifetime, maximum)
}

var _ managedresource.Rules[Resource, *config.OIDCClient] = (*Rules)(nil)

// RuleSet holds the rules of every tenant that has managed clients on, by effective tenant name.
type RuleSet map[string]*Rules

// lifecycle returns the rules as the lifecycle of managed resources takes them.
func (s RuleSet) lifecycle() map[string]managedresource.Rules[Resource, *config.OIDCClient] {
	rules := make(map[string]managedresource.Rules[Resource, *config.OIDCClient], len(s))

	// A nil entry stays out: as an interface it would no longer compare equal to nil.
	for tenant, tenantRules := range s {
		if tenantRules != nil {
			rules[tenant] = tenantRules
		}
	}

	return rules
}

// NewRuleSet returns the rules of a configuration.
func NewRuleSet(configured config.File) RuleSet {
	set := RuleSet{}

	for _, tenant := range config.AllTenantsOf(configured) {
		if rules := NewRules(tenant); rules != nil {
			set[rules.tenant] = rules
		}
	}

	return set
}
