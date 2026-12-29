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
	hostScopes  map[string]bool
	tenant      string
	redirects   managedresource.URIBound
	postLogout  managedresource.URIBound
	backchannel managedresource.URIBound
	grantTypes  []string
	scopesBound bool
}

// NewRules returns the rules of a tenant, or nil when managed clients are off for it. hostScopes are the scopes
// the configuration names at hooks of the server (config.HostScopes); a managed client may ask for them.
func NewRules(tenant *config.Tenant, hostScopes []string) *Rules {
	section := tenant.IDP()
	managed := section.OIDC.ManagedClients

	if !section.OIDC.Enabled || !managed.Enabled {
		return nil
	}

	rules := &Rules{
		section:     section,
		file:        clientregistry.NewStaticClients(section.OIDC.Clients),
		scopes:      map[string]bool{},
		hostScopes:  map[string]bool{},
		tenant:      tenant.Name(),
		redirects:   managedresource.NarrowingBound(managed.AllowedRedirectURIs),
		postLogout:  managedresource.NarrowingBound(managed.GetPostLogoutRedirectPatterns()),
		backchannel: managedresource.RequiredBound(managed.AllowedBackchannelLogoutURIs),
		grantTypes:  slices.Clone(managed.GetAllowedGrantTypes()),
		scopesBound: len(managed.AllowedScopes) > 0,
	}

	for _, scope := range section.OIDC.ManagedClientScopes(hostScopes) {
		rules.scopes[scope] = true
	}

	for _, scope := range hostScopes {
		rules.hostScopes[scope] = true
	}

	return rules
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

var _ managedresource.ClaimRules = (*Rules)(nil)

// FileClaims reports whether the configuration file holds a resource indicator: a client of the file owns it,
// or it is a hosted resource. The file wins.
func (r *Rules) FileClaims(resource string) bool {
	return r.section.OIDC.HoldsResource(resource)
}

var _ managedresource.WriteRules[Resource] = (*Rules)(nil)

// CheckWrite refuses the name of a resource as the identifier of a client, because both appear as audience of a token.
// It also holds a client that a hosted resource of the file lists as a static client to the rules of support
// access. A stored client is not refused for them: the listing may come after it, and every request decides.
func (r *Rules) CheckWrite(clientID string, resource *Resource) []FieldError {
	var found []FieldError

	if r.FileClaims(clientID) {
		found = append(found, FieldError{Field: fieldClientID, Detail: "is a resource indicator of the configuration file"})
	}

	hosted := r.section.OIDC.GetHostedResources()

	for index := range hosted {
		if !hosted[index].AdmitsClientID(clientID) {
			continue
		}

		if defect := config.HostedResourceClientDefect(r.Build(clientID, resource), &hosted[index]); defect != "" {
			found = append(found, FieldError{Field: fieldClientID, Detail: "is a static client of a hosted resource: " + defect})
		}
	}

	return found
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

	client := resource.protocolClient()
	client.ClientID = clientID
	client.ClientSecretDigest = config.OIDCClientSecretDigest(resource.ClientSecretDigest)
	client.IDTokenClaims = config.IDTokenClaims{Mappings: protocolMappings(resource.IDTokenClaims, managed.IDTokenClaims.Mappings)}
	client.AccessTokenClaims = config.AccessTokenClaims{
		Mappings: protocolMappings(resource.AccessTokenClaims, managed.AccessTokenClaims.Mappings),
	}
	client.AccessTokenLifetime = boundedLifetime(
		seconds(resource.AccessTokenLifetime), oidc.GetDefaultAccessTokenLifetime(), managed.GetMaximumAccessTokenLifetime(),
	)
	client.RefreshTokenLifetime = boundedLifetime(
		seconds(resource.RefreshTokenLifetime), oidc.GetDefaultRefreshTokenLifetime(), managed.GetMaximumRefreshTokenLifetime(),
	)
	client.ConsentTTL = seconds(resource.ConsentTTL)
	client.RequirePKCE = resource.RequirePKCE
	client.Source = config.OIDCClientSourceManaged
	client.ManagedSince = resource.CreatedAt

	return client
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
	return managedresource.LifecycleRules[Resource, *config.OIDCClient](s)
}

// NewRuleSet returns the rules of a configuration.
func NewRuleSet(configured config.File) RuleSet {
	hostScopes := config.HostScopes(configured)

	return managedresource.BuildRuleSet[Resource, *config.OIDCClient](configured, func(tenant *config.Tenant) *Rules {
		return NewRules(tenant, hostScopes)
	})
}
