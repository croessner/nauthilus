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

package managedsp

import (
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

// Rules is what a managed service provider of one tenant has to keep: the bounds of the configuration file and
// the facts of the identity section a record is checked against. It is built once from the configuration the
// process started with; identity is bound to a restart, so the rules never change while the process runs.
type Rules struct {
	section *config.IDPSection
	// fileEntityIDs maps the record identifier of every service provider of the file to its entity ID.
	fileEntityIDs map[string]string
	// allowed holds the attributes of the file as a set, so that a check looks each one up once.
	allowed     map[string]bool
	tenant      string
	fileIDs     []string
	attributes  []string
	acs         []config.OIDCRedirectURIPattern
	logout      []config.OIDCRedirectURIPattern
	backchannel []config.OIDCRedirectURIPattern
}

var _ managedresource.Rules[Resource, *config.SAML2ServiceProvider] = (*Rules)(nil)

// NewRules returns the rules of a tenant, or nil when managed service providers are off for it.
func NewRules(tenant *config.Tenant) *Rules {
	section := tenant.IDP()
	managed := section.SAML2.ManagedServiceProviders

	if !section.SAML2.Enabled || !managed.Enabled {
		return nil
	}

	rules := &Rules{
		section:       section,
		fileEntityIDs: map[string]string{},
		allowed:       map[string]bool{},
		tenant:        tenant.Name(),
		attributes:    slices.Clone(managed.AllowedAttributes),
		acs:           managedresource.ParsePatterns(managed.AllowedACSURLs),
		logout:        managedresource.ParsePatterns(managed.GetLogoutURLPatterns()),
		backchannel:   managedresource.ParsePatterns(managed.AllowedBackchannelLogoutURLs),
	}

	for _, attribute := range rules.attributes {
		rules.allowed[attribute] = true
	}

	for index := range section.SAML2.ServiceProviders {
		entityID := section.SAML2.ServiceProviders[index].EntityID
		if id := ID(entityID); id != "" && !rules.FileOwned(id) {
			rules.fileEntityIDs[id] = entityID
			rules.fileIDs = append(rules.fileIDs, id)
		}
	}

	return rules
}

// Tenant returns the effective name of the tenant the rules belong to.
func (r *Rules) Tenant() string {
	return r.tenant
}

// GracePeriod returns how long the entity ID of a deleted service provider stays unusable.
func (r *Rules) GracePeriod() time.Duration {
	return r.section.SAML2.ManagedServiceProviders.GetDeletionGracePeriod()
}

// FileOwned reports whether a service provider of the configuration file has the entity ID a record
// identifier stands for.
func (r *Rules) FileOwned(id string) bool {
	_, owned := r.fileEntityIDs[id]

	return owned
}

// FileEntityID returns the entity ID of the service provider of the file a record identifier stands for, or ""
// when the file holds none.
func (r *Rules) FileEntityID(id string) string {
	return r.fileEntityIDs[id]
}

// FileIDs returns the record identifiers of the service providers of the configuration file.
func (r *Rules) FileIDs() []string {
	return slices.Clone(r.fileIDs)
}

// Build returns the service provider the protocol paths use for a valid resource. A resource that lists no
// attributes releases those the file allows, never all of them.
func (r *Rules) Build(_ string, resource *Resource) *config.SAML2ServiceProvider {
	attributes := resource.AllowedAttributes
	if len(attributes) == 0 {
		attributes = r.attributes
	}

	return &config.SAML2ServiceProvider{
		Name:                  resource.Name,
		EntityID:              resource.EntityID,
		ACSURL:                resource.ACSURL,
		SLOURL:                resource.SLOURL,
		SLOBackChannelURL:     resource.SLOBackChannelURL,
		LogoutRedirectURI:     resource.LogoutRedirectURI,
		Cert:                  resource.Cert,
		AuthnRequestsSigned:   resource.AuthnRequestsSigned,
		LogoutRequestsSigned:  new(resource.LogoutRequestsSigned),
		LogoutResponsesSigned: new(resource.LogoutResponsesSigned),
		AllowedAttributes:     slices.Clone(attributes),
		RequireMFA:            slices.Clone(resource.RequireMFA),
		SupportedMFA:          slices.Clone(resource.SupportedMFA),
		RequiredMFALevel:      resource.RequiredMFALevel,
	}
}

// RuleSet holds the rules of every tenant that has managed service providers on, by effective tenant name.
type RuleSet map[string]*Rules

// NewRuleSet returns the rules of a configuration.
func NewRuleSet(configured config.File) RuleSet {
	return managedresource.BuildRuleSet[Resource, *config.SAML2ServiceProvider](configured, NewRules)
}

// lifecycle returns the rules as the lifecycle of managed resources takes them.
func (s RuleSet) lifecycle() map[string]managedresource.Rules[Resource, *config.SAML2ServiceProvider] {
	return managedresource.LifecycleRules[Resource, *config.SAML2ServiceProvider](s)
}
