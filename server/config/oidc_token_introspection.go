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
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

const (
	oidcReservedResourceScheme = "nauthilus"
)

var (
	errOIDCResourceEmpty      = errors.New("must not be empty")
	errOIDCResourceWhitespace = errors.New("must not contain whitespace")
	errOIDCResourceNotAbsURI  = errors.New("must be an absolute URI")
	errOIDCResourceFragment   = errors.New("must not contain a fragment")
)

// OIDCTokenIntrospection lets a confidential client an operator set up act as a protected resource that
// introspects user access tokens issued to other clients.
//
// Resources lists the RFC 8707 resource indicators this client owns. Clients, DynamicClientProfiles and
// ManagedClients name the issuing clients whose plain user tokens the owner may introspect; the same
// allowlist decides which clients may request the owner's resources.
//
// Reads lists resources of other clients whose tokens this client may introspect as well, for example a proxy in
// front of the owner. A reader has no say in who may request the resource. Published lists the own resources that
// the metadata of the login server names (RFC 9728, section 4). Only the file grants these two.
//
// ManagedClients admits every managed client of the tenant. Clients names clients of the file and managed
// clients alike; a managed client under a listed identifier is meant by it, because an operator set it up as
// well. A dynamically registered client is matched by its profile only.
type OIDCTokenIntrospection struct {
	Resources             []string `mapstructure:"resources"`
	Published             []string `mapstructure:"published"`
	Reads                 []string `mapstructure:"reads"`
	Clients               []string `mapstructure:"clients"`
	DynamicClientProfiles []string `mapstructure:"dynamic_client_profiles"`
	ManagedClients        bool     `mapstructure:"managed_clients"`
}

// IsConfigured reports whether any token introspection authority is configured.
func (t OIDCTokenIntrospection) IsConfigured() bool {
	return len(t.Resources) > 0 || len(t.Published) > 0 || len(t.Reads) > 0 || t.hasAllowlist()
}

// hasAllowlist reports whether the block admits any issuing client.
func (t OIDCTokenIntrospection) hasAllowlist() bool {
	return len(t.Clients) > 0 || len(t.DynamicClientProfiles) > 0 || t.ManagedClients
}

// AllowsIssuingClient reports whether user tokens of the issuing client fall under this allowlist.
// Dynamic clients match by their registration profile, managed clients by the switch for all of them or by
// their client id, clients of the file by their client id.
func (t OIDCTokenIntrospection) AllowsIssuingClient(issuing *OIDCClient) bool {
	if issuing == nil {
		return false
	}

	if issuing.IsDynamic() {
		return issuing.DynamicProfile != "" && slices.Contains(t.DynamicClientProfiles, issuing.DynamicProfile)
	}

	if issuing.IsManaged() && t.ManagedClients {
		return true
	}

	return issuing.IsOperatorOwned() && issuing.ClientID != "" && slices.Contains(t.Clients, issuing.ClientID)
}

// AllowsTokenIntrospection reports whether a confidential client an operator set up holds token introspection
// authority.
func (c *OIDCClient) AllowsTokenIntrospection() bool {
	return c != nil && c.TokenIntrospection.IsConfigured() && c.hasConfidentialOperatorAuth()
}

// HoldsResource reports whether the configuration holds a resource indicator: a client owns it, or it is a hosted
// resource. A managed client cannot claim such an indicator, because the configuration wins.
func (o *OIDCConfig) HoldsResource(resource string) bool {
	for index := range o.Clients {
		if slices.Contains(o.Clients[index].TokenIntrospection.Resources, resource) {
			return true
		}
	}

	return slices.ContainsFunc(o.GetHostedResources(), func(hosted OIDCHostedResource) bool {
		return hosted.Resource == resource
	})
}

// GetProtectedResources returns the resources that the metadata of the login server names, sorted.
func (o *OIDCConfig) GetProtectedResources() []string {
	var resources []string

	for index := range o.Clients {
		if client := &o.Clients[index]; client.AllowsTokenIntrospection() {
			resources = append(resources, client.TokenIntrospection.Published...)
		}
	}

	for _, hosted := range o.GetHostedResources() {
		if hosted.Published {
			resources = append(resources, hosted.Resource)
		}
	}

	slices.Sort(resources)

	return slices.Compact(resources)
}

// resourceHostnamePattern matches a lower-case host name with at least one dot.
var resourceHostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// isOIDCResourceHostname reports whether a resource is the bare host name of a server that does not speak HTTP, as
// draft-ietf-mailmaint-oauth-public, section 5.2, names mail servers.
func isOIDCResourceHostname(resource string) bool {
	return len(resource) <= 253 && resourceHostnamePattern.MatchString(resource)
}

// ValidateOIDCResourceIndicator checks the syntax of one resource indicator: an absolute URI without fragment
// (RFC 8707), or the bare host name of a mail server. Whitespace is rejected so resource lists can be stored space-separated.
func ValidateOIDCResourceIndicator(resource string) error {
	if resource == "" {
		return errOIDCResourceEmpty
	}

	if strings.ContainsFunc(resource, unicode.IsSpace) {
		return errOIDCResourceWhitespace
	}

	if strings.Contains(resource, "#") {
		return errOIDCResourceFragment
	}

	if isOIDCResourceHostname(resource) {
		return nil
	}

	parsed, err := url.Parse(resource)
	if err != nil || parsed.Scheme == "" || !parsed.IsAbs() {
		return errOIDCResourceNotAbsURI
	}

	return nil
}

// isReservedOIDCResource reports whether a resource collides with an audience Nauthilus owns itself.
func isReservedOIDCResource(resource string) bool {
	if resource == definitions.AudienceBackchannelAPI || resource == definitions.AudiencePolicyAPI {
		return true
	}

	parsed, err := url.Parse(resource)

	return err == nil && strings.EqualFold(parsed.Scheme, oidcReservedResourceScheme)
}

// oidcTokenIntrospectionValidator validates token_introspection blocks against the whole client set.
type oidcTokenIntrospectionValidator struct {
	clientIDs      map[string]struct{}                 `mapstructure:"-"`
	resourceOwners map[string]int                      `mapstructure:"-"`
	registration   OIDCDynamicClientRegistrationConfig `mapstructure:"-"`
	managedEnabled bool                                `mapstructure:"-"`
}

// newOIDCTokenIntrospectionValidator captures the client ids and the dynamic registration policy.
func newOIDCTokenIntrospectionValidator(oidc *OIDCConfig) *oidcTokenIntrospectionValidator {
	validator := &oidcTokenIntrospectionValidator{
		clientIDs:      make(map[string]struct{}, len(oidc.Clients)),
		resourceOwners: make(map[string]int),
		registration:   oidc.DynamicClientRegistration,
		managedEnabled: oidc.ManagedClients.Enabled,
	}

	for idx := range oidc.Clients {
		validator.clientIDs[oidc.Clients[idx].ClientID] = struct{}{}
	}

	return validator
}

// validateIDPOIDCTokenIntrospectionSettings validates delegated user-token introspection and resource ownership.
func (f *FileSettings) validateIDPOIDCTokenIntrospectionSettings() error {
	if f == nil || f.IDP == nil {
		return nil
	}

	oidc := &f.IDP.OIDC
	validator := newOIDCTokenIntrospectionValidator(oidc)

	for idx := range oidc.Clients {
		if err := validator.validateClient(idx, fileClientPath(idx), &oidc.Clients[idx]); err != nil {
			return err
		}
	}

	for idx := range oidc.Clients {
		if err := validator.validateReads(idx, oidc.Clients[idx].TokenIntrospection.Reads); err != nil {
			return err
		}
	}

	return nil
}

// validateReads requires every read resource to belong to another client. It runs after all clients were seen. While
// managed clients are on, the owner may be one of them, which the file cannot know.
func (v *oidcTokenIntrospectionValidator) validateReads(reader int, reads []string) error {
	for position, resource := range reads {
		path := indexConfigPath(fileClientPath(reader)+"token_introspection.reads", position)

		if err := ValidateOIDCResourceIndicator(resource); err != nil {
			return NewValidationProblem(path, err.Error())
		}

		owner, owned := v.resourceOwners[resource]
		if owned && owner == reader {
			return NewValidationProblem(path, "must not name a resource of the client itself")
		}

		if !owned && !v.managedEnabled {
			return NewValidationProblem(path, "must name a resource that another client lists in token_introspection.resources")
		}
	}

	return nil
}

// validatePublished requires published resources to be own ones with an address, because a client that finds one in
// the metadata of the login server asks the resource itself for its metadata.
func validatePublished(path string, settings OIDCTokenIntrospection) error {
	for position, resource := range settings.Published {
		elementPath := indexConfigPath(path, position)

		if !slices.Contains(settings.Resources, resource) {
			return NewValidationProblem(elementPath, "must also be listed in resources")
		}

		if reason := hostedResourceURLDefect(resource); reason != "" && !isOIDCResourceHostname(resource) {
			return NewValidationProblem(elementPath, reason)
		}
	}

	return nil
}

// validateClient validates one client's token_introspection block. owner is the position of a client of the file,
// which a resource indicator it claims records; pathPrefix names the client in the error.
func (v *oidcTokenIntrospectionValidator) validateClient(owner int, pathPrefix string, client *OIDCClient) error {
	settings := client.TokenIntrospection
	if !settings.IsConfigured() {
		return nil
	}

	path := pathPrefix + "token_introspection"

	if !client.hasConfidentialOperatorAuth() {
		return NewValidationProblem(path, "token introspection requires confidential client authentication")
	}

	if len(settings.Resources) > 0 && !settings.hasAllowlist() {
		return NewValidationProblem(path, "resources require at least one entry in clients or dynamic_client_profiles, or managed_clients")
	}

	if settings.ManagedClients && !v.managedEnabled {
		return NewValidationProblem(path+".managed_clients", "requires identity.oidc.managed_clients.enabled")
	}

	if err := v.validateResources(owner, path+".resources", settings.Resources); err != nil {
		return err
	}

	if err := validatePublished(path+".published", settings); err != nil {
		return err
	}

	if err := v.validateClients(path+".clients", client.ClientID, settings.Clients); err != nil {
		return err
	}

	return v.validateProfiles(path+".dynamic_client_profiles", settings.DynamicClientProfiles)
}

// validateResources enforces resource syntax, reserved audiences, and a single owner per resource.
func (v *oidcTokenIntrospectionValidator) validateResources(idx int, path string, resources []string) error {
	for position, resource := range resources {
		elementPath := indexConfigPath(path, position)

		if err := ValidateOIDCResourceIndicator(resource); err != nil {
			return NewValidationProblem(elementPath, err.Error())
		}

		if isReservedOIDCResource(resource) {
			return NewValidationProblem(elementPath, "must not use a reserved nauthilus audience")
		}

		if _, collides := v.clientIDs[resource]; collides {
			return NewValidationProblem(elementPath, "must not equal a configured client_id")
		}

		if owner, taken := v.resourceOwners[resource]; taken {
			return NewValidationProblem(elementPath, resourceTakenDetail(idx, owner))
		}

		v.resourceOwners[resource] = idx
	}

	return nil
}

// resourceTakenDetail says who registered a resource indicator first. A managed client, at position -1, can only
// repeat an indicator of its own list: the claims in the store settle indicators between clients.
func resourceTakenDetail(claimant, owner int) string {
	if claimant < 0 {
		return "repeats an earlier resource indicator"
	}

	return fmt.Sprintf("is already registered by identity.oidc.clients[%d]", owner)
}

// validateClients requires every allowlisted issuer to be another client an operator sets up: a client of the
// file, or, while managed clients are on, an identifier a managed client may carry. A managed client comes and
// goes at run time, so the file cannot know whether one exists.
func (v *oidcTokenIntrospectionValidator) validateClients(path string, ownClientID string, clients []string) error {
	for position, clientID := range clients {
		elementPath := indexConfigPath(path, position)

		if clientID == ownClientID {
			return NewValidationProblem(elementPath, "must not name the client itself")
		}

		if !v.knowsOperatorClient(clientID) {
			return NewValidationProblem(elementPath, "must name a client of the file, or a managed client while managed clients are on")
		}
	}

	return nil
}

// managedClientIDPattern admits the identifiers a managed client can have.
var managedClientIDPattern = regexp.MustCompile(definitions.ManagedIdentifierExpression)

// knowsOperatorClient reports whether an identifier can name a client an operator sets up: a client of the file,
// or a name a managed client can have while managed clients are on.
func (v *oidcTokenIntrospectionValidator) knowsOperatorClient(clientID string) bool {
	if _, known := v.clientIDs[clientID]; known {
		return true
	}

	return managedClientCandidate(v.managedEnabled, clientID)
}

// managedClientCandidate reports whether, while managed clients are on, an identifier is one a managed client may
// carry. The file cannot know whether such a client exists: it comes and goes at run time.
func managedClientCandidate(managedEnabled bool, clientID string) bool {
	return managedEnabled && managedClientIDPattern.MatchString(clientID) && !strings.HasPrefix(clientID, oidcDCRClientIDPrefix)
}

// validateProfiles requires every allowlisted profile to be one whose dynamic clients are valid.
func (v *oidcTokenIntrospectionValidator) validateProfiles(path string, profiles []string) error {
	if len(profiles) > 0 && !v.registration.Enabled {
		return NewValidationProblem(path, "requires identity.oidc.dynamic_client_registration.enabled")
	}

	for position, profile := range profiles {
		if !v.registration.AcceptsProfile(profile) {
			return NewValidationProblem(indexConfigPath(path, position), "must name a valid dynamic client registration profile")
		}
	}

	return nil
}
