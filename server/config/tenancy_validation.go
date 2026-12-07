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
	"net/url"
	"slices"
	"strings"
)

// identityProtocolValidators returns the OIDC, SAML and MFA checks that apply to every identity section, global
// or tenant. Keeping one list guarantees that tenant sections are validated exactly like the global one.
func (f *FileSettings) identityProtocolValidators() []func() error {
	return []func() error{
		f.validateIDPMFASettings,
		f.validateIDPOIDCCustomScopes,
		f.validateIDPOIDCGrantAuthSettings,
		f.validateIDPOIDCIntrospectionSettings,
		f.validateIDPOIDCTokenIntrospectionSettings,
		f.validateIDPOIDCDynamicClientRegistration,
		f.validateIDPSAMLSigningSettings,
		f.validateIDPSAML2SLOSettings,
	}
}

// validateIdentityProtocols runs the shared identity checks on the global identity section.
func (f *FileSettings) validateIdentityProtocols() error {
	for _, validator := range f.identityProtocolValidators() {
		if err := validator(); err != nil {
			return err
		}
	}

	return nil
}

// validateTenantIdentity runs the shared identity checks on a tenant section and the tenant-only rules.
func (f *FileSettings) validateTenantIdentity(path string, tenant *Tenant) error {
	probe := &FileSettings{Server: f.Server, IDP: tenant.identity, developerMode: f.developerMode}

	if err := probe.validateIdentityProtocols(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	identity := tenant.identity

	if identity.OIDC.Enabled {
		if err := f.validateTenantIssuer(path+".identity.oidc.issuer", identity.OIDC.Issuer, tenant.domains); err != nil {
			return err
		}

		if err := validateTenantClientIDs(path+".identity.oidc.clients", identity.OIDC.Clients); err != nil {
			return err
		}
	}

	if identity.SAML2.Enabled && strings.TrimSpace(identity.SAML2.EntityID) == "" {
		return NewValidationProblem(path+".identity.saml.entity_id", "is required when SAML is enabled for the tenant")
	}

	if err := validateTenantRPID(path+".identity.webauthn.rp_id", identity.WebAuthn.RPID, tenant.domains); err != nil {
		return err
	}

	if err := f.validateTenantRPOrigins(path+".identity.webauthn.rp_origins", identity.WebAuthn); err != nil {
		return err
	}

	return f.validateWebAuthnRelatedOrigins(path+".identity.webauthn.related_origins", identity.WebAuthn)
}

// validateTenantRPOrigins requires at least one origin for a tenant relying party and every origin on the
// relying-party domain, so the relying party can be built at startup and browsers accept its ceremonies.
func (f *FileSettings) validateTenantRPOrigins(path string, webAuthn WebAuthn) error {
	rpID := NormalizeTenantHost(webAuthn.RPID)
	if rpID == "" {
		return nil
	}

	if len(webAuthn.RPOrigins) == 0 {
		return NewValidationProblem(path, "rp_origins is required when rp_id is set and no OIDC issuer provides an origin")
	}

	for index, origin := range webAuthn.RPOrigins {
		parsed, err := f.parseWebAuthnOrigin(fmt.Sprintf("%s[%d]", path, index), origin)
		if err != nil {
			return err
		}

		host := NormalizeTenantHost(parsed.Host)
		if host != rpID && !strings.HasSuffix(host, "."+rpID) {
			return NewValidationProblem(fmt.Sprintf("%s[%d]", path, index), fmt.Sprintf("%q is not on the relying-party domain %q", origin, rpID))
		}
	}

	return nil
}

// validateTenantIssuer requires an absolute issuer URL on a tenant host. Plain HTTP is accepted in developer mode
// only, matching the global DCR rules.
func (f *FileSettings) validateTenantIssuer(path string, issuer string, domains []string) error {
	if issuer == "" {
		return NewValidationProblem(path, "is required when OIDC is enabled for the tenant")
	}

	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return NewValidationProblem(path, "must be an absolute URL without query, fragment or user info")
	}

	if parsed.Scheme != uriSchemeHTTPS && (parsed.Scheme != uriSchemeHTTP || !f.developerMode) {
		return NewValidationProblem(path, "must use https")
	}

	if !slices.Contains(domains, NormalizeTenantHost(parsed.Host)) {
		return NewValidationProblem(path, fmt.Sprintf("host %q is not one of the tenant domains", parsed.Hostname()))
	}

	return nil
}

// validateTenantClientIDs requires unique client IDs inside one tenant.
func validateTenantClientIDs(path string, clients []OIDCClient) error {
	seen := make(map[string]struct{}, len(clients))

	for index := range clients {
		clientID := clients[index].ClientID
		if clientID == "" {
			return NewValidationProblem(fmt.Sprintf("%s[%d].client_id", path, index), "is required")
		}

		if _, duplicate := seen[clientID]; duplicate {
			return NewValidationProblem(fmt.Sprintf("%s[%d].client_id", path, index), fmt.Sprintf("duplicate client_id %q", clientID))
		}

		seen[clientID] = struct{}{}
	}

	return nil
}

// validateTenantRPID requires the relying-party ID to equal a tenant domain or to be a parent domain of one.
func validateTenantRPID(path string, rpID string, domains []string) error {
	rpID = NormalizeTenantHost(rpID)
	if rpID == "" {
		return nil
	}

	for _, domain := range domains {
		if domain == rpID || strings.HasSuffix(domain, "."+rpID) {
			return nil
		}
	}

	return NewValidationProblem(path, fmt.Sprintf("%q is neither a tenant domain nor a parent domain of one", rpID))
}

// validateTenantUniqueness rejects issuers and SAML entity IDs shared between tenants or with the global section.
func (f *FileSettings) validateTenantUniqueness(set *TenantSet) error {
	issuers := make(map[string]string)
	entities := make(map[string]string)

	global := f.GetIDP()
	if global.OIDC.Enabled && global.OIDC.Issuer != "" {
		issuers[strings.TrimSuffix(global.OIDC.Issuer, "/")] = DefaultTenantName
	}

	if global.SAML2.Enabled && global.SAML2.EntityID != "" {
		entities[global.SAML2.EntityID] = DefaultTenantName
	}

	for _, name := range set.names {
		identity := set.byName[name].identity
		path := tenantsPath + "." + name + ".identity"

		if identity.OIDC.Enabled {
			if err := claimUnique(issuers, strings.TrimSuffix(identity.OIDC.Issuer, "/"), name, path+".oidc.issuer"); err != nil {
				return err
			}
		}

		if identity.SAML2.Enabled {
			if err := claimUnique(entities, identity.SAML2.EntityID, name, path+".saml.entity_id"); err != nil {
				return err
			}
		}
	}

	return nil
}

// validateTenantHostClaims rejects hosts that two tenants would serve: a tenant domain that is the host of the global
// OIDC issuer, which would take the default identity provider off its own issuer host, and a WebAuthn origin
// (rp_origins or related_origins) on another tenant's domain, which would let one tenant's relying party accept
// ceremonies from pages of another tenant.
func (f *FileSettings) validateTenantHostClaims(set *TenantSet) error {
	global := f.GetIDP()

	if global.OIDC.Enabled && global.OIDC.Issuer != "" {
		if parsed, err := url.Parse(global.OIDC.Issuer); err == nil {
			if owner, ok := set.byHost[NormalizeTenantHost(parsed.Host)]; ok {
				return NewValidationProblem(tenantsPath+"."+owner.Name()+".domains",
					fmt.Sprintf("%q is the host of the global OIDC issuer", parsed.Hostname()))
			}
		}
	}

	if err := set.validateWebAuthnOriginOwners(globalWebAuthnPath, DefaultTenantName, global.WebAuthn); err != nil {
		return err
	}

	for _, name := range set.names {
		path := tenantsPath + "." + name + ".identity.webauthn"

		if err := set.validateWebAuthnOriginOwners(path, name, set.byName[name].identity.WebAuthn); err != nil {
			return err
		}
	}

	return nil
}

// validateWebAuthnOriginOwners rejects an rp_origins or related_origins entry of tenant on another tenant's domain.
func (s *TenantSet) validateWebAuthnOriginOwners(path string, tenant string, webAuthn WebAuthn) error {
	if err := s.validateOriginOwner(path+".rp_origins", tenant, webAuthn.RPOrigins); err != nil {
		return err
	}

	return s.validateOriginOwner(path+".related_origins", tenant, webAuthn.RelatedOrigins)
}

// validateOriginOwner rejects an origin of tenant whose host is a domain of another tenant.
func (s *TenantSet) validateOriginOwner(path string, tenant string, origins []string) error {
	for index, origin := range origins {
		parsed, err := url.Parse(origin)
		if err != nil {
			continue
		}

		if owner, ok := s.byHost[NormalizeTenantHost(parsed.Host)]; ok && owner.Name() != tenant {
			return NewValidationProblem(fmt.Sprintf("%s[%d]", path, index),
				fmt.Sprintf("%q belongs to tenant %q", origin, owner.Name()))
		}
	}

	return nil
}

// claimUnique records value for owner or reports the tenant that already uses it.
func claimUnique(owners map[string]string, value string, owner string, path string) error {
	if previous, exists := owners[value]; exists {
		return NewValidationProblem(path, fmt.Sprintf("%q is already used by tenant %q", value, previous))
	}

	owners[value] = owner

	return nil
}
