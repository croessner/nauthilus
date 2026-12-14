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
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

const tenantsPath = "tenants"

// tenantNamePattern restricts tenant names to safe key segments.
var tenantNamePattern = regexp.MustCompile(definitions.TenantNameExpression)

// materializeTenants validates the tenants section and builds the tenant index. It runs after the global identity
// defaults so every tenant starts from the validated global identity settings. The index is built without named
// tenants as well, because it carries the default tenant's hosts and the strict-hosts setting.
func (f *FileSettings) materializeTenants() error {
	if f == nil {
		return nil
	}

	f.tenantSet = nil

	set := &TenantSet{
		byName:       make(map[string]*Tenant, len(f.Tenants)),
		byHost:       make(map[string]*Tenant),
		defaultHosts: defaultTenantHosts(f.GetIDP()),
		strictHosts:  f.Tenancy != nil && f.Tenancy.StrictHosts,
	}

	for name := range f.Tenants {
		set.names = append(set.names, name)
	}

	sort.Strings(set.names)

	for _, name := range set.names {
		tenant, err := f.materializeTenant(name, f.Tenants[name])
		if err != nil {
			return err
		}

		if err = set.add(tenant); err != nil {
			return err
		}
	}

	if err := f.validateTenantUniqueness(set); err != nil {
		return err
	}

	if err := f.validateTenantHostClaims(set); err != nil {
		return err
	}

	f.tenantSet = set

	return nil
}

// add indexes one tenant and rejects a host that another tenant already owns.
func (s *TenantSet) add(tenant *Tenant) error {
	s.byName[tenant.name] = tenant

	for _, domain := range tenant.domains {
		if owner, exists := s.byHost[domain]; exists {
			return NewValidationProblem(tenantsPath+"."+tenant.name+".domains",
				fmt.Sprintf("domain %q is already owned by tenant %q", domain, owner.name))
		}

		s.byHost[domain] = tenant
	}

	return nil
}

// materializeTenant builds and validates one tenant from its section and the global configuration.
func (f *FileSettings) materializeTenant(name string, section *TenantSection) (*Tenant, error) {
	path := tenantsPath + "." + name

	if name == DefaultTenantName || !tenantNamePattern.MatchString(name) {
		return nil, NewValidationProblem(path, "tenant names must match ^[a-z0-9][a-z0-9-]{0,62}$ and must not be \"default\"")
	}

	if section == nil {
		return nil, NewValidationProblem(path, "must not be empty")
	}

	domains, err := normalizeTenantDomains(path+".domains", section.Domains)
	if err != nil {
		return nil, err
	}

	backends, err := f.tenantBackends(path+".auth.backends.order", section.Auth.Backends.Order)
	if err != nil {
		return nil, err
	}

	tenant := &Tenant{
		name:     name,
		domains:  domains,
		identity: f.tenantIdentity(name, &section.Identity),
		frontend: f.tenantFrontend(&section.Identity),
		backends: backends,
	}

	if err = f.validateTenantIdentity(path, tenant); err != nil {
		return nil, err
	}

	return tenant, nil
}

// normalizeTenantDomains lower-cases the domains, strips trailing dots and requires a non-empty unique list.
func normalizeTenantDomains(path string, configured []string) ([]string, error) {
	if len(configured) == 0 {
		return nil, NewValidationProblem(path, "at least one domain is required")
	}

	domains := make([]string, 0, len(configured))

	for _, domain := range configured {
		normalized := NormalizeTenantHost(domain)
		if normalized == "" || strings.ContainsAny(normalized, ":*/") {
			return nil, NewValidationProblem(path, fmt.Sprintf("invalid domain %q", domain))
		}

		if slices.Contains(domains, normalized) {
			return nil, NewValidationProblem(path, fmt.Sprintf("duplicate domain %q", domain))
		}

		domains = append(domains, normalized)
	}

	return domains, nil
}

// tenantBackends returns the tenant backend order. Every entry must reference a globally configured backend, so a
// tenant never introduces a backend that the global health checks, caches and admission do not know.
func (f *FileSettings) tenantBackends(path string, order []*Backend) ([]*Backend, error) {
	global := f.GetServer().GetBackends()
	if len(order) == 0 {
		return global, nil
	}

	for _, backend := range order {
		if !slices.ContainsFunc(global, func(candidate *Backend) bool { return sameBackend(candidate, backend) }) {
			return nil, NewValidationProblem(path,
				fmt.Sprintf("backend %s(%s) is not configured in auth.backends.order", backend.String(), backend.GetName()))
		}
	}

	return slices.Clone(order), nil
}

// sameBackend reports whether two backend selectors name the same backend.
func sameBackend(left *Backend, right *Backend) bool {
	if left == nil || right == nil {
		return left == right
	}

	return left.Get() == right.Get() && left.GetName() == right.GetName()
}

// tenantIdentity derives the tenant identity section from the global section and the tenant overrides. OIDC
// clients, signing keys and the SAML block never fall back to the global values: they belong to one tenant only.
func (f *FileSettings) tenantIdentity(name string, overrides *TenantIdentitySection) *IDPSection {
	identity := *f.GetIDP()
	identity.tenant = name

	identity.OIDC.Issuer = strings.TrimSpace(overrides.OIDC.Issuer)
	identity.OIDC.SigningKeys = slices.Clone(overrides.OIDC.SigningKeys)
	identity.OIDC.Clients = slices.Clone(overrides.OIDC.Clients)
	identity.OIDC.HostedResources = nil

	if overrides.OIDC.Enabled != nil {
		identity.OIDC.Enabled = *overrides.OIDC.Enabled
	}

	identity.SAML2 = SAML2Config{}
	if overrides.SAML != nil {
		identity.SAML2 = *overrides.SAML
	}

	identity.WebAuthn = tenantWebAuthn(&identity, overrides.WebAuthn)

	if overrides.Links != nil {
		identity.TermsOfServiceURL = overrides.Links.TermsOfServiceURL
		identity.PrivacyPolicyURL = overrides.Links.PrivacyPolicyURL
		identity.PasswordForgottenURL = overrides.Links.PasswordForgottenURL
	}

	return &identity
}

// tenantWebAuthn returns the tenant relying-party settings: the global authenticator settings, the relying party
// derived from the tenant issuer, and every non-empty field of the tenant override on top. An override that only
// sets rp_id keeps the issuer origin. A tenant without issuer and override gets no relying party at all. Related
// origins are never inherited from the global section, because they name the domains of one relying party.
func tenantWebAuthn(identity *IDPSection, override *WebAuthn) WebAuthn {
	webAuthn := identity.WebAuthn
	webAuthn.RPID = ""
	webAuthn.RPOrigins = nil
	webAuthn.RelatedOrigins = nil

	if issuer, err := url.Parse(enabledIssuer(identity)); err == nil && issuer.Host != "" {
		webAuthn.RPID = issuer.Hostname()
		webAuthn.RPOrigins = []string{issuer.Scheme + "://" + issuer.Host}
	}

	if override == nil {
		return webAuthn
	}

	overrideString(&webAuthn.RPDisplayName, override.RPDisplayName)
	overrideString(&webAuthn.RPID, override.RPID)
	overrideString(&webAuthn.AuthenticatorAttachment, override.AuthenticatorAttachment)
	overrideString(&webAuthn.ResidentKey, override.ResidentKey)
	overrideString(&webAuthn.UserVerification, override.UserVerification)

	if override.PasswordlessLogin != nil {
		webAuthn.PasswordlessLogin = CloneOptionalBool(override.PasswordlessLogin)
	}

	if len(override.RPOrigins) > 0 {
		webAuthn.RPOrigins = slices.Clone(override.RPOrigins)
	}

	webAuthn.RelatedOrigins = slices.Clone(override.RelatedOrigins)

	return webAuthn
}

// overrideString replaces target with value when value is set.
func overrideString(target *string, value string) {
	if value != "" {
		*target = value
	}
}

// tenantFrontend returns the global frontend settings with the tenant TOTP issuer override.
func (f *FileSettings) tenantFrontend(overrides *TenantIdentitySection) *Frontend {
	frontend := *f.GetServer().GetFrontend()

	if issuer := strings.TrimSpace(overrides.TOTPIssuer); issuer != "" {
		frontend.TotpIssuer = issuer
	}

	return &frontend
}
