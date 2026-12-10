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
	"net/url"
	"slices"
	"strings"
)

const (
	// defaultWebAuthnRPID is the built-in global relying-party ID used when none is configured.
	defaultWebAuthnRPID = "localhost"

	// defaultWebAuthnRPOrigin is the built-in global relying-party origin used when none is configured.
	defaultWebAuthnRPOrigin = "https://" + defaultWebAuthnRPID

	// DefaultTenantName names the implicit tenant that carries the global identity and auth configuration.
	DefaultTenantName = "default"

	// identityKeySegmentPrefix starts the Redis key segment that isolates the identity state of a named tenant.
	identityKeySegmentPrefix = "tenant:"
)

// TenancySection configures process-wide multi-tenant behavior.
type TenancySection struct {
	// StrictHosts answers 421 Misdirected Request on IdP listeners for hosts that no tenant owns instead of
	// serving them with the default tenant.
	StrictHosts bool `mapstructure:"strict_hosts"`
}

// TenantSection configures one named tenant.
type TenantSection struct {
	Domains  []string              `mapstructure:"domains" validate:"omitempty,dive,hostname_rfc1123"`
	Identity TenantIdentitySection `mapstructure:"identity" validate:"omitempty"`
	Auth     TenantAuthSection     `mapstructure:"auth" validate:"omitempty"`
}

// TenantIdentitySection holds the identity-provider overrides of one tenant.
type TenantIdentitySection struct {
	SAML       *SAML2Config           `mapstructure:"saml" validate:"omitempty"`
	WebAuthn   *WebAuthn              `mapstructure:"webauthn" validate:"omitempty"`
	Links      *IdentityFrontendLinks `mapstructure:"links" validate:"omitempty"`
	OIDC       TenantOIDCSection      `mapstructure:"oidc" validate:"omitempty"`
	TOTPIssuer string                 `mapstructure:"totp_issuer" validate:"omitempty"`
}

// TenantOIDCSection holds the OIDC settings that belong to exactly one tenant.
type TenantOIDCSection struct {
	Enabled     *bool        `mapstructure:"enabled"`
	SigningKeys []OIDCKey    `mapstructure:"signing_keys"`
	Clients     []OIDCClient `mapstructure:"clients" validate:"omitempty,dive"`
	Issuer      string       `mapstructure:"issuer"`
}

// TenantAuthSection holds the authentication-pipeline overrides of one tenant.
type TenantAuthSection struct {
	Backends TenantBackendsSection `mapstructure:"backends" validate:"omitempty"`
}

// TenantBackendsSection selects the backend order of one tenant from the globally configured backends.
type TenantBackendsSection struct {
	Order []*Backend `mapstructure:"order" validate:"omitempty,dive"`
}

// Tenant is the materialized, immutable configuration of one tenant.
type Tenant struct {
	identity *IDPSection `mapstructure:"-"`
	frontend *Frontend   `mapstructure:"-"`
	backends []*Backend  `mapstructure:"-"`
	domains  []string    `mapstructure:"-"`
	name     string      `mapstructure:"-"`
}

// EffectiveTenantName returns the tenant a request or reference names: an empty name is the default tenant.
func EffectiveTenantName(name string) string {
	if name == "" {
		return DefaultTenantName
	}

	return name
}

// Name returns the tenant name.
func (t *Tenant) Name() string {
	if t == nil {
		return DefaultTenantName
	}

	return EffectiveTenantName(t.name)
}

// IsDefault reports whether this is the implicit default tenant.
func (t *Tenant) IsDefault() bool {
	return t.Name() == DefaultTenantName
}

// Domains returns a copy of the hostnames owned by the tenant.
func (t *Tenant) Domains() []string {
	if t == nil {
		return nil
	}

	return slices.Clone(t.domains)
}

// IDP returns the tenant identity-provider section; never nil.
func (t *Tenant) IDP() *IDPSection {
	if t == nil || t.identity == nil {
		return &IDPSection{}
	}

	return t.identity
}

// Frontend returns the tenant frontend section; never nil.
func (t *Tenant) Frontend() *Frontend {
	if t == nil || t.frontend == nil {
		return &Frontend{}
	}

	return t.frontend
}

// Backends returns the effective backend order of the tenant.
func (t *Tenant) Backends() []*Backend {
	if t == nil {
		return nil
	}

	return t.backends
}

// View returns the configuration seen by identity-provider handlers of this tenant. The default tenant sees the
// global configuration unchanged; a named tenant sees a view whose GetIDP and GetServer carry the tenant data.
func (t *Tenant) View(configured File) File {
	if t == nil || t.IsDefault() || configured == nil {
		return configured
	}

	settings := underlyingFileSettings(configured)
	if settings == nil {
		return configured
	}

	server := *settings.GetServer()
	server.Frontend = *t.Frontend()

	return &TenantFile{FileSettings: settings, tenant: t, server: &server}
}

// TenantFile is the tenant configuration view. It embeds the concrete settings so every optional provider
// interface (sealed artifacts, gRPC, history, operations) is promoted unchanged.
type TenantFile struct {
	*FileSettings

	tenant *Tenant        `mapstructure:"-"`
	server *ServerSection `mapstructure:"-"`
}

var _ File = (*TenantFile)(nil)

// GetIDP returns the tenant identity-provider section.
func (v *TenantFile) GetIDP() *IDPSection {
	return v.tenant.IDP()
}

// GetServer returns the global server section with the tenant frontend overrides.
func (v *TenantFile) GetServer() *ServerSection {
	return v.server
}

// Tenant returns the tenant this view belongs to.
func (v *TenantFile) Tenant() *Tenant {
	return v.tenant
}

// underlyingFileSettings returns the concrete settings behind a configuration or a tenant view.
func underlyingFileSettings(configured File) *FileSettings {
	switch typed := configured.(type) {
	case *FileSettings:
		return typed
	case *TenantFile:
		return typed.FileSettings
	default:
		return nil
	}
}

// TenantSet indexes the named tenants by name and by host.
type TenantSet struct {
	byName map[string]*Tenant `mapstructure:"-"`
	byHost map[string]*Tenant `mapstructure:"-"`
	// defaultHosts are the hosts the default tenant serves its IdP on, each with the global setting it comes from;
	// strict hosts keep serving them and no named tenant may claim them.
	defaultHosts defaultHostSet `mapstructure:"-"`
	names        []string       `mapstructure:"-"`
	strictHosts  bool           `mapstructure:"-"`
}

// emptyTenantSet is returned for configurations that carry no materialized tenant index.
var emptyTenantSet = &TenantSet{}

// Len returns the number of named tenants.
func (s *TenantSet) Len() int {
	if s == nil {
		return 0
	}

	return len(s.names)
}

// Names returns the sorted names of the named tenants.
func (s *TenantSet) Names() []string {
	if s == nil {
		return nil
	}

	return slices.Clone(s.names)
}

// Lookup returns the named tenant with the given name.
func (s *TenantSet) Lookup(name string) (*Tenant, bool) {
	if s == nil {
		return nil, false
	}

	tenant, ok := s.byName[name]

	return tenant, ok
}

// ForHost returns the named tenant that owns host. The host may carry a port; matching is case-insensitive.
func (s *TenantSet) ForHost(host string) (*Tenant, bool) {
	if s == nil || len(s.byHost) == 0 {
		return nil, false
	}

	tenant, ok := s.byHost[NormalizeTenantHost(host)]

	return tenant, ok
}

// StrictHosts reports whether IdP routes of hosts that no tenant claims are rejected on IdP listeners.
func (s *TenantSet) StrictHosts() bool {
	return s != nil && s.strictHosts
}

// DispatchesHosts reports whether unpinned IdP listeners select their engine by Host: with named tenants, and with
// strict hosts even when the default tenant is the only one, so hosts it does not serve lose the IdP routes.
func (s *TenantSet) DispatchesHosts() bool {
	return s.Len() > 0 || s.StrictHosts()
}

// LeavesIDPWithoutHost reports whether strict hosts leave the IdP routes of unpinned listeners on no host at all:
// there is no named tenant and the default tenant serves its IdP on no host.
func (s *TenantSet) LeavesIDPWithoutHost() bool {
	return s.StrictHosts() && s.Len() == 0 && len(s.defaultHosts) == 0
}

// hostOwner returns the name of the tenant that claims host: the named tenant that lists it as a domain, else the
// default tenant for one of its default hosts. These are the hosts Host dispatch assigns under strict hosts; without
// them the default tenant also serves every unclaimed host, which claims nothing. Validation keeps both sets disjoint.
func (s *TenantSet) hostOwner(host string) (string, bool) {
	host = NormalizeTenantHost(host)

	if tenant, ok := s.byHost[host]; ok {
		return tenant.name, true
	}

	if _, ok := s.defaultHosts[host]; ok {
		return DefaultTenantName, true
	}

	return "", false
}

// ServesDefaultTenant reports whether an IdP listener serves a host that no named tenant owns as the default tenant.
// Without strict hosts every such host is served; with strict hosts only the hosts of the default tenant are, see
// defaultTenantHosts.
func (s *TenantSet) ServesDefaultTenant(host string) bool {
	if !s.StrictHosts() {
		return true
	}

	_, ok := s.defaultHosts[NormalizeTenantHost(host)]

	return ok
}

// Labels of the global identity settings that give the default tenant a host, named in validation problems.
const (
	defaultHostOIDCIssuer            = "global OIDC issuer"
	defaultHostSAMLEntityID          = "global SAML entity ID"
	defaultHostWebAuthnOrigin        = "global WebAuthn rp_origins"
	defaultHostWebAuthnRelatedOrigin = "global WebAuthn related_origins"
	defaultHostWebAuthnRPID          = "global WebAuthn rp_id"
	defaultHostWebAuthnIssuerRPID    = "global WebAuthn rp_id (the OIDC issuer host while rp_id is unset)"
)

// defaultHostSet maps each host of the default tenant to the label of the global setting it comes from.
type defaultHostSet map[string]string

// claim records the host of every absolute URL or origin in raws for source, unless an earlier setting claimed it.
func (d defaultHostSet) claim(source string, raws ...string) {
	for _, raw := range raws {
		if host := urlHost(raw); host != "" {
			d.claimHost(source, host)
		}
	}
}

// claimHost records a normalized host for source, unless an earlier setting claimed it.
func (d defaultHostSet) claimHost(source string, host string) {
	if _, claimed := d[host]; !claimed {
		d[host] = source
	}
}

// webAuthnRPIDSource labels the global relying-party ID host as configured or as derived from the OIDC issuer.
func webAuthnRPIDSource(configured string) string {
	if configured == "" || configured == defaultWebAuthnRPID {
		return defaultHostWebAuthnIssuerRPID
	}

	return defaultHostWebAuthnRPID
}

// defaultTenantHosts returns the hosts the default tenant serves its IdP on: the host of the enabled global OIDC
// issuer, the host of the enabled global SAML entity ID, the hosts of the configured global WebAuthn origins and
// related origins, and, with related origins, the relying-party ID host, which browsers ask for the related-origins
// document. The relying-party ID is the one the relying party uses, see IDPSection.WebAuthnRPID. The built-in WebAuthn
// fallback (localhost) is no configured origin or relying-party ID and does not count.
func defaultTenantHosts(global *IDPSection) defaultHostSet {
	hosts := make(defaultHostSet)

	hosts.claim(defaultHostOIDCIssuer, enabledIssuer(global))
	hosts.claim(defaultHostSAMLEntityID, enabledSAMLEntityID(global))
	hosts.claim(defaultHostWebAuthnOrigin, configuredWebAuthnOrigins(global.WebAuthn)...)
	hosts.claim(defaultHostWebAuthnRelatedOrigin, global.WebAuthn.RelatedOrigins...)

	if len(global.WebAuthn.RelatedOrigins) > 0 {
		if host := NormalizeTenantHost(global.WebAuthnRPID()); host != "" && host != defaultWebAuthnRPID {
			hosts.claimHost(webAuthnRPIDSource(global.WebAuthn.RPID), host)
		}
	}

	return hosts
}

// configuredWebAuthnOrigins returns the relying-party origins of a WebAuthn section unless they are only the built-in
// fallback origin.
func configuredWebAuthnOrigins(webAuthn WebAuthn) []string {
	if slices.Equal(webAuthn.RPOrigins, []string{defaultWebAuthnRPOrigin}) {
		return nil
	}

	return webAuthn.RPOrigins
}

// enabledIssuer returns the OIDC issuer of an identity section, or an empty string while OIDC is disabled.
func enabledIssuer(identity *IDPSection) string {
	if !identity.OIDC.Enabled {
		return ""
	}

	return identity.OIDC.Issuer
}

// enabledSAMLEntityID returns the SAML entity ID of an identity section, or an empty string while SAML is disabled.
func enabledSAMLEntityID(identity *IDPSection) string {
	if !identity.SAML2.Enabled {
		return ""
	}

	return identity.SAML2.EntityID
}

// urlHost returns the normalized host of an absolute URL or origin, or an empty string when it has none.
func urlHost(raw string) string {
	if raw == "" {
		return ""
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	return NormalizeTenantHost(parsed.Host)
}

// NormalizeTenantHost lower-cases a host, strips a port and a trailing dot.
func NormalizeTenantHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))

	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end > 0 {
			return host[1:end]
		}
	}

	if index := strings.LastIndex(host, ":"); index >= 0 && strings.Count(host, ":") == 1 {
		host = host[:index]
	}

	return strings.TrimSuffix(host, ".")
}

// tenantSetProvider is implemented by configurations that carry a tenant index.
type tenantSetProvider interface {
	GetTenantSet() *TenantSet
}

// GetTenantSet returns the named tenants; never nil.
func (f *FileSettings) GetTenantSet() *TenantSet {
	if f == nil || f.tenantSet == nil {
		return emptyTenantSet
	}

	return f.tenantSet
}

// TenantsOf returns the named tenants of a configuration; never nil.
func TenantsOf(configured File) *TenantSet {
	provider, ok := configured.(tenantSetProvider)
	if !ok {
		return emptyTenantSet
	}

	return provider.GetTenantSet()
}

// DefaultTenantOf builds the implicit default tenant from the global configuration.
func DefaultTenantOf(configured File) *Tenant {
	if configured == nil {
		return &Tenant{name: DefaultTenantName}
	}

	if settings := underlyingFileSettings(configured); settings != nil {
		configured = settings
	}

	server := configured.GetServer()

	return &Tenant{
		name:     DefaultTenantName,
		identity: configured.GetIDP(),
		frontend: server.GetFrontend(),
		backends: server.GetBackends(),
	}
}

// ResolveTenant returns the tenant with the given name. An empty name or "default" yields the default tenant;
// an unknown name yields nil and false so callers can fail closed.
func ResolveTenant(configured File, name string) (*Tenant, bool) {
	if EffectiveTenantName(name) == DefaultTenantName {
		return DefaultTenantOf(configured), true
	}

	return TenantsOf(configured).Lookup(name)
}

// AllTenantsOf returns the default tenant followed by the named tenants in name order.
func AllTenantsOf(configured File) []*Tenant {
	named := TenantsOf(configured)
	tenants := make([]*Tenant, 0, named.Len()+1)
	tenants = append(tenants, DefaultTenantOf(configured))

	for _, name := range named.Names() {
		tenant, _ := named.Lookup(name)
		tenants = append(tenants, tenant)
	}

	return tenants
}

// TenantOfView returns the tenant behind a tenant view or the default tenant for the global configuration.
func TenantOfView(configured File) *Tenant {
	if view, ok := configured.(*TenantFile); ok {
		return view.Tenant()
	}

	return DefaultTenantOf(configured)
}

// TenantName returns the tenant this identity section belongs to.
func (i *IDPSection) TenantName() string {
	if i == nil {
		return DefaultTenantName
	}

	return EffectiveTenantName(i.tenant)
}

// IdentityKeySegment returns the Redis key segment that isolates the identity state of a named tenant; it is
// empty for the default tenant so existing keys stay unchanged.
func (i *IDPSection) IdentityKeySegment() string {
	if i.TenantName() == DefaultTenantName {
		return ""
	}

	return identityKeySegmentPrefix + i.tenant + ":"
}

// IdentityKeyPrefix returns the Redis key prefix of identity-provider state: tokens, codes, consents, signing keys,
// DCR registrations, SAML SLO state and browser sessions.
func IdentityKeyPrefix(configured File) string {
	if configured == nil {
		return ""
	}

	return configured.GetServer().GetRedis().GetPrefix() + configured.GetIDP().IdentityKeySegment()
}

// NewTestTenantSet builds a tenant set from tenant names and their domains for tests of packages that dispatch or
// resolve tenants. Every tenant gets an identity section that carries only its name.
func NewTestTenantSet(strictHosts bool, domains map[string][]string) *TenantSet {
	set := &TenantSet{byName: make(map[string]*Tenant), byHost: make(map[string]*Tenant), strictHosts: strictHosts}

	for name, hosts := range domains {
		tenant := &Tenant{name: name, identity: &IDPSection{tenant: name}}

		for _, host := range hosts {
			normalized := NormalizeTenantHost(host)
			tenant.domains = append(tenant.domains, normalized)
			set.byHost[normalized] = tenant
		}

		set.byName[name] = tenant
		set.names = append(set.names, name)
	}

	slices.Sort(set.names)

	return set
}

// WithTestDefaultHosts declares the hosts the default tenant of a set built by NewTestTenantSet serves its IdP on.
func (s *TenantSet) WithTestDefaultHosts(hosts ...string) *TenantSet {
	s.defaultHosts = make(defaultHostSet, len(hosts))

	for _, host := range hosts {
		s.defaultHosts.claimHost("test", NormalizeTenantHost(host))
	}

	return s
}

// WithTestFrontend gives the named tenant of a set built by NewTestTenantSet its own frontend settings, so tests
// of other packages can exercise tenant-specific frontend values such as the TOTP issuer.
func (s *TenantSet) WithTestFrontend(name string, frontend *Frontend) *TenantSet {
	if tenant, ok := s.byName[name]; ok {
		tenant.frontend = frontend
	}

	return s
}

// WithTestIdentity gives the named tenant of a set built by NewTestTenantSet its own identity settings. The identity
// keeps the tenant name, so its Redis key segment stays tenant-qualified.
func (s *TenantSet) WithTestIdentity(name string, identity *IDPSection) *TenantSet {
	if tenant, ok := s.byName[name]; ok && identity != nil {
		identity.tenant = name
		tenant.identity = identity
	}

	return s
}

// WithTestTenantSet attaches a tenant set built by NewTestTenantSet to settings, so tests of other packages can
// exercise tenant views without materializing a full configuration.
func (f *FileSettings) WithTestTenantSet(set *TenantSet) *FileSettings {
	f.tenantSet = set

	return f
}
