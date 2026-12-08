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
	"net"
	"slices"
	"sort"
	"strings"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

// HTTP listener roles select the route groups one listener serves.
const (
	// HTTPListenerRoleIDP serves the interactive frontend, OIDC, SAML and their static assets.
	HTTPListenerRoleIDP = "idp"
	// HTTPListenerRoleAuth serves the backchannel API below /api/v1 including custom hooks.
	HTTPListenerRoleAuth = "auth"
	// HTTPListenerRoleMetrics serves the Prometheus endpoint.
	HTTPListenerRoleMetrics = "metrics"
	// HTTPListenerRoleHealth serves /ping, /livez and /healthz.
	HTTPListenerRoleHealth = "health"
	// HTTPListenerRolePprof serves the pprof endpoints when profiling is enabled.
	HTTPListenerRolePprof = "pprof"

	// DefaultHTTPListenerName names the implicit listener built from the top-level HTTP settings.
	DefaultHTTPListenerName = "default"

	httpListenersPath = "runtime.servers.http.listeners"
)

// allHTTPListenerRoles lists every role in a stable order.
var allHTTPListenerRoles = []string{
	HTTPListenerRoleIDP,
	HTTPListenerRoleAuth,
	HTTPListenerRoleMetrics,
	HTTPListenerRoleHealth,
	HTTPListenerRolePprof,
}

// RuntimeHTTPListenerSection configures one named HTTP listener.
type RuntimeHTTPListenerSection struct {
	Roles         []string `mapstructure:"roles" validate:"omitempty"`
	TLS           TLS      `mapstructure:"tls" validate:"omitempty"`
	Address       string   `mapstructure:"address" validate:"omitempty,tcp_addr"`
	DefaultTenant string   `mapstructure:"default_tenant" validate:"omitempty"`
	// Tenant pins every request of the listener to one tenant; caller-supplied tenant names are ignored.
	Tenant string `mapstructure:"tenant" validate:"omitempty"`
}

// HTTPListener is the effective, immutable description of one HTTP listener.
type HTTPListener struct {
	tls           *TLS                `mapstructure:"-"`
	roles         map[string]struct{} `mapstructure:"-"`
	name          string              `mapstructure:"-"`
	address       string              `mapstructure:"-"`
	defaultTenant string              `mapstructure:"-"`
	pinnedTenant  string              `mapstructure:"-"`
}

// Name returns the configured listener name.
func (l *HTTPListener) Name() string {
	if l == nil {
		return ""
	}

	return l.name
}

// Address returns the bind address of the listener.
func (l *HTTPListener) Address() string {
	if l == nil {
		return ""
	}

	return l.address
}

// TLS returns the TLS settings of the listener; never nil.
func (l *HTTPListener) TLS() *TLS {
	if l == nil || l.tls == nil {
		return &TLS{}
	}

	return l.tls
}

// DefaultTenant returns the tenant used for auth traffic without an explicit tenant.
func (l *HTTPListener) DefaultTenant() string {
	if l == nil {
		return DefaultTenantName
	}

	return EffectiveTenantName(l.defaultTenant)
}

// PinnedTenant returns the tenant the listener pins every request to, or an empty string when callers may choose
// a tenant.
func (l *HTTPListener) PinnedTenant() string {
	if l == nil {
		return ""
	}

	return l.pinnedTenant
}

// HasRole reports whether the listener serves the given route group.
func (l *HTTPListener) HasRole(role string) bool {
	if l == nil {
		return false
	}

	_, ok := l.roles[role]

	return ok
}

// Roles returns the configured roles in a stable order.
func (l *HTTPListener) Roles() []string {
	if l == nil {
		return nil
	}

	roles := make([]string, 0, len(l.roles))

	for _, role := range allHTTPListenerRoles {
		if l.HasRole(role) {
			roles = append(roles, role)
		}
	}

	return roles
}

// WithoutRole returns a copy of the listener that does not serve role.
func (l *HTTPListener) WithoutRole(role string) *HTTPListener {
	if l == nil {
		return nil
	}

	restricted := *l
	restricted.roles = make(map[string]struct{}, len(l.roles))

	for name := range l.roles {
		if name != role {
			restricted.roles[name] = struct{}{}
		}
	}

	return &restricted
}

// newHTTPListener builds an effective listener from its configured section.
func newHTTPListener(name string, section *RuntimeHTTPListenerSection) *HTTPListener {
	tls := section.TLS

	listener := &HTTPListener{
		name:          name,
		address:       section.Address,
		tls:           &tls,
		roles:         make(map[string]struct{}, len(section.Roles)),
		defaultTenant: section.DefaultTenant,
		pinnedTenant:  section.Tenant,
	}

	for _, role := range section.Roles {
		listener.roles[strings.ToLower(strings.TrimSpace(role))] = struct{}{}
	}

	return listener
}

// HasExplicitHTTPListeners reports whether runtime.servers.http.listeners is configured.
func (s *ServerSection) HasExplicitHTTPListeners() bool {
	return s != nil && len(s.HTTPListeners) > 0
}

// ServesHTTPRole reports whether at least one effective listener serves role.
func (s *ServerSection) ServesHTTPRole(role string) bool {
	return slices.ContainsFunc(s.GetHTTPListeners(), func(listener *HTTPListener) bool {
		return listener.HasRole(role)
	})
}

// GetHTTPListeners returns the effective listener list. Without configured listeners it returns one implicit
// listener named "default" that carries the top-level address and TLS settings and serves every role.
func (s *ServerSection) GetHTTPListeners() []*HTTPListener {
	if s == nil {
		return nil
	}

	if !s.HasExplicitHTTPListeners() {
		address := s.GetListenAddress()
		if address == "" {
			address = definitions.HTTPAddress
		}

		return []*HTTPListener{newHTTPListener(DefaultHTTPListenerName, &RuntimeHTTPListenerSection{
			Address: address,
			TLS:     s.TLS,
			Roles:   allHTTPListenerRoles,
		})}
	}

	names := make([]string, 0, len(s.HTTPListeners))
	for name := range s.HTTPListeners {
		names = append(names, name)
	}

	sort.Strings(names)

	listeners := make([]*HTTPListener, 0, len(names))

	for _, name := range names {
		section := s.HTTPListeners[name]
		if section == nil {
			continue
		}

		listeners = append(listeners, newHTTPListener(name, section))
	}

	return listeners
}

// AnyHTTPListenerTLSEnabled reports whether at least one effective listener terminates TLS.
func (s *ServerSection) AnyHTTPListenerTLSEnabled() bool {
	return slices.ContainsFunc(s.GetHTTPListeners(), func(listener *HTTPListener) bool {
		return listener.TLS().IsEnabled()
	})
}

// validateHTTPListeners checks the explicit listener map before defaults are applied to the top-level address.
func (f *FileSettings) validateHTTPListeners() error {
	if f == nil || f.Runtime == nil || len(f.Runtime.Servers.HTTP.Listeners) == 0 {
		return nil
	}

	httpSection := f.Runtime.Servers.HTTP
	if strings.TrimSpace(httpSection.Address) != "" {
		return NewValidationProblem("runtime.servers.http.address", "must not be set when listeners are configured")
	}

	if httpSection.TLS.isConfigured() {
		return NewValidationProblem("runtime.servers.http.tls", "must not be set when listeners are configured; configure tls per listener")
	}

	return f.validateHTTPListenerEntries(httpSection.Listeners)
}

// validateHTTPListenerEntries validates every named listener and the role constraints across listeners.
func (f *FileSettings) validateHTTPListenerEntries(listeners map[string]*RuntimeHTTPListenerSection) error {
	pprofListeners := 0

	for name, section := range listeners {
		path := httpListenersPath + "." + name
		if section == nil {
			return NewValidationProblem(path, "must not be empty")
		}

		if err := f.validateHTTPListenerEntry(path, section); err != nil {
			return err
		}

		if slices.Contains(section.Roles, HTTPListenerRolePprof) {
			pprofListeners++
		}
	}

	if pprofListeners > 1 {
		return NewValidationProblem(httpListenersPath, "at most one listener may carry the pprof role")
	}

	return nil
}

// validateHTTPListenerEntry validates the address, TLS, roles and tenant references of one listener.
func (f *FileSettings) validateHTTPListenerEntry(path string, section *RuntimeHTTPListenerSection) error {
	if strings.TrimSpace(section.Address) == "" {
		return NewValidationProblem(path+".address", "is required")
	}

	if err := checkAddress(section.Address); err != nil {
		return NewValidationProblem(path+".address", err.Error())
	}

	if err := validateHTTPListenerTLS(path+".tls", &section.TLS); err != nil {
		return err
	}

	if err := f.validateHTTPListenerRoles(path+".roles", section.Roles); err != nil {
		return err
	}

	return f.validateHTTPListenerTenants(path, section)
}

// validateHTTPListenerTenants checks the tenant references of one listener. A pinned tenant makes a listener
// default meaningless, so the two keys are mutually exclusive.
func (f *FileSettings) validateHTTPListenerTenants(path string, section *RuntimeHTTPListenerSection) error {
	if section.Tenant != "" && section.DefaultTenant != "" {
		return NewValidationProblem(path+".default_tenant", "must not be combined with tenant")
	}

	if err := f.validateTenantReference(path+".tenant", section.Tenant); err != nil {
		return err
	}

	return f.validateTenantReference(path+".default_tenant", section.DefaultTenant)
}

// validateTenantReference accepts an empty name, the default tenant or a configured named tenant.
func (f *FileSettings) validateTenantReference(path string, name string) error {
	if EffectiveTenantName(name) == DefaultTenantName {
		return nil
	}

	if _, ok := f.Tenants[name]; !ok {
		return NewValidationProblem(path, fmt.Sprintf("references unknown tenant %q", name))
	}

	return nil
}

// validateHTTPListenerTLS requires certificate material for enabled listener TLS and checks cipher suites.
func validateHTTPListenerTLS(path string, tls *TLS) error {
	if !tls.IsEnabled() {
		return nil
	}

	if tls.GetCert() == "" || tls.GetKey() == "" {
		return NewValidationProblem(path, "cert and key are required when TLS is enabled")
	}

	return ValidateTLSCipherSuites(path+".cipher_suites", tls.GetMinTLSVersion(), tls.GetCipherSuites())
}

// validateHTTPListenerRoles requires a non-empty list of known, unique roles.
func (f *FileSettings) validateHTTPListenerRoles(path string, roles []string) error {
	if len(roles) == 0 {
		return NewValidationProblem(path, "at least one role is required")
	}

	seen := make(map[string]struct{}, len(roles))

	for _, role := range roles {
		if !slices.Contains(allHTTPListenerRoles, role) {
			return NewValidationProblem(path, fmt.Sprintf("unknown role %q (valid: %s)", role, strings.Join(allHTTPListenerRoles, ", ")))
		}

		if _, duplicate := seen[role]; duplicate {
			return NewValidationProblem(path, fmt.Sprintf("duplicate role %q", role))
		}

		seen[role] = struct{}{}
	}

	if slices.Contains(roles, HTTPListenerRoleIDP) && !f.GetServer().GetFrontend().IsEnabled() {
		return NewValidationProblem(path, "the idp role requires identity.frontend.enabled")
	}

	return nil
}

// validateListenerAddressCollisions rejects two inbound servers bound to the same address. A wildcard bind
// collides with every other bind on the same port.
func (f *FileSettings) validateListenerAddressCollisions() error {
	if f == nil {
		return nil
	}

	claims := newListenAddressClaims()

	for _, listener := range f.GetServer().GetHTTPListeners() {
		if err := claims.claim(httpListenersPath+"."+listener.Name()+".address", listener.Address()); err != nil {
			return err
		}
	}

	if grpcServer := f.GetRuntimeGRPCAuthServer(); grpcServer.IsEnabled() {
		if err := claims.claim("runtime.servers.grpc.authority.address", grpcServer.GetAddress()); err != nil {
			return err
		}
	}

	if mcp := f.GetMCPServer(); mcp.Enabled {
		if err := claims.claim("runtime.servers.mcp.address", mcp.GetAddress()); err != nil {
			return err
		}
	}

	return nil
}

// listenAddressClaim records which config path bound one host on one port.
type listenAddressClaim struct {
	owner string `mapstructure:"-"`
	host  string `mapstructure:"-"`
}

// listenAddressClaims tracks bound addresses per port to detect exact and wildcard collisions.
type listenAddressClaims struct {
	byPort map[string][]listenAddressClaim `mapstructure:"-"`
}

// newListenAddressClaims returns an empty claim registry.
func newListenAddressClaims() *listenAddressClaims {
	return &listenAddressClaims{byPort: make(map[string][]listenAddressClaim)}
}

// claim registers owner for address or reports the earlier owner of a colliding bind.
func (c *listenAddressClaims) claim(owner string, address string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return nil
	}

	host = normalizedListenHost(host)

	for _, previous := range c.byPort[port] {
		if previous.host == host || previous.host == wildcardListenHost || host == wildcardListenHost {
			return NewValidationProblem(owner, fmt.Sprintf("address %s collides with %s", address, previous.owner))
		}
	}

	c.byPort[port] = append(c.byPort[port], listenAddressClaim{owner: owner, host: host})

	return nil
}

// wildcardListenHost marks a bind on every local address.
const wildcardListenHost = "*"

// normalizedListenHost maps every spelling of the unspecified address to the wildcard marker.
func normalizedListenHost(host string) string {
	switch host {
	case "", "0.0.0.0", "::":
		return wildcardListenHost
	default:
		return strings.ToLower(host)
	}
}
