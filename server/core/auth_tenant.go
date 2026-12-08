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

package core

import (
	"net/http"

	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/tenancy"
)

// tenant returns the tenant that owns the request, or nil when the adapter resolved a name the configuration no
// longer knows. Callers treat nil as "no backends, no clients" and so fail closed.
func (a *AuthState) tenant() *config.Tenant {
	tenant, ok := config.ResolveTenant(a.Cfg(), a.Request.Tenant)
	if !ok {
		return nil
	}

	return tenant
}

// TOTPSettings returns the TOTP settings of the tenant that owns the request, so enrollment uses its issuer and
// validation its skew. A tenant name the configuration no longer knows yields the global settings; such a request
// has no backends and no identity, so it never reaches TOTP enrollment or validation.
func (a *AuthState) TOTPSettings() TOTPSettings {
	return NewTOTPSettings(a.tenant().View(a.Cfg()))
}

// TenantName returns the name of the tenant that owns the request.
func (a *AuthState) TenantName() string {
	if a == nil {
		return config.DefaultTenantName
	}

	return config.EffectiveTenantName(a.Request.Tenant)
}

// EffectiveBackends returns the backend order of the request tenant: the global order for the default tenant and
// the configured subset for a named tenant. Every request-path backend walk must use it.
func (a *AuthState) EffectiveBackends() []*config.Backend {
	return a.tenant().Backends()
}

// accountMappingScope returns the operator-controlled tail of the account-mapping field: the OIDC client ID,
// qualified by a named tenant so equal usernames of different tenants never share a mapping.
func (a *AuthState) accountMappingScope() string {
	return accountcache.TenantScoped(a.Request.Tenant, a.Request.OIDCCID)
}

// tenantAccount qualifies a backend account name with a named tenant for tenant-scoped cache keys.
func (a *AuthState) tenantAccount(account string) string {
	return accountcache.TenantScoped(a.Request.Tenant, account)
}

// BucketManagerDeps returns the brute-force dependencies of this request, including its tenant. Every request-path
// bucket manager must be built from it.
func (a *AuthState) BucketManagerDeps() bruteforce.BucketManagerDeps {
	return bruteforce.BucketManagerDeps{
		Cfg:      a.Cfg(),
		Logger:   a.Logger(),
		Redis:    a.Redis(),
		Tolerate: a.deps.Tolerate,
		Tenant:   a.Request.Tenant,
	}
}

// boundTenant returns the tenant of a Host-dispatched IdP engine or a pinned listener. Browser and MFA flows on such
// an engine belong to its tenant before any adapter runs; every other request starts on the default tenant until its
// adapter decides.
func boundTenant(request *http.Request) string {
	if request == nil {
		return ""
	}

	scope, _ := tenancy.ScopeFrom(request.Context())
	tenant, _ := scope.BoundTenant()

	return tenant
}
