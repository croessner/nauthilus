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

package accountcache

import (
	"errors"
	"fmt"
	"strings"

	"github.com/croessner/nauthilus/v4/server/config"
)

// ErrUnknownTenant reports a tenant name that the configuration does not define.
var ErrUnknownTenant = errors.New("unknown tenant")

// TenantSelection names the tenants an administrative operation acts on. The zero value selects every tenant, which
// is the behavior of a request that names no tenant.
type TenantSelection struct {
	tenant string
}

// SelectTenant selects one tenant by name. An empty name selects every tenant; "default" selects the implicit
// default tenant; any other name must be a configured tenant.
func SelectTenant(cfg config.File, name string) (TenantSelection, error) {
	if name == "" {
		return TenantSelection{}, nil
	}

	if name != config.DefaultTenantName {
		if _, ok := config.TenantsOf(cfg).Lookup(name); !ok {
			return TenantSelection{}, fmt.Errorf("%w %q", ErrUnknownTenant, name)
		}
	}

	return TenantSelection{tenant: name}, nil
}

// IsAll reports whether the selection covers every tenant.
func (s TenantSelection) IsAll() bool {
	return s.tenant == ""
}

// Tenant returns the selected tenant name, or an empty string for every tenant.
func (s TenantSelection) Tenant() string {
	return s.tenant
}

// Includes reports whether tenant is selected; an empty tenant name means the default tenant.
func (s TenantSelection) Includes(tenant string) bool {
	if s.IsAll() {
		return true
	}

	if tenant == "" {
		tenant = config.DefaultTenantName
	}

	return tenant == s.tenant
}

// Names returns the selected tenant names, the default tenant first when every tenant is selected.
func (s TenantSelection) Names(cfg config.File) []string {
	if !s.IsAll() {
		return []string{s.tenant}
	}

	return append([]string{config.DefaultTenantName}, config.TenantsOf(cfg).Names()...)
}

// Accounts returns the tenant forms of accounts in the selected tenants: the plain name for the default tenant and
// the tenant-qualified name for a named tenant. Administrative flushes and listings act on exactly these forms.
func (s TenantSelection) Accounts(cfg config.File, accounts []string) []string {
	names := s.Names(cfg)
	scoped := make([]string, 0, len(names)*len(accounts))

	for _, tenant := range names {
		for _, account := range accounts {
			scoped = append(scoped, TenantScoped(tenant, account))
		}
	}

	return scoped
}

// IncludesMappingField reports whether an account-mapping field was written by a request of a selected tenant.
func (s TenantSelection) IncludesMappingField(field string) bool {
	return s.Includes(AccountMappingFieldTenant(field))
}

// AccountMappingFieldTenant returns the tenant that wrote an account-mapping field. Named tenants qualify the
// operator-controlled tail after the last separator; a field without that qualification, including the legacy
// bare-username field, belongs to the default tenant.
func AccountMappingFieldTenant(field string) string {
	tail := field
	if index := strings.LastIndex(field, accountMappingFieldSeparator); index >= 0 {
		tail = field[index+len(accountMappingFieldSeparator):]
	}

	tenant, _, qualified := strings.Cut(tail, tenantScopeSeparator)
	if !qualified {
		return config.DefaultTenantName
	}

	return tenant
}
