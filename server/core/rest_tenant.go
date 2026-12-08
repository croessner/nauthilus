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
	"context"

	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"github.com/gin-gonic/gin"
)

// adminTenantField is the JSON field of the optional tenant restriction of administrative requests.
const adminTenantField = "tenant"

// TenantTokenFlusher flushes the OIDC tokens of an account within one tenant. A TokenFlusher that implements it
// lets a tenant-restricted user flush keep the tokens of other tenants.
type TenantTokenFlusher interface {
	FlushTenantAccountTokens(ctx context.Context, tenant string, account string) error
}

// withTenantSelection restricts deps to the tenant a request named, or to the tenant of a pinned listener. An unknown
// tenant is answered with 400 and reported as false, so the caller stops before touching any state.
func (deps restAdminDeps) withTenantSelection(ctx *gin.Context, tenant string) (restAdminDeps, bool) {
	selection, err := accountcache.SelectTenant(deps.effectiveCfg(), tenancy.AdminTenant(ctx, deps.effectiveCfg(), tenant))
	if err != nil {
		HandleJSONValidationError(ctx, adminTenantField, err.Error())

		return deps, false
	}

	deps.tenants = selection

	return deps, true
}

// selectTenantMappings returns the account-mapping fields written by the selected tenants and the accounts they map
// to.
func selectTenantMappings(tenants accountcache.TenantSelection, fieldAccounts map[string]string) (config.StringSet, config.StringSet) {
	accounts := config.NewStringSet()
	fields := config.NewStringSet()

	for field, account := range fieldAccounts {
		if !tenants.IncludesMappingField(field) {
			continue
		}

		fields.Set(field)

		if account != "" {
			accounts.Set(account)
		}
	}

	return accounts, fields
}

// accountsWithoutHistory returns the accounts that have no password history left in any tenant. A tenant-restricted
// flush removes only those from the affected-account index, because the index holds plain account names.
func accountsWithoutHistory(ctx context.Context, deps restAdminDeps, accountNames []string) ([]string, error) {
	histories := bruteforce.PWHistIPsRedisKeys(deps.effectiveCfg(), accountcache.TenantSelection{}, accountNames...)
	remaining := make(map[string]bool, len(accountNames))

	for _, history := range histories {
		exists, err := deps.effectiveRedis().GetWriteHandle().Exists(ctx, history.Key).Result()
		if err != nil {
			return nil, err
		}

		if exists > 0 {
			remaining[history.Account] = true
		}
	}

	removable := make([]string, 0, len(accountNames))

	for _, account := range accountNames {
		if !remaining[account] {
			removable = append(removable, account)
		}
	}

	return removable, nil
}

// flushAccountTokens flushes the OIDC tokens of one account in the selected tenants. A token flusher that cannot
// restrict itself to one tenant flushes every tenant, so a restricted flush never leaves tokens of its own tenant.
func (deps restAdminDeps) flushAccountTokens(ctx context.Context, guid string, accountName string) error {
	if deps.tenants.IsAll() {
		return deps.TokenFlusher.FlushAccountTokens(ctx, accountName)
	}

	if flusher, ok := deps.TokenFlusher.(TenantTokenFlusher); ok {
		return flusher.FlushTenantAccountTokens(ctx, deps.tenants.Tenant(), accountName)
	}

	level.Warn(deps.effectiveLogger()).Log(
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, "Token flusher cannot restrict a flush to one tenant; flushing the tokens of every tenant",
		definitions.LogKeyTenant, deps.tenants.Tenant(),
	)

	return deps.TokenFlusher.FlushAccountTokens(ctx, accountName)
}
