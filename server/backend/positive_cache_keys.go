package backend

import (
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

// PositiveCacheKeys is the shared inventory for password and identity cache invalidation.
// Both caches qualify accounts of named tenants. The identity epoch additionally invalidates aliases that cannot yet
// be resolved to an account.
func PositiveCacheKeys(
	cfg config.File,
	tenants accountcache.TenantSelection,
	channel Channel,
	prefix string,
	protocols, accounts []string,
) config.StringSet {
	keys := config.NewStringSet()

	tenantAccounts := tenants.Accounts(cfg, accounts)

	for _, protocol := range protocols {
		names := GetCacheNames(cfg, channel, protocol, definitions.CacheAll, cfg.GetServer().GetBackends())
		for _, name := range names.GetStringSlice() {
			for _, account := range tenantAccounts {
				keys.Set(PositivePasswordCacheKey(prefix, name, account))
			}
		}
	}

	if ldap := cfg.GetLDAP(); ldap != nil {
		for _, search := range ldap.Search {
			for _, account := range tenantAccounts {
				keys.Set(IdentityCacheKey(prefix, search.CacheName, account))
			}
		}
	}

	return keys
}
