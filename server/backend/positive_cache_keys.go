package backend

import (
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

// PositiveCacheKeys is the shared inventory for password and identity cache invalidation.
// The identity epoch additionally invalidates aliases that cannot yet be resolved to an account.
func PositiveCacheKeys(cfg config.File, channel Channel, prefix string, protocols, accounts []string) config.StringSet {
	keys := config.NewStringSet()

	tenantAccounts := TenantScopedAccounts(cfg, accounts)

	for _, protocol := range protocols {
		names := GetCacheNames(cfg, channel, protocol, definitions.CacheAll)
		for _, name := range names.GetStringSlice() {
			for _, account := range tenantAccounts {
				keys.Set(PositivePasswordCacheKey(prefix, name, account))
			}
		}
	}

	if ldap := cfg.GetLDAP(); ldap != nil {
		for _, search := range ldap.Search {
			for _, account := range accounts {
				keys.Set(IdentityCacheKey(prefix, search.CacheName, account))
			}
		}
	}

	return keys
}

// TenantScopedAccounts returns every positive-cache account form of accounts: the plain name for the default tenant
// and the tenant-qualified name for each named tenant. Invalidation must remove all of them.
func TenantScopedAccounts(cfg config.File, accounts []string) []string {
	names := append([]string{config.DefaultTenantName}, config.TenantsOf(cfg).Names()...)
	scoped := make([]string, 0, len(names)*len(accounts))

	for _, tenant := range names {
		for _, account := range accounts {
			scoped = append(scoped, accountcache.TenantScoped(tenant, account))
		}
	}

	return scoped
}
