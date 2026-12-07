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
	"slices"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	bf "github.com/croessner/nauthilus/v4/server/model/bruteforce"
)

const (
	adminTenantName    = "acme"
	adminTenantAccount = "bob@example.test"
	adminTenantIP      = "192.0.2.61"
	adminDefaultIP     = "192.0.2.62"
)

// newTenantAccountHistoryFixture returns an account-history fixture whose configuration defines one named tenant.
func newTenantAccountHistoryFixture(t *testing.T) *accountHistoryFixture {
	t.Helper()

	fixture := newAccountHistoryFixture(t)
	fixture.deps.Cfg.(*config.FileSettings).WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{
		adminTenantName: {"login.acme.test"},
	}))

	return fixture
}

// seedHistory stores ips in the password-history address set of account within tenant.
func (f *accountHistoryFixture) seedHistory(t *testing.T, tenant string, account string, ips ...string) string {
	t.Helper()

	key := bruteforce.GetPWHistIPsRedisKey(accountcache.TenantScoped(tenant, account), f.deps.Cfg)

	for _, ip := range ips {
		if _, err := f.server.SetAdd(key, ip); err != nil {
			t.Fatalf("seed history %s: %v", key, err)
		}
	}

	return key
}

// TestBlockedAccountListingMergesTenantHistories checks that the listing of plain account names shows the addresses
// of every tenant once, and keeps the empty list of an account without history.
func TestBlockedAccountListingMergesTenantHistories(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)
	fixture.seedHistory(t, config.DefaultTenantName, adminTenantAccount, adminDefaultIP)
	fixture.seedHistory(t, adminTenantName, adminTenantAccount, adminDefaultIP, adminTenantIP)
	fixture.seedHistory(t, adminTenantName, "tenant-only@example.test", adminTenantIP)

	result := &bf.BlockedAccounts{Accounts: make(map[string][]string)}
	accounts := []string{adminTenantAccount, "tenant-only@example.test", "none@example.test"}

	if err := populateBlockedAccountIPHistory(t.Context(), fixture.deps, accounts, result, "guid"); err != nil {
		t.Fatalf("populate history: %v", err)
	}

	want := map[string][]string{
		adminTenantAccount:         {adminTenantIP, adminDefaultIP},
		"tenant-only@example.test": {adminTenantIP},
		"none@example.test":        {},
	}

	for account, wantIPs := range want {
		got := slices.Clone(result.Accounts[account])
		slices.Sort(got)

		if got == nil || !slices.Equal(got, wantIPs) {
			t.Fatalf("addresses of %s = %#v, want %#v", account, result.Accounts[account], wantIPs)
		}
	}
}

// TestUserFlushCoversEveryTenant checks that flushing an account removes its account-scoped brute-force state in
// every tenant: the history address sets, the per-address history, the RWP account windows and the login budget.
func TestUserFlushCoversEveryTenant(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)
	cfg := fixture.deps.Cfg
	prefix := fixture.prefix
	tenantAccount := accountcache.TenantScoped(adminTenantName, adminTenantAccount)
	tenantHistory := fixture.seedHistory(t, adminTenantName, adminTenantAccount, adminTenantIP)

	ips, userKeys := prepareRedisUserKeys(t.Context(), fixture.deps, "guid", adminTenantAccount, nil)
	addAffinityUserKeys(userKeys, cfg, adminTenantAccount, nil)

	if !slices.Equal(ips, []string{adminTenantIP}) {
		t.Fatalf("flush addresses = %v, want the tenant history address", ips)
	}

	tenantBudget := bruteforce.AffinityLoginBudgetRedisKey(prefix, tenantAccount)

	for _, key := range []string{
		bruteforce.PasswordHistoryRedisKey(prefix, adminTenantAccount, adminTenantIP),
		bruteforce.PasswordHistoryRedisKey(prefix, tenantAccount, adminTenantIP),
		bruteforce.RWPAllowanceRedisKey(prefix, adminTenantIP, adminTenantAccount),
		bruteforce.RWPAllowanceRedisKey(prefix, adminTenantIP, tenantAccount),
		bruteforce.AffinityLoginBudgetRedisKey(prefix, adminTenantAccount),
		tenantBudget,
		bruteforce.AffinityBudgetHoldersRedisKey(tenantBudget),
	} {
		if _, found := userKeys[key]; !found {
			t.Fatalf("flush keys miss %q", key)
		}
	}

	removed := config.NewStringSet()
	flushPasswordHistorySets(t.Context(), fixture.deps, "guid", []string{adminTenantAccount}, removed)

	if _, found := removed[tenantHistory]; fixture.server.Exists(tenantHistory) || !found {
		t.Fatalf("tenant history %q survived the flush (removed: %v)", tenantHistory, removed.GetStringSlice())
	}

	if fixture.server.Exists(prefix + definitions.RedisPWHistIPsKey + ":" + adminTenantAccount) {
		t.Fatal("default history must not exist in this fixture")
	}
}
