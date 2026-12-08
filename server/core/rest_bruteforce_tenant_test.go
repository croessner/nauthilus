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
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/model/admin"
	bf "github.com/croessner/nauthilus/v4/server/model/bruteforce"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"github.com/gin-gonic/gin"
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
	prefix := fixture.prefix
	tenantAccount := accountcache.TenantScoped(adminTenantName, adminTenantAccount)
	tenantHistory := fixture.seedHistory(t, adminTenantName, adminTenantAccount, adminTenantIP)

	ips, userKeys := prepareRedisUserKeys(t.Context(), fixture.deps, "guid", adminTenantAccount, nil)
	addAffinityUserKeys(userKeys, fixture.deps, adminTenantAccount, nil)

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

// withTenant returns the fixture dependencies restricted to tenant.
func (f *accountHistoryFixture) withTenant(t *testing.T, tenant string) restAdminDeps {
	t.Helper()

	selection, err := accountcache.SelectTenant(f.deps.Cfg, tenant)
	if err != nil {
		t.Fatalf("SelectTenant(%q) error = %v", tenant, err)
	}

	deps := f.deps
	deps.tenants = selection

	return deps
}

// TestUserFlushWithTenantKeepsOtherTenants checks that a tenant-restricted flush removes only that tenant's account
// state and keeps the affected-account entry while another tenant still has history.
func TestUserFlushWithTenantKeepsOtherTenants(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)
	deps := fixture.withTenant(t, adminTenantName)
	prefix := fixture.prefix
	tenantAccount := accountcache.TenantScoped(adminTenantName, adminTenantAccount)
	defaultHistory := fixture.seedHistory(t, config.DefaultTenantName, adminTenantAccount, adminDefaultIP)
	tenantHistory := fixture.seedHistory(t, adminTenantName, adminTenantAccount, adminTenantIP)

	if _, err := fixture.server.SetAdd(prefix+definitions.RedisAffectedAccountsKey, adminTenantAccount); err != nil {
		t.Fatalf("seed affected account: %v", err)
	}

	ips, userKeys := prepareRedisUserKeys(t.Context(), deps, "guid", adminTenantAccount, nil)
	addAffinityUserKeys(userKeys, deps, adminTenantAccount, nil)

	if !slices.Equal(ips, []string{adminTenantIP}) {
		t.Fatalf("flush addresses = %v, want only the tenant history address", ips)
	}

	for key, wantFlushed := range map[string]bool{
		bruteforce.PasswordHistoryRedisKey(prefix, tenantAccount, adminTenantIP):      true,
		bruteforce.RWPAllowanceRedisKey(prefix, adminTenantIP, tenantAccount):         true,
		bruteforce.AffinityLoginBudgetRedisKey(prefix, tenantAccount):                 true,
		bruteforce.PasswordHistoryRedisKey(prefix, adminTenantAccount, adminTenantIP): false,
		bruteforce.RWPAllowanceRedisKey(prefix, adminTenantIP, adminTenantAccount):    false,
		bruteforce.AffinityLoginBudgetRedisKey(prefix, adminTenantAccount):            false,
	} {
		if _, found := userKeys[key]; found != wantFlushed {
			t.Fatalf("flush keys contain %q = %t, want %t", key, found, wantFlushed)
		}
	}

	removed := config.NewStringSet()
	flushPasswordHistorySets(t.Context(), deps, "guid", []string{adminTenantAccount}, removed)
	flushAffectedAccounts(t.Context(), deps, "guid", []string{adminTenantAccount}, removed)

	if fixture.server.Exists(tenantHistory) || !fixture.server.Exists(defaultHistory) {
		t.Fatal("a tenant flush must remove the tenant history and keep the default history")
	}

	if isMember, _ := fixture.server.SIsMember(prefix+definitions.RedisAffectedAccountsKey, adminTenantAccount); !isMember {
		t.Fatal("the account must stay affected while the default tenant has history")
	}
}

// TestUserFlushWithTenantSelectsOnlyItsMappings checks that a tenant-restricted flush keeps the account mappings and
// mapped accounts of other tenants.
func TestUserFlushWithTenantSelectsOnlyItsMappings(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)
	deps := fixture.withTenant(t, adminTenantName)
	fieldAccounts := map[string]string{
		"bob|imap|":                            "bob-default",
		"bob|oidc|acme\x1fclient-a":            "bob-acme",
		"bob|oidc|client-a":                    "bob-default-oidc",
		"bob|imap|" + adminTenantName + "\x1f": "bob-acme",
	}

	accounts, fields := selectTenantMappings(deps.tenants, fieldAccounts)

	if got := accounts.GetStringSlice(); !slices.Equal(got, []string{"bob-acme"}) {
		t.Fatalf("selected accounts = %v, want only the acme account", got)
	}

	gotFields := fields.GetStringSlice()
	slices.Sort(gotFields)

	if want := []string{"bob|imap|acme\x1f", "bob|oidc|acme\x1fclient-a"}; !slices.Equal(gotFields, want) {
		t.Fatalf("selected fields = %q, want %q", gotFields, want)
	}
}

// TestBlockedAccountListingWithTenantShowsOnlyItsHistory checks that the tenant filter of the listing restricts the
// shown addresses and keeps accounts without history in that tenant with an empty list.
func TestBlockedAccountListingWithTenantShowsOnlyItsHistory(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)
	fixture.seedHistory(t, config.DefaultTenantName, adminTenantAccount, adminDefaultIP)
	fixture.seedHistory(t, adminTenantName, adminTenantAccount, adminTenantIP)
	fixture.seedHistory(t, config.DefaultTenantName, "default-only@example.test", adminDefaultIP)

	result := &bf.BlockedAccounts{Accounts: make(map[string][]string)}
	accounts := []string{adminTenantAccount, "default-only@example.test"}

	if err := populateBlockedAccountIPHistory(t.Context(), fixture.withTenant(t, adminTenantName), accounts, result, "guid"); err != nil {
		t.Fatalf("populate history: %v", err)
	}

	if got := result.Accounts[adminTenantAccount]; !slices.Equal(got, []string{adminTenantIP}) {
		t.Fatalf("addresses of %s = %v, want only the tenant address", adminTenantAccount, got)
	}

	if got := result.Accounts["default-only@example.test"]; got == nil || len(got) != 0 {
		t.Fatalf("addresses of the default-only account = %#v, want an empty list", got)
	}
}

// TestAdminEndpointsRejectUnknownTenant checks that the cache flush and the brute-force listing answer an unknown
// tenant with 400 before touching any state.
func TestAdminEndpointsRejectUnknownTenant(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)
	cases := []struct {
		name    string
		method  string
		path    string
		body    string
		handler func(*gin.Context)
	}{
		{name: "cache flush", method: http.MethodDelete, path: "/api/v1/cache/flush", body: `{"user":"bob","tenant":"other"}`, handler: fixture.deps.HandleUserFlush},
		{name: "cache flush async", method: http.MethodDelete, path: "/api/v1/cache/flush/async", body: `{"user":"bob","tenant":"other"}`, handler: fixture.deps.HandleUserFlushAsync},
		{name: "brute-force list", method: http.MethodPost, path: "/api/v1/bruteforce/list", body: `{"tenant":"other"}`, handler: func(ctx *gin.Context) { handleBruteForceList(ctx, fixture.deps) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			ctx.Request.Header.Set("Content-Type", "application/json")

			tc.handler(ctx)

			if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "tenant") {
				t.Fatalf("status = %d body = %s, want 400 naming the tenant", recorder.Code, recorder.Body.String())
			}
		})
	}
}

// TestUserFlushWithTenantKeepsTheLegacyDefaultField is the reproducer for a tenant flush of an account without a
// mapping in that tenant: the bare-username field belongs to the default tenant and must stay.
func TestUserFlushWithTenantKeepsTheLegacyDefaultField(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)
	deps := fixture.withTenant(t, adminTenantName)
	hashKey := rediscli.GetUserHashKey(fixture.prefix, adminTenantAccount)

	fixture.server.HSet(hashKey, adminTenantAccount, "bob-default")

	removeUserFromCache(t.Context(), deps, &admin.FlushUserCmd{User: adminTenantAccount, Tenant: adminTenantName},
		config.NewStringSet(), "guid", nil)

	if fixture.server.HGet(hashKey, adminTenantAccount) == "" {
		t.Fatal("a flush of tenant acme removed the default tenant's bare-username mapping")
	}
}

// TestAccountMappingsOfARestrictedRequestStayInItsTenant is the reproducer for the tenant-restricted listing with
// account resolution: only the mappings of the selected tenant may resolve a login name.
func TestAccountMappingsOfARestrictedRequestStayInItsTenant(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)
	deps := fixture.withTenant(t, adminTenantName)
	hashKey := rediscli.GetUserHashKey(fixture.prefix, "bob")

	fixture.server.HSet(hashKey, "bob|imap|", "bob-default")
	fixture.server.HSet(hashKey, "bob|imap|"+adminTenantName+"\x1f", "bob-acme")

	lookup := readAccountMappings(t.Context(), deps, []string{"bob"})[0]

	if !slices.Equal(lookup.Accounts, []string{"bob-acme"}) || !slices.Equal(lookup.Fields, []string{"bob|imap|acme\x1f"}) {
		t.Fatalf("restricted lookup = accounts %q fields %q, want only tenant acme", lookup.Accounts, lookup.Fields)
	}

	if resolutions := newAccountResolutions([]backend.AccountMappingLookup{lookup}); resolutions[0].Status != bf.AccountResolutionStatusMapped {
		t.Fatalf("resolution status = %q, want mapped to the single acme account", resolutions[0].Status)
	}
}

// TestPinnedListenerRestrictsAdminRequestsToItsTenant is the reproducer for administrative requests on a pinned
// listener: they act on the pinned tenant only, whatever tenant the body names or omits.
func TestPinnedListenerRestrictsAdminRequestsToItsTenant(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)

	tests := []struct {
		name      string
		scope     tenancy.Scope
		requested string
		want      string
	}{
		{name: "pinned without tenant", scope: tenancy.Scope{Tenant: adminTenantName, Pinned: true}, want: adminTenantName},
		{name: "pinned naming another tenant", scope: tenancy.Scope{Tenant: adminTenantName, Pinned: true}, requested: config.DefaultTenantName, want: adminTenantName},
		{name: "pinned naming an unknown tenant", scope: tenancy.Scope{Tenant: adminTenantName, Pinned: true}, requested: "ghost", want: adminTenantName},
		{name: "unpinned without tenant", scope: tenancy.Scope{}, want: ""},
		{name: "unpinned naming a tenant", scope: tenancy.Scope{}, requested: adminTenantName, want: adminTenantName},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
			ctx.Request = httptest.NewRequest(http.MethodDelete, "/api/v1/cache/flush", nil)
			ctx.Request = ctx.Request.WithContext(tenancy.WithScope(ctx.Request.Context(), test.scope))

			deps, selected := fixture.deps.withTenantSelection(ctx, test.requested)
			if !selected {
				t.Fatalf("withTenantSelection(%q) refused the request", test.requested)
			}

			if got := deps.tenants.Tenant(); got != test.want || deps.tenants.IsAll() != (test.want == "") {
				t.Fatalf("tenant selection = %q (all: %t), want %q", got, deps.tenants.IsAll(), test.want)
			}
		})
	}
}

// TestPinnedUserFlushReportsTheEffectiveTenant checks that the flush result names the tenant the flush was restricted
// to, which is the pinned tenant even when the body names none.
func TestPinnedUserFlushReportsTheEffectiveTenant(t *testing.T) {
	fixture := newTenantAccountHistoryFixture(t)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/api/v1/cache/flush", strings.NewReader(`{"user":"bob"}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	ctx.Request = ctx.Request.WithContext(tenancy.WithScope(ctx.Request.Context(), tenancy.Scope{Tenant: adminTenantName, Pinned: true}))

	fixture.deps.HandleUserFlush(ctx)

	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"tenant":"acme"`) {
		t.Fatalf("status = %d body = %s, want 200 naming tenant acme", recorder.Code, recorder.Body.String())
	}
}

// TestPinnedBruteForceListingWithoutFilterStaysInItsTenant is the reproducer for a brute-force listing on a pinned
// listener that carries no filter: a GET and a body-less POST show only the pinned tenant's history addresses.
func TestPinnedBruteForceListingWithoutFilterStaysInItsTenant(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			fixture := newTenantAccountHistoryFixture(t)
			fixture.seedHistory(t, config.DefaultTenantName, adminTenantAccount, adminDefaultIP)
			fixture.seedHistory(t, adminTenantName, adminTenantAccount, adminTenantIP)

			if _, err := fixture.server.SetAdd(fixture.prefix+definitions.RedisAffectedAccountsKey, adminTenantAccount); err != nil {
				t.Fatalf("seed affected account: %v", err)
			}

			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)
			ctx.Request = httptest.NewRequest(method, "/api/v1/bruteforce/list", nil)
			ctx.Request = ctx.Request.WithContext(tenancy.WithScope(ctx.Request.Context(), tenancy.Scope{Tenant: adminTenantName, Pinned: true}))

			handleBruteForceList(ctx, fixture.deps)

			body := recorder.Body.String()
			if recorder.Code != http.StatusOK || !strings.Contains(body, adminTenantIP) || strings.Contains(body, adminDefaultIP) {
				t.Fatalf("status = %d body = %s, want only the pinned tenant address %s", recorder.Code, body, adminTenantIP)
			}
		})
	}
}
