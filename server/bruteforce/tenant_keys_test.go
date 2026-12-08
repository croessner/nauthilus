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

package bruteforce

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/redis/go-redis/v9"
)

const (
	tenantKeysAccount  = "bob"
	tenantKeysClientIP = "192.0.2.44"
	tenantKeysTenant   = "acme"
)

// tenantAccountKeys collects every account-scoped brute-force key one request of a tenant would touch.
type tenantAccountKeys struct {
	passwordHistory string
	historyIPs      string
	rwpFallback     string
	loginBudget     string
	burst           string
	burstNamed      string
}

// newTenantKeysManager builds a bucket manager of tenant for the shared test account, backed by redisClient.
func newTenantKeysManager(t *testing.T, cfg config.File, redisClient rediscli.Client, tenant string, username string) *bucketManagerImpl {
	t.Helper()

	return NewBucketManagerWithDeps(t.Context(), "tenant-keys-guid", tenantKeysClientIP, BucketManagerDeps{
		Cfg:    cfg,
		Logger: log.GetLogger(),
		Redis:  redisClient,
		Tenant: tenant,
	}).
		WithUsername(username).
		WithProtocol("imap").
		WithPassword(secret.New("wrong-password")).
		WithAccountName(tenantKeysAccount).
		WithRWPDecision(false).(*bucketManagerImpl)
}

// collectTenantAccountKeys records the account-scoped keys of tenant: it reads the key builders the request path uses
// and lets ProcessPWHist write the address set into an empty miniredis, so the written key is observed, not assumed.
func collectTenantAccountKeys(t *testing.T, cfg config.File, tenant string) tenantAccountKeys {
	t.Helper()

	storage := miniredis.RunT(t)
	redisClient := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: storage.Addr()}))
	anonymous := newTenantKeysManager(t, cfg, redisClient, tenant, "")

	anonymous.ProcessPWHist()

	keys := tenantAccountKeys{
		passwordHistory: anonymous.preparePasswordHistoryLoad(nil).accountSetKey,
		loginBudget: NewAffinity(cfg, log.GetLogger(), redisClient).
			loginBudgetKey(AffinityLogin{Username: "Bob", Protocol: "imap", Tenant: tenant}.budgetIdentity()),
	}

	keys.rwpFallback, _ = anonymous.buildRWPKeyAndHash()
	keys.burst = anonymous.bfBurstKey()
	keys.burstNamed = newTenantKeysManager(t, cfg, redisClient, tenant, "carol").bfBurstKey()

	for _, key := range storage.Keys() {
		if isMember, _ := storage.SIsMember(key, tenantKeysClientIP); isMember {
			keys.historyIPs = key
		}
	}

	return keys
}

// TestAccountScopedBruteForceKeysAreTenantQualified is the reproducer for equal account names in two tenants: the
// default tenant keeps its historic keys, and a named tenant must never share password history, the address set,
// the RWP window, the pass-through login budget, or the burst gate with it.
func TestAccountScopedBruteForceKeysAreTenantQualified(t *testing.T) {
	cfg := passwordHistoryCommandConfig(0)
	cfg.(*config.FileSettings).Server.Redis.NegCacheTTL = time.Hour

	defaultKeys := collectTenantAccountKeys(t, cfg, config.DefaultTenantName)
	tenantKeys := collectTenantAccountKeys(t, cfg, tenantKeysTenant)

	want := tenantAccountKeys{
		passwordHistory: "nt_pw_hist:{bob:192.0.2.44}:bob:192.0.2.44",
		historyIPs:      "nt_pw_hist_ips:bob",
		rwpFallback:     "nt_bf:rwp:allow:192.0.2.44:bob",
		loginBudget:     "nt_bf:aff:fail:{bob}",
		burst:           "nt_bf:burst:68ca93a0a2b77ed5455ba89051f07b6a5e827bb7",
		burstNamed:      "nt_bf:burst:1c8bb310f7ee723ce2b68e277fc9198a62598b26",
	}

	if defaultKeys != want {
		t.Fatalf("default tenant keys = %+v, want the historic keys %+v", defaultKeys, want)
	}

	assertDistinctTenantKey(t, "password history", defaultKeys.passwordHistory, tenantKeys.passwordHistory)
	assertDistinctTenantKey(t, "history addresses", defaultKeys.historyIPs, tenantKeys.historyIPs)
	assertDistinctTenantKey(t, "RWP account fallback", defaultKeys.rwpFallback, tenantKeys.rwpFallback)
	assertDistinctTenantKey(t, "login budget", defaultKeys.loginBudget, tenantKeys.loginBudget)
	assertDistinctTenantKey(t, "burst gate", defaultKeys.burst, tenantKeys.burst)
	assertDistinctTenantKey(t, "burst gate of a username", defaultKeys.burstNamed, tenantKeys.burstNamed)
}

// assertDistinctTenantKey fails when the named tenant wrote no key or reused the default tenant's key.
func assertDistinctTenantKey(t *testing.T, name string, defaultKey string, tenantKey string) {
	t.Helper()

	if tenantKey == "" || tenantKey == defaultKey {
		t.Fatalf("%s key of tenant %q = %q, default key = %q: tenants must not share it", name, tenantKeysTenant, tenantKey, defaultKey)
	}
}

// TestAffectedAccountMaintenanceKeepsAccountsWithTenantHistory checks that the affected-account index, which holds
// plain account names, keeps a member while any tenant still has password history for it.
func TestAffectedAccountMaintenanceKeepsAccountsWithTenantHistory(t *testing.T) {
	fixture := newLifecycleFixture(t, 4)
	fixture.cfg.(*config.FileSettings).WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{
		tenantKeysTenant: {"login.acme.test"},
	}))

	const (
		tenantOnly = "tenant-only@example.test"
		noHistory  = "gone@example.test"
	)

	fixture.seedLegacy(t, tenantOnly, false)
	fixture.seedLegacy(t, noHistory, false)

	tenantHistory := GetPWHistIPsRedisKey(tenantKeysTenant+"\x1f"+tenantOnly, fixture.cfg)
	if _, err := fixture.storage.SetAdd(tenantHistory, tenantKeysClientIP); err != nil {
		t.Fatalf("seed tenant history: %v", err)
	}

	fixture.storage.SetTTL(tenantHistory, 2*fixture.retention)
	fixture.rearm(t)

	fixture.now = fixture.now.Add(fixture.retention + time.Minute)
	fixture.mustTick(t)

	nowScore := float64(fixture.now.Unix())

	fixture.assertState(t, tenantOnly, true, true, func(deadline float64) bool { return deadline > nowScore })
	fixture.assertState(t, noHistory, false, false, func(deadline float64) bool { return deadline == 0 })
}

// TestLongerHistoryTTLPrefersTheLongestLivingSet pins how the history sets of several tenants combine.
func TestLongerHistoryTTLPrefersTheLongestLivingSet(t *testing.T) {
	cases := []struct {
		name          string
		current, next time.Duration
		want          time.Duration
	}{
		{name: "both missing", current: affectedAccountNoHistory, next: affectedAccountNoHistory, want: affectedAccountNoHistory},
		{name: "one existing", current: affectedAccountNoHistory, next: time.Hour, want: time.Hour},
		{name: "longer wins", current: 2 * time.Hour, next: time.Hour, want: 2 * time.Hour},
		{name: "no ttl wins", current: 2 * time.Hour, next: -1, want: -1},
		{name: "no ttl stays", current: -1, next: affectedAccountNoHistory, want: -1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := longerHistoryTTL(tc.current, tc.next); got != tc.want {
				t.Fatalf("longerHistoryTTL(%s, %s) = %s, want %s", tc.current, tc.next, got, tc.want)
			}
		})
	}
}
