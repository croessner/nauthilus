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

package auth

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

const (
	historyTenantAccount  = "bob"
	historyTenantClientIP = "192.0.2.45"
	historyTenantPassword = "wrong-password"
)

// historyTenantConfig enables brute-force protection with one bucket and password history.
func historyTenantConfig(t *testing.T) config.File {
	t.Helper()

	runtimeModule := config.RuntimeModule{}
	if err := runtimeModule.Set(definitions.ControlBruteForce); err != nil {
		t.Fatal(err)
	}

	return &config.FileSettings{
		Server: &config.ServerSection{
			RuntimeModules: []*config.RuntimeModule{&runtimeModule},
			Redis: config.Redis{
				Prefix: "nt_", NegCacheTTL: time.Hour, PasswordNonce: secret.New("history-tenant-nonce"),
			},
		},
		BruteForce: &config.BruteForceSection{Buckets: []config.BruteForceRule{{
			Name: "history-tenant", Period: time.Minute, CIDR: 32, IPv4: true, FailedRequests: 5,
		}}},
	}
}

// recordTenantPasswordHistory stores one failed password of the shared account in tenant.
func recordTenantPasswordHistory(t *testing.T, cfg config.File, redisClient rediscli.Client, tenant string) {
	t.Helper()

	bruteforce.NewBucketManagerWithDeps(t.Context(), "history-tenant-guid", historyTenantClientIP, bruteforce.BucketManagerDeps{
		Cfg: cfg, Logger: log.GetLogger(), Redis: redisClient, Tenant: tenant,
	}).
		WithUsername(historyTenantAccount).
		WithProtocol("imap").
		WithPassword(secret.New(historyTenantPassword)).
		WithAccountName(historyTenantAccount).
		SaveFailedPasswordCounterInRedis()
}

// TestLoadHistoriesReadsTheRequestTenant is the reproducer for history loading on a named tenant: the account history
// written by the tenant must be the one the request reads.
func TestLoadHistoriesReadsTheRequestTenant(t *testing.T) {
	cfg := historyTenantConfig(t)
	config.SetTestFile(cfg)

	storage := miniredis.RunT(t)
	redisClient := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: storage.Addr()}))

	recordTenantPasswordHistory(t, cfg, redisClient, "acme")

	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest("POST", "/", nil)

	auth := core.NewAuthStateFromContextWithDeps(nil, core.AuthDeps{
		Cfg: cfg, Logger: log.GetLogger(), Redis: redisClient,
	}).(*core.AuthState)
	auth.Runtime.GUID = "history-tenant-guid"
	auth.Request.Username = historyTenantAccount
	auth.Request.ClientIP = historyTenantClientIP
	auth.Request.Protocol = config.NewProtocol("imap")
	auth.Request.Password = secret.New(historyTenantPassword)
	auth.Request.Tenant = "acme"

	DefaultBruteForceService{}.LoadHistories(ctx, auth, historyTenantAccount)

	if auth.Security.PasswordsAccountSeen == 0 {
		t.Fatal("the request of tenant acme did not see the password history tenant acme recorded")
	}
}

// TestCachePurgeNamesFindsTenantMappings is the reproducer for purging after a credential change: the accounts every
// tenant mapped the login name to must be purged, not only the default tenant's protocol mappings.
func TestCachePurgeNamesFindsTenantMappings(t *testing.T) {
	cfg := historyTenantConfig(t)
	config.SetTestFile(cfg)

	storage := miniredis.RunT(t)
	redisClient := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: storage.Addr()}))
	hashKey := rediscli.GetUserHashKey(cfg.GetServer().GetRedis().GetPrefix(), "bob")

	storage.HSet(hashKey, "bob|imap|acme\x1f", "bob-acme")
	storage.HSet(hashKey, "bob|oidc|client-a", "bob-oidc")

	auth := core.NewAuthStateFromContextWithDeps(nil, core.AuthDeps{
		Cfg: cfg, Logger: log.GetLogger(), Redis: redisClient,
	}).(*core.AuthState)

	names := cachePurgeNames(auth, "bob")

	for _, want := range []string{"bob", "bob-acme", "bob-oidc"} {
		if _, found := names[want]; !found {
			t.Fatalf("purge names = %v, want %q", names.GetStringSlice(), want)
		}
	}
}
