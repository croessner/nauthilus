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
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

const (
	accountMappingTarget    = "target@example.test"
	accountMappingMaster    = "admin@example.test"
	accountMappingFormatted = accountMappingTarget + "*" + accountMappingMaster
)

// TestPassDBResultKeepsTheAccountMappingOfTheLogin pins which backend results may name the account of the submitted
// login. A failed master-user password check returns the master's own record; mapping the formatted login to the
// master would make the next successful master-user login resolve the master as its account and fail the target
// binding, so neither the attribute sync nor the password-history account resolution may store it. Its password
// history belongs to the master, whose password it checked. Every other result keeps naming the account, including
// an identity lookup of a formatted login and a failed ordinary login, whose account the brute-force accounting needs.
func TestPassDBResultKeepsTheAccountMappingOfTheLogin(t *testing.T) {
	testCases := []struct {
		name          string
		username      string
		seedMapping   string
		recordAccount string
		wantMapping   string
		wantAccount   string
		authenticated bool
		noAuth        bool
	}{
		{name: "failed master-user login", username: accountMappingFormatted, seedMapping: accountMappingTarget,
			recordAccount: accountMappingMaster, wantMapping: accountMappingTarget, wantAccount: accountMappingMaster},
		{name: "failed master-user login without a stored mapping", username: accountMappingFormatted,
			recordAccount: accountMappingMaster, wantAccount: accountMappingMaster},
		{name: "successful master-user login", username: accountMappingFormatted, seedMapping: accountMappingTarget,
			authenticated: true, recordAccount: accountMappingTarget, wantMapping: accountMappingTarget,
			wantAccount: accountMappingTarget},
		{name: "identity lookup of a formatted login", username: accountMappingFormatted, noAuth: true,
			recordAccount: accountMappingTarget, wantMapping: accountMappingTarget, wantAccount: accountMappingTarget},
		{name: "failed ordinary login", username: accountMappingMaster, recordAccount: accountMappingMaster,
			wantMapping: accountMappingMaster, wantAccount: accountMappingMaster},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			auth, ctx := newAccountMappingAuthState(t, testCase.username)
			auth.Request.NoAuth = testCase.noAuth

			if testCase.seedMapping != "" {
				seedAccountMapping(t, auth, testCase.seedMapping)
			}

			result := newAccountMappingResult(testCase.authenticated, testCase.recordAccount)
			updateAuthentication(ctx, auth, result, nil)

			account, err := auth.passwordCheckAccount(result)
			if err != nil {
				t.Fatalf("password-check account: %v", err)
			}

			if account != testCase.wantAccount {
				t.Fatalf("password-check account = %q, want %q", account, testCase.wantAccount)
			}

			if got := storedAccountMapping(t, auth); got != testCase.wantMapping {
				t.Fatalf("stored account mapping = %q, want %q", got, testCase.wantMapping)
			}
		})
	}
}

// TestAccountAttributeSyncRefreshesTheLocalAccountCache pins that the account of a successful login reaches the
// in-process account cache, also when another instance already corrected Redis. Otherwise the account resolution
// still reads the stale entry of this instance until its TTL ends.
func TestAccountAttributeSyncRefreshesTheLocalAccountCache(t *testing.T) {
	testCases := []struct {
		name         string
		redisAccount string
	}{
		{name: "this instance corrects Redis", redisAccount: accountMappingMaster},
		{name: "another instance corrected Redis", redisAccount: accountMappingTarget},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			auth, ctx := newAccountMappingAuthState(t, accountMappingFormatted)
			seedAccountMapping(t, auth, accountMappingMaster)

			if got := resolvedAccount(t, auth); got != accountMappingMaster {
				t.Fatalf("seeded account resolution = %q, want %q", got, accountMappingMaster)
			}

			seedAccountMapping(t, auth, testCase.redisAccount)
			updateAuthentication(ctx, auth, newAccountMappingResult(true, accountMappingTarget), nil)

			if got := resolvedAccount(t, auth); got != accountMappingTarget {
				t.Fatalf("account resolution after the sync = %q, want %q", got, accountMappingTarget)
			}
		})
	}
}

// newAccountMappingAuthState returns a password request on miniredis with master users and the local account cache
// enabled.
func newAccountMappingAuthState(t *testing.T, username string) (*AuthState, *gin.Context) {
	t.Helper()

	cfg := newCurrentBehaviorConfig(t)
	cfg.Server.MasterUser = config.MasterUser{Enabled: true, UserFormat: config.DefaultMasterUserFormat}
	cfg.Server.Redis.AccountLocalCache = config.AccountLocalCache{Enabled: true}

	auth, ctx, _ := newCurrentBehaviorAuthState(t, cfg)

	storage := miniredis.RunT(t)
	db := redis.NewClient(&redis.Options{Addr: storage.Addr()})

	t.Cleanup(func() { _ = db.Close() })

	auth.deps.Redis = rediscli.NewTestClient(db)
	auth.deps.AccountCache = accountcache.NewManager(cfg)
	auth.Request.Username = username

	return auth, ctx
}

// newAccountMappingResult returns a found backend record whose account attribute names account.
func newAccountMappingResult(authenticated bool, account string) *PassDBResult {
	result := GetPassDBResultFromPool()
	result.Authenticated = authenticated
	result.UserFound = true
	result.Backend = definitions.BackendTest
	result.AccountField = "uid"
	result.Attributes = bktype.AttributeMapping{"uid": {account}}

	return result
}

// seedAccountMapping stores the user-to-account mapping of the request in Redis.
func seedAccountMapping(t *testing.T, a *AuthState, account string) {
	t.Helper()

	if err := backend.SetUserAccountMapping(t.Context(), a.Cfg(), a.deps.Redis, a.Request.Username,
		a.Request.Protocol.Get(), a.accountMappingScope(), account); err != nil {
		t.Fatalf("seed account mapping: %v", err)
	}
}

// storedAccountMapping reads the user-to-account mapping of the request from Redis.
func storedAccountMapping(t *testing.T, a *AuthState) string {
	t.Helper()

	account, err := backend.LookupUserAccountFromRedis(t.Context(), a.Cfg(), a.deps.Redis, a.Request.Username,
		a.Request.Protocol.Get(), a.accountMappingScope())
	if err != nil {
		t.Fatalf("read account mapping: %v", err)
	}

	return account
}

// resolvedAccount resolves the account of the request the way the authentication pipeline does, local cache first.
func resolvedAccount(t *testing.T, a *AuthState) string {
	t.Helper()

	account, err := a.updateUserAccountInRedis()
	if err != nil {
		t.Fatalf("resolve account: %v", err)
	}

	return account
}
