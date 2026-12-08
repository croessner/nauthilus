// Copyright (C) 2024 Christian Rößner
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
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/bruteforce/tolerate"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/localcache"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/lualib/cacheflush"
	"github.com/croessner/nauthilus/v4/server/model/admin"
	bf "github.com/croessner/nauthilus/v4/server/model/bruteforce"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/util"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redismock/v9"
)

type fixedUserCacheFlushScriptRunner struct {
	result *cacheflush.Result
	err    error
}

// Run returns one deterministic Lua cache-flush outcome.
func (r fixedUserCacheFlushScriptRunner) Run(context.Context, string, string) (*cacheflush.Result, error) {
	return r.result, r.err
}

// test helpers
func setupMinimalTestConfig(t *testing.T) {
	setupTestConfigWithBackends(t, definitions.BackendCacheName)
}

func setupTestConfigWithBackends(t *testing.T, backendNames ...string) {
	t.Helper()

	env := config.NewTestEnvironmentConfig()
	config.SetTestEnvironmentConfig(env)
	SetDefaultEnvironment(env)
	util.SetDefaultEnvironment(env)

	cfg := &config.FileSettings{
		Server: &config.ServerSection{
			Redis: config.Redis{
				Prefix:      "t:",
				NegCacheTTL: time.Hour,
			},
		},
	}

	cfg.Server.Backends = make([]*config.Backend, 0, len(backendNames))
	for _, backendName := range backendNames {
		var be config.Backend
		if err := be.Set(backendName); err != nil {
			t.Fatalf("failed to configure backend %q: %v", backendName, err)
		}

		cfg.Server.Backends = append(cfg.Server.Backends, &be)
	}

	config.SetTestFile(cfg)

	log.SetupLogging(definitions.LogLevelNone, false, false, false, "test")
}

func configureBruteForceFlushTestConfig(t *testing.T, protocols []string, rules ...config.BruteForceRule) {
	t.Helper()

	cfg, ok := config.GetFile().(*config.FileSettings)
	if !ok {
		t.Fatalf("unexpected config type %T", config.GetFile())
	}

	cfg.BruteForce = &config.BruteForceSection{Buckets: rules}

	if len(protocols) == 0 {
		cfg.LDAP = nil

		return
	}

	cfg.LDAP = &config.LDAPSection{
		Search: []config.LDAPSearchProtocol{
			{Protocols: protocols},
		},
	}
}

func setupRestAdminDepsWithMock(t *testing.T) (restAdminDeps, redismock.ClientMock) {
	t.Helper()

	db, mock := redismock.NewClientMock()

	return restAdminDeps{
		Cfg:    config.GetFile(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Redis:  rediscli.NewTestClient(db),
	}, mock
}

func newTestGinContext() *gin.Context {
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/api/v1/bruteforce/flush", nil)

	return ctx
}

func setupEngineWithMock(t *testing.T, tokenFlusher ...TokenFlusher) (*gin.Engine, redismock.ClientMock) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	// redismock
	db, mock := redismock.NewClientMock()
	redisClient := rediscli.NewTestClient(db)

	cfg := config.GetFile()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	deps := HTTPDeps{
		Cfg:          cfg,
		Logger:       logger,
		Redis:        redisClient,
		AccountCache: nil,
	}
	// router
	composer := NewDefaultRouterComposer(deps)
	r := composer.ComposeEngine()

	NewDefaultBootstrap(deps).InitGinLogging()

	// Minimal route setup to avoid import cycle with handler/backchannel
	group := r.Group("/api/v1")

	// Brute-force endpoints
	group.DELETE("/"+definitions.CatBruteForce+"/"+definitions.ServFlush, NewBruteForceFlushHandler(cfg, logger, redisClient))
	group.DELETE("/"+definitions.CatBruteForce+"/"+definitions.ServFlush+"/async", NewBruteForceFlushAsyncHandler(cfg, logger, redisClient))

	// Cache endpoints
	group.DELETE("/"+definitions.CatCache+"/"+definitions.ServFlush, NewUserFlushHandler(cfg, logger, redisClient, tokenFlusher...))
	group.DELETE("/"+definitions.CatCache+"/"+definitions.ServFlush+"/async", NewUserFlushAsyncHandler(cfg, logger, redisClient, tokenFlusher...))

	// Async job status
	ag := group.Group("/async")
	ag.GET("/jobs/:jobId", NewAsyncJobStatusHandler(cfg, logger, redisClient))

	return r, mock
}

type recordingTokenFlusher struct {
	users []string
}

// FlushAccountTokens records each account the admin flush asks to revoke.
func (f *recordingTokenFlusher) FlushAccountTokens(_ context.Context, account string) error {
	f.users = append(f.users, account)

	return nil
}

// --- Sync endpoint tests ---

func TestBruteForceFlushSync_OK(t *testing.T) {
	setupMinimalTestConfig(t)
	r, mock := setupEngineWithMock(t)
	mock.MatchExpectationsInOrder(false)

	// Expect bulk unlink of tolerate keys for the given IP (phase 4)
	base := tolerate.RedisKey(config.GetFile().GetServer().GetRedis().GetPrefix(), "1.2.3.4")

	// The implementation issues UNLINK in a pipeline; redismock matches commands irrespective of pipeline grouping
	mock.ExpectUnlink(base + ":P").SetVal(1)
	mock.ExpectUnlink(base + ":N").SetVal(1)
	mock.ExpectUnlink(bruteforce.AffinityNetworkBudgetRedisKey(config.GetFile().GetServer().GetRedis().GetPrefix(), "1.2.3.0/24")).SetVal(0)
	mock.ExpectUnlink(bruteforce.AffinityBudgetHoldersRedisKey(bruteforce.AffinityNetworkBudgetRedisKey(config.GetFile().GetServer().GetRedis().GetPrefix(), "1.2.3.0/24"))).SetVal(0)

	w := httptest.NewRecorder()
	body := bytes.NewBufferString(`{"ip_address":"1.2.3.4","rule_name":"*"}`)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/"+definitions.CatBruteForce+"/"+definitions.ServFlush, body)
	req.Header.Set("Content-Type", "application/json")

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d, body=%s", w.Code, w.Body.String())
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

func TestProcessBruteForceRules_WildcardSkipsBanRead(t *testing.T) {
	setupMinimalTestConfig(t)
	configureBruteForceFlushTestConfig(t, nil, config.BruteForceRule{
		Name:           "rule-a",
		Period:         time.Hour,
		CIDR:           32,
		IPv4:           true,
		FailedRequests: 5,
	})

	deps, mock := setupRestAdminDepsWithMock(t)
	mock.MatchExpectationsInOrder(false)

	ctx := newTestGinContext()
	rules := config.GetFile().GetBruteForceRules()
	bm := createBucketManager(ctx.Request.Context(), deps, "guid-1", "1.2.3.4", "", "", "")

	mock.MatchExpectationsInOrder(false)

	banKey, network, err := bm.GetBruteForceBanRedisKey(&rules[0])
	if err != nil {
		t.Fatalf("unexpected ban key error: %v", err)
	}

	bucketKeys := bm.GetBucketKeys(&rules[0])
	prefix := config.GetFile().GetServer().GetRedis().GetPrefix()
	tolerationBase := tolerate.RedisKey(prefix, "1.2.3.4")
	shardKey := rediscli.GetBruteForceBanIndexShardKey(prefix, rediscli.GetBanIndexShard(network))

	mock.ExpectDel(banKey).SetVal(1)
	mock.ExpectZRem(shardKey, network).SetVal(1)
	mock.ExpectUnlink(bucketKeys[0]).SetVal(1)
	mock.ExpectUnlink(bucketKeys[1]).SetVal(1)
	mock.ExpectUnlink(bm.GetBucketSealKey(&rules[0])).SetVal(0)
	mock.ExpectUnlink(tolerationBase + ":P").SetVal(1)
	mock.ExpectUnlink(tolerationBase + ":N").SetVal(1)
	mock.ExpectUnlink(bruteforce.VerificationLeaseRedisKey(prefix, network)).SetVal(0)
	mock.ExpectUnlink(bruteforce.AffinityNetworkBudgetRedisKey(prefix, "1.2.3.0/24")).SetVal(0)
	mock.ExpectUnlink(bruteforce.AffinityBudgetHoldersRedisKey(bruteforce.AffinityNetworkBudgetRedisKey(prefix, "1.2.3.0/24"))).SetVal(0)

	hadError, removed, err := processBruteForceRules(ctx, deps, &bf.FlushRuleCmd{
		IPAddress: "1.2.3.4",
		RuleName:  "*",
	}, "guid-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if hadError {
		t.Fatal("expected no error flag")
	}

	if len(removed) != 5 {
		t.Fatalf("expected 5 removed keys, got %d: %v", len(removed), removed)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

func TestProcessBruteForceRules_DeduplicatesDerivedTargets(t *testing.T) {
	setupMinimalTestConfig(t)
	configureBruteForceFlushTestConfig(t, []string{"imap", "smtp"}, config.BruteForceRule{
		Name:           "rule-a",
		Period:         time.Hour,
		CIDR:           32,
		IPv4:           true,
		FailedRequests: 5,
	})

	deps, mock := setupRestAdminDepsWithMock(t)
	ctx := newTestGinContext()
	rules := config.GetFile().GetBruteForceRules()
	bm := createBucketManager(ctx.Request.Context(), deps, "guid-2", "1.2.3.4", "", "", "")

	mock.MatchExpectationsInOrder(false)

	banKey, network, err := bm.GetBruteForceBanRedisKey(&rules[0])
	if err != nil {
		t.Fatalf("unexpected ban key error: %v", err)
	}

	bucketKeys := bm.GetBucketKeys(&rules[0])
	prefix := config.GetFile().GetServer().GetRedis().GetPrefix()
	tolerationBase := tolerate.RedisKey(prefix, "1.2.3.4")
	shardKey := rediscli.GetBruteForceBanIndexShardKey(prefix, rediscli.GetBanIndexShard(network))

	mock.ExpectDel(banKey).SetVal(1)
	mock.ExpectZRem(shardKey, network).SetVal(1)
	mock.ExpectUnlink(bucketKeys[0]).SetVal(1)
	mock.ExpectUnlink(bucketKeys[1]).SetVal(1)
	mock.ExpectUnlink(bm.GetBucketSealKey(&rules[0])).SetVal(0)
	mock.ExpectUnlink(tolerationBase + ":P").SetVal(1)
	mock.ExpectUnlink(tolerationBase + ":N").SetVal(1)
	mock.ExpectUnlink(bruteforce.VerificationLeaseRedisKey(prefix, network)).SetVal(0)
	mock.ExpectUnlink(bruteforce.AffinityNetworkBudgetRedisKey(prefix, "1.2.3.0/24")).SetVal(0)
	mock.ExpectUnlink(bruteforce.AffinityBudgetHoldersRedisKey(bruteforce.AffinityNetworkBudgetRedisKey(prefix, "1.2.3.0/24"))).SetVal(0)

	hadError, removed, err := processBruteForceRules(ctx, deps, &bf.FlushRuleCmd{
		IPAddress: "1.2.3.4",
		RuleName:  "*",
	}, "guid-2")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if hadError {
		t.Fatal("expected no error flag")
	}

	if len(removed) != 5 {
		t.Fatalf("expected deduplicated 5 removed keys, got %d: %v", len(removed), removed)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

func TestCacheFlushSync_Minimal_OK(t *testing.T) {
	setupMinimalTestConfig(t)
	r, mock := setupEngineWithMock(t)

	user := "acc1"
	prefix := config.GetFile().GetServer().GetRedis().GetPrefix()
	expectIdentityCacheFence(mock, prefix)
	shardKey := rediscli.GetUserHashKey(prefix, user)

	// Read user account mappings
	expectAccountMappingScan(mock, shardKey, user)

	// getIPsFromPWHistSet may not be called in minimal path; do not assert SMEMBERS strictly
	pwHistSet := bruteforce.GetPWHistIPsRedisKey(user, config.GetFile())

	// processUserCmd: UNLINK PW_HIST_IPS set, SREM affected accounts
	mock.ExpectUnlink(pwHistSet).SetVal(1)
	mock.ExpectSRem(prefix+definitions.RedisAffectedAccountsKey, user).SetVal(1)
	mock.ExpectZRem(affectedAccountsRetentionTestKey(prefix), user).SetVal(1)
	mock.ExpectZRem(rediscli.GetAffectedAccountsIndexKey(prefix), user).SetVal(1)

	// removeUserFromCache pipeline: HDEL USER hash field and UNLINK default positive cache key
	defaultPos := prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + user
	mock.ExpectHDel(shardKey, user).SetVal(1)
	mock.ExpectUnlink(defaultPos).SetVal(1)

	w := httptest.NewRecorder()
	body := bytes.NewBufferString(`{"user":"` + user + `"}`)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/"+definitions.CatCache+"/"+definitions.ServFlush, body)
	req.Header.Set("Content-Type", "application/json")

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d, body=%s", w.Code, w.Body.String())
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

func TestCacheFlushSync_RemoteOnlyBackendFlushesLocalState(t *testing.T) {
	setupTestConfigWithBackends(t, definitions.BackendRemoteName)

	flusher := &recordingTokenFlusher{}
	r, mock := setupEngineWithMock(t, flusher)

	user := "edge-user"
	prefix := config.GetFile().GetServer().GetRedis().GetPrefix()
	expectIdentityCacheFence(mock, prefix)
	shardKey := rediscli.GetUserHashKey(prefix, user)

	expectAccountMappingScan(mock, shardKey, user)

	pwHistSet := bruteforce.GetPWHistIPsRedisKey(user, config.GetFile())
	mock.ExpectUnlink(pwHistSet).SetVal(1)
	mock.ExpectSRem(prefix+definitions.RedisAffectedAccountsKey, user).SetVal(1)
	mock.ExpectZRem(affectedAccountsRetentionTestKey(prefix), user).SetVal(1)
	mock.ExpectZRem(rediscli.GetAffectedAccountsIndexKey(prefix), user).SetVal(1)

	defaultPos := prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + user
	mock.ExpectHDel(shardKey, user).SetVal(1)
	mock.ExpectUnlink(defaultPos).SetVal(1)

	w := httptest.NewRecorder()
	body := bytes.NewBufferString(`{"user":"` + user + `"}`)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/"+definitions.CatCache+"/"+definitions.ServFlush, body)
	req.Header.Set("Content-Type", "application/json")

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d, body=%s", w.Code, w.Body.String())
	}

	if len(flusher.users) != 1 || flusher.users[0] != user {
		t.Fatalf("expected token flusher to purge %q, got %v", user, flusher.users)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

func TestCacheFlushSync_WithMapping_OK(t *testing.T) {
	setupMinimalTestConfig(t)
	r, mock := setupEngineWithMock(t)

	user := "acc1"
	mappedAccount := "mapped-account"
	prefix := config.GetFile().GetServer().GetRedis().GetPrefix()
	expectIdentityCacheFence(mock, prefix)
	shardKey := rediscli.GetUserHashKey(prefix, user)
	mappingField := accountcache.GetAccountMappingField(user, "imap", "")

	expectAccountMappingScan(mock, shardKey, user, mappingField, mappedAccount)

	// processUserCmd: UNLINK PW_HIST_IPS sets, SREM affected accounts
	userHistSet := bruteforce.GetPWHistIPsRedisKey(user, config.GetFile())
	mappedHistSet := bruteforce.GetPWHistIPsRedisKey(mappedAccount, config.GetFile())

	mock.ExpectUnlink(userHistSet).SetVal(1)
	mock.ExpectUnlink(mappedHistSet).SetVal(1)

	affectedKey := prefix + definitions.RedisAffectedAccountsKey
	mock.ExpectSRem(affectedKey, user, mappedAccount).SetVal(2)
	mock.ExpectZRem(affectedAccountsRetentionTestKey(prefix), user, mappedAccount).SetVal(2)
	mock.ExpectZRem(rediscli.GetAffectedAccountsIndexKey(prefix), user, mappedAccount).SetVal(2)

	// removeUserFromCache pipeline: HDEL USER hash fields and UNLINK default positive cache keys
	defaultPosUser := prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + user
	defaultPosMapped := prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + mappedAccount

	mock.ExpectHDel(shardKey, user, mappingField).SetVal(2)
	mock.ExpectUnlink(defaultPosUser).SetVal(1)
	mock.ExpectUnlink(defaultPosMapped).SetVal(1)

	w := httptest.NewRecorder()
	body := bytes.NewBufferString(`{"user":"` + user + `"}`)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/"+definitions.CatCache+"/"+definitions.ServFlush, body)
	req.Header.Set("Content-Type", "application/json")

	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d, body=%s", w.Code, w.Body.String())
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

func TestProcessUserCmdInvalidatesLocalAuthCachesUsernameOnly(t *testing.T) {
	setupMinimalTestConfig(t)
	deps, mock := setupRestAdminDepsWithMock(t)
	mock.MatchExpectationsInOrder(false)

	recorder := &recordingAuthCacheInvalidator{}
	deps.AuthCacheInvalidator = recorder
	ctx := newTestGinContext()
	user := "flush-user-only"
	prefix := config.GetFile().GetServer().GetRedis().GetPrefix()
	expectIdentityCacheFence(mock, prefix)
	shardKey := rediscli.GetUserHashKey(prefix, user)

	expectAccountMappingScan(mock, shardKey, user)
	mock.ExpectUnlink(bruteforce.GetPWHistIPsRedisKey(user, config.GetFile())).SetVal(1)
	mock.ExpectSRem(prefix+definitions.RedisAffectedAccountsKey, user).SetVal(1)
	mock.ExpectZRem(affectedAccountsRetentionTestKey(prefix), user).SetVal(1)
	mock.ExpectZRem(rediscli.GetAffectedAccountsIndexKey(prefix), user).SetVal(1)
	mock.ExpectHDel(shardKey, user).SetVal(1)
	mock.ExpectUnlink(prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + user).SetVal(1)

	removedKeys, _ := processUserCmd(ctx, deps, &admin.FlushUserCmd{User: user}, "flush-username-guid")
	assertRecordedLocalInvalidation(t, recorder, []string{user})
	assertNoLocalBackendAuthenticationKeyLeak(t, removedKeys, prefix)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

func TestProcessUserCmdInvalidatesLocalAuthCachesForRedisAlias(t *testing.T) {
	setupMinimalTestConfig(t)
	deps, mock := setupRestAdminDepsWithMock(t)
	mock.MatchExpectationsInOrder(false)

	recorder := &recordingAuthCacheInvalidator{}
	deps.AuthCacheInvalidator = recorder
	ctx := newTestGinContext()
	user := "flush-user"
	alias := "flush-alias"
	prefix := config.GetFile().GetServer().GetRedis().GetPrefix()
	expectIdentityCacheFence(mock, prefix)
	shardKey := rediscli.GetUserHashKey(prefix, user)
	mappingField := accountcache.GetAccountMappingField(user, "imap", "")

	expectAccountMappingScan(mock, shardKey, user, mappingField, alias)
	mock.ExpectUnlink(bruteforce.GetPWHistIPsRedisKey(user, config.GetFile())).SetVal(1)
	mock.ExpectUnlink(bruteforce.GetPWHistIPsRedisKey(alias, config.GetFile())).SetVal(1)
	mock.ExpectSRem(prefix+definitions.RedisAffectedAccountsKey, alias, user).SetVal(2)
	mock.ExpectZRem(affectedAccountsRetentionTestKey(prefix), alias, user).SetVal(2)
	mock.ExpectZRem(rediscli.GetAffectedAccountsIndexKey(prefix), alias, user).SetVal(2)
	mock.ExpectHDel(shardKey, user, mappingField).SetVal(2)
	mock.ExpectUnlink(prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + user).SetVal(1)
	mock.ExpectUnlink(prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + alias).SetVal(1)

	removedKeys, _ := processUserCmd(ctx, deps, &admin.FlushUserCmd{User: user}, "flush-guid")
	assertRecordedLocalInvalidation(t, recorder, []string{alias, user})
	assertNoLocalBackendAuthenticationKeyLeak(t, removedKeys, prefix)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

func TestProcessUserCmdInvalidatesLocalAuthCachesForLuaAlias(t *testing.T) {
	setupMinimalTestConfig(t)
	deps, mock := setupRestAdminDepsWithMock(t)
	mock.MatchExpectationsInOrder(false)

	recorder := &recordingAuthCacheInvalidator{}
	deps.AuthCacheInvalidator = recorder
	user := "flush-lua-user"
	alias := "flush-lua-alias"
	deps.CacheFlushRunner = fixedUserCacheFlushScriptRunner{result: &cacheflush.Result{AccountName: alias}}
	ctx := newTestGinContext()
	prefix := config.GetFile().GetServer().GetRedis().GetPrefix()
	expectIdentityCacheFence(mock, prefix)
	shardKey := rediscli.GetUserHashKey(prefix, user)
	mappingField := accountcache.GetAccountMappingField(user, "imap", "")

	// The Lua account replaces the mapped account, but the login name's own mapping fields are still flushed.
	expectAccountMappingScan(mock, shardKey, user, mappingField, "stale-account")
	mock.ExpectUnlink(bruteforce.GetPWHistIPsRedisKey(alias, config.GetFile())).SetVal(1)
	mock.ExpectUnlink(bruteforce.GetPWHistIPsRedisKey(user, config.GetFile())).SetVal(1)
	mock.ExpectSRem(prefix+definitions.RedisAffectedAccountsKey, alias, user).SetVal(2)
	mock.ExpectZRem(affectedAccountsRetentionTestKey(prefix), alias, user).SetVal(2)
	mock.ExpectZRem(rediscli.GetAffectedAccountsIndexKey(prefix), alias, user).SetVal(2)
	mock.ExpectHDel(shardKey, user, mappingField).SetVal(2)
	mock.ExpectUnlink(prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + alias).SetVal(1)
	mock.ExpectUnlink(prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + user).SetVal(1)

	removedKeys, _ := processUserCmd(ctx, deps, &admin.FlushUserCmd{User: user}, "flush-lua-guid")
	assertRecordedLocalInvalidation(t, recorder, []string{alias, user})
	assertNoLocalBackendAuthenticationKeyLeak(t, removedKeys, prefix)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

// assertRecordedLocalInvalidation verifies one exact sorted invalidation scope.
func assertRecordedLocalInvalidation(t *testing.T, recorder *recordingAuthCacheInvalidator, identities []string) {
	t.Helper()

	if recorder.calls != 1 {
		t.Fatalf("invalidation calls = %d, want 1", recorder.calls)
	}

	if !slices.Equal(recorder.identities, identities) {
		t.Fatalf("invalidated identities = %v, want %v", recorder.identities, identities)
	}
}

// assertNoLocalBackendAuthenticationKeyLeak verifies that REST results stay Redis-only.
func assertNoLocalBackendAuthenticationKeyLeak(t *testing.T, removedKeys []string, redisPrefix string) {
	t.Helper()

	for _, removedKey := range removedKeys {
		if !strings.HasPrefix(removedKey, redisPrefix) || strings.Contains(removedKey, "credential") {
			t.Fatalf("REST result exposed local decision material: %q", removedKey)
		}
	}
}

// --- Async job status + executor tests ---

func TestAsyncJobStateTransitions(t *testing.T) {
	t.Run("QueuedToInProgress", func(t *testing.T) {
		next, err := nextAsyncJobState(asyncJobStateQueued, asyncJobEventStart)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}

		if next != asyncJobStateInProgress {
			t.Fatalf("expected %s, got %s", asyncJobStateInProgress, next)
		}
	})

	t.Run("InProgressToDone", func(t *testing.T) {
		next, err := nextAsyncJobState(asyncJobStateInProgress, asyncJobEventSucceed)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}

		if next != asyncJobStateDone {
			t.Fatalf("expected %s, got %s", asyncJobStateDone, next)
		}
	})

	t.Run("InProgressToError", func(t *testing.T) {
		next, err := nextAsyncJobState(asyncJobStateInProgress, asyncJobEventFail)
		if err != nil {
			t.Fatalf("expected no error, got %v", err)
		}

		if next != asyncJobStateError {
			t.Fatalf("expected %s, got %s", asyncJobStateError, next)
		}
	})

	t.Run("RejectInvalidTransitionFromQueued", func(t *testing.T) {
		_, err := nextAsyncJobState(asyncJobStateQueued, asyncJobEventSucceed)
		if err == nil {
			t.Fatal("expected transition error, got nil")
		}
	})

	t.Run("RejectTerminalTransitions", func(t *testing.T) {
		_, err := nextAsyncJobState(asyncJobStateDone, asyncJobEventFail)
		if err == nil {
			t.Fatal("expected transition error, got nil")
		}
	})
}

func TestAsyncJobStatus_OK(t *testing.T) {
	setupMinimalTestConfig(t)
	r, mock := setupEngineWithMock(t)

	jobID := "job-123"
	key := config.GetFile().GetServer().GetRedis().GetPrefix() + "async:job:" + jobID
	mock.ExpectHGetAll(key).SetVal(map[string]string{
		"status":      jobStatusDone,
		"type":        "TEST",
		"createdAt":   time.Now().UTC().Format(time.RFC3339Nano),
		"startedAt":   time.Now().UTC().Format(time.RFC3339Nano),
		"finishedAt":  time.Now().UTC().Format(time.RFC3339Nano),
		"resultCount": "3",
		"error":       "",
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/async/jobs/"+jobID, nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d, body=%s", w.Code, w.Body.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json: %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

func TestApplyAsyncJobTransition_NotFound(t *testing.T) {
	setupMinimalTestConfig(t)

	db, mock := redismock.NewClientMock()

	jobID := "missing-job"
	key := config.GetFile().GetServer().GetRedis().GetPrefix() + "async:job:" + jobID
	mock.ExpectWatch(key)
	mock.ExpectHGet(key, "status").RedisNil()

	deps := asyncJobDeps{
		Cfg:    config.GetFile(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Redis:  rediscli.NewTestClient(db),
	}

	_, err := applyAsyncJobTransition(context.Background(), deps, jobID, asyncJobEventStart, map[string]any{
		"startedAt": time.Unix(0, 0).UTC().Format(time.RFC3339Nano),
	})
	if !stderrors.Is(err, errAsyncJobNotFound) {
		t.Fatalf("expected errAsyncJobNotFound, got %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

// --- Async enqueue tests ---

func TestCacheFlushAsync_Enqueue_OK(t *testing.T) {
	setupMinimalTestConfig(t)
	r, mock := setupEngineWithMock(t)

	// Stub job id and time and async runner
	prevGen := genJobID
	prevNow := nowFunc
	prevStarter := asyncStarterWithDeps
	genJobID = func() string { return "job-fixed" }
	nowFunc = func() time.Time { return time.Unix(0, 0).UTC() }
	asyncStarterWithDeps = func(_ asyncJobDeps, _ string, _ string, _ func(ctx context.Context) (int, []string, error)) {
		/* no-op in test */
	}

	defer func() { genJobID = prevGen; nowFunc = prevNow; asyncStarterWithDeps = prevStarter }()

	key := config.GetFile().GetServer().GetRedis().GetPrefix() + "async:job:" + "job-fixed"

	// Expect HSET with ordered args matching createAsyncJob
	mock.ExpectHSet(key,
		"status", jobStatusQueued,
		"type", "CACHE_FLUSH",
		"createdAt", time.Unix(0, 0).UTC().Format(time.RFC3339Nano),
		"resultCount", 0,
	).SetVal(4)
	mock.ExpectExpire(key, config.GetFile().GetServer().GetRedis().NegCacheTTL).SetVal(true)

	w := httptest.NewRecorder()
	body := bytes.NewBufferString(`{"user":"acc1"}`)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/"+definitions.CatCache+"/"+definitions.ServFlush+"/async", body)
	req.Header.Set("Content-Type", "application/json")

	r.ServeHTTP(w, req)

	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d, body=%s", w.Code, w.Body.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json: %v", err)
	}

	// Handle possible json tag casing differences (Result vs result)
	var res map[string]any
	if v, ok := payload["Result"]; ok {
		res, _ = v.(map[string]any)
	} else if v, ok := payload["result"]; ok {
		res, _ = v.(map[string]any)
	}

	if res == nil {
		t.Fatalf("missing result field in response: %v", payload)
	}

	if res["jobId"].(string) != "job-fixed" {
		t.Fatalf("unexpected jobId: %v", res["jobId"])
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

type asyncAliasCacheFixture struct {
	backendAuthentications   *PositiveBackendAuthenticationCache
	userAuth                 *localcache.UserAuthCache
	backendAuthenticationKey BackendAuthenticationCacheKey
}

// seedAsyncAliasCaches creates entries for one alias in both positive caches.
func seedAsyncAliasCaches(t *testing.T, user, alias string) *asyncAliasCacheFixture {
	t.Helper()

	backendAuthentications := NewPositiveBackendAuthenticationCache(time.Now)
	userAuth := localcache.NewUserAuthCache()
	cfg := config.GetFile().(*config.FileSettings)
	auth, authCtx := newRequestOwnedContractAuth(t, cfg, user, "credential", "async-alias")
	result := newSemanticPassDBResult(authCtx, auth)

	defer PutPassDBResultToPool(result)

	backendAuthenticationKey := mustBuildBackendAuthenticationCacheKey(t, auth)

	if !backendAuthentications.StoreForRequest(authCtx, auth, result, time.Minute, user, alias) {
		userAuth.Close()
		t.Fatal("decision seed failed")
	}

	userAuth.Set(alias, true)

	return &asyncAliasCacheFixture{backendAuthentications: backendAuthentications, userAuth: userAuth, backendAuthenticationKey: backendAuthenticationKey}
}

// captureAsyncCacheFlush installs deterministic async seams and returns the captured work.
func captureAsyncCacheFlush(t *testing.T) *func(context.Context) (int, []string, error) {
	t.Helper()

	previousID := genJobID
	previousNow := nowFunc
	previousStarter := asyncStarterWithDeps
	execute := new(func(context.Context) (int, []string, error))

	genJobID = func() string { return "job-cache-invalidation" }
	nowFunc = func() time.Time { return time.Unix(0, 0).UTC() }
	asyncStarterWithDeps = func(_ asyncJobDeps, _ string, _ string, run func(context.Context) (int, []string, error)) {
		*execute = run
	}

	t.Cleanup(func() {
		genJobID = previousID
		nowFunc = previousNow
		asyncStarterWithDeps = previousStarter
	})

	return execute
}

// invokeAsyncUserFlush executes the REST handler with one username-only request.
func invokeAsyncUserFlush(deps restAdminDeps, user string) {
	recorderHTTP := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorderHTTP)
	ctx.Request = httptest.NewRequest(http.MethodDelete, "/api/v1/cache/flush/async", bytes.NewBufferString(`{"user":"`+user+`"}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	ctx.Set(definitions.CtxGUIDKey, "async-flush-guid")
	deps.HandleUserFlushAsync(ctx)
}

func TestCacheFlushAsyncExecutedInvalidatesAliasInBothLocalAuthCaches(t *testing.T) {
	setupMinimalTestConfig(t)
	deps, mock := setupRestAdminDepsWithMock(t)
	mock.MatchExpectationsInOrder(false)

	user := "async-flush-user"
	alias := "async-flush-alias"
	prefix := config.GetFile().GetServer().GetRedis().GetPrefix()
	expectIdentityCacheFence(mock, prefix)

	fixture := seedAsyncAliasCaches(t, user, alias)
	defer fixture.userAuth.Close()

	deps.AuthCacheInvalidator = NewCompositeAuthCacheInvalidator(fixture.backendAuthentications, fixture.userAuth)
	execute := captureAsyncCacheFlush(t)

	expectExecutedAsyncAliasUserFlush(mock, prefix+"async:job:job-cache-invalidation", rediscli.GetUserHashKey(prefix, user), prefix, user, alias)
	invokeAsyncUserFlush(deps, user)

	if *execute == nil {
		t.Fatal("async callback was not captured")
	}

	_, removedKeys, err := (*execute)(context.Background())
	if err != nil {
		t.Fatalf("execute async callback: %v", err)
	}

	if _, found := fixture.backendAuthentications.load(fixture.backendAuthenticationKey); found {
		t.Fatal("async alias flush left the backend authentication cache entry")
	}

	if _, found := fixture.userAuth.Get(alias); found {
		t.Fatal("async alias flush left the UserAuth entry")
	}

	assertNoLocalBackendAuthenticationKeyLeak(t, removedKeys, prefix)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet redis expectations: %v", err)
	}
}

// expectExecutedAsyncAliasUserFlush declares the async alias-flush Redis contract.
func expectExecutedAsyncAliasUserFlush(mock redismock.ClientMock, jobKey, shardKey, prefix, user, alias string) {
	mappingField := accountcache.GetAccountMappingField(user, "imap", "")

	expectQueuedUserFlushJob(mock, jobKey)
	expectAccountMappingScan(mock, shardKey, user, mappingField, alias)
	mock.ExpectUnlink(bruteforce.GetPWHistIPsRedisKey(alias, config.GetFile())).SetVal(1)
	mock.ExpectUnlink(bruteforce.GetPWHistIPsRedisKey(user, config.GetFile())).SetVal(1)
	mock.ExpectSRem(prefix+definitions.RedisAffectedAccountsKey, alias, user).SetVal(2)
	mock.ExpectZRem(affectedAccountsRetentionTestKey(prefix), alias, user).SetVal(2)
	mock.ExpectZRem(rediscli.GetAffectedAccountsIndexKey(prefix), alias, user).SetVal(2)
	mock.ExpectHDel(shardKey, user, mappingField).SetVal(2)
	mock.ExpectUnlink(prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + alias).SetVal(1)
	mock.ExpectUnlink(prefix + definitions.RedisUserPositiveCachePrefix + "__default__:" + user).SetVal(1)
}

// removed brittle direct startAsync test; covered via HTTP status test above

// expectIdentityCacheFence requires every user flush to invalidate enabled peers' identity snapshots.
func expectIdentityCacheFence(mock redismock.ClientMock, prefix string) {
	mock.Regexp().ExpectSet(prefix+"UCI:epoch", ".+", 0).SetVal("OK")
}

// expectQueuedUserFlushJob shares the persistent job contract across asynchronous flush tests.
func expectQueuedUserFlushJob(mock redismock.ClientMock, jobKey string) {
	mock.ExpectHSet(jobKey,
		"status", jobStatusQueued,
		"type", "CACHE_FLUSH",
		"createdAt", time.Unix(0, 0).UTC().Format(time.RFC3339Nano),
		"resultCount", 0,
	).SetVal(4)
	mock.ExpectExpire(jobKey, config.GetFile().GetServer().GetRedis().NegCacheTTL).SetVal(true)
}

// affectedAccountsRetentionTestKey returns the retention ZSET key the flush pipeline cleans up.
// The test prefixes never contain braces, so building the key cannot fail.
func affectedAccountsRetentionTestKey(prefix string) string {
	key, err := rediscli.GetAffectedAccountsRetentionKey(prefix)
	if err != nil {
		panic(err)
	}

	return key
}
