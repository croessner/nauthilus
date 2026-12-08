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
	"crypto/rand"
	"encoding/hex"
	stderrors "errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/bruteforce/tolerate"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/ipscoper"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/lualib/cacheflush"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/model/admin"
	bf "github.com/croessner/nauthilus/v4/server/model/bruteforce"
	restdto "github.com/croessner/nauthilus/v4/server/model/rest"
	"github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/observability"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/svcctx"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/croessner/nauthilus/v4/server/util/contentneg"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

// listAccountsNegotiator selects the response media type for list-accounts
// answers. Entries are listed in server-preferred order: ties on quality and
// specificity fall back to the leftmost entry.
var listAccountsNegotiator = contentneg.New(
	"application/cbor",
	"application/json",
	"application/x-www-form-urlencoded",
	"text/plain",
)

// TokenFlusher abstracts the ability to flush all OIDC tokens issued for a backend account.
//
// The admin flush only knows account names, while tokens are keyed by the backend unique user ID, so the
// implementation resolves the account's subjects itself. It is implemented by idp.RedisTokenStorage and
// injected into restAdminDeps to avoid a cyclic import between core and idp.
type TokenFlusher interface {
	FlushAccountTokens(ctx context.Context, account string) error
}

type userCacheFlushScriptRunner interface {
	Run(ctx context.Context, username string, guid string) (*cacheflush.Result, error)
}

type configuredUserCacheFlushScriptRunner struct {
	cfg    config.File
	logger *slog.Logger
	redis  rediscli.Client
}

// Run executes the configured cache-flush callback with production dependencies.
func (r configuredUserCacheFlushScriptRunner) Run(ctx context.Context, username string, guid string) (*cacheflush.Result, error) {
	return cacheflush.RunCacheFlushScript(ctx, r.cfg, r.logger, r.redis, username, guid)
}

type restAdminDeps struct {
	Cfg                  config.File
	Logger               *slog.Logger
	Redis                rediscli.Client
	Channel              backend.Channel
	TokenFlusher         TokenFlusher
	AuthCacheInvalidator AuthCacheInvalidator
	CacheFlushRunner     userCacheFlushScriptRunner
	AccountMappings      accountMappingReader
	// BruteForceEvents receives ban release and counter reset events of flushes; nil disables them.
	BruteForceEvents bruteforce.EventEmitter
	// flushAudit is the operator reference of the flush request being served.
	flushAudit bruteForceFlushAudit
	// tenants restricts a flush or listing to the tenant the request named; the zero value covers every tenant.
	tenants accountcache.TenantSelection
}

const (
	bruteForceListDefaultLimit int64 = 100
	bruteForceListMaxLimit     int64 = 1000
	bruteForceListNoPageOffset int64 = 0
	bruteForceListNoPageLimit  int64 = 0
	bruteForceListOffsetParam        = "offset"
	// bruteForceAccountHistoryBatchSize bounds the password-history reads queued in one pipeline. Synthetic
	// measurements with 12,000 accounts showed diminishing returns above 256 while larger batches grow the
	// per-pipeline reply buffer and the server work done for one client at a time.
	bruteForceAccountHistoryBatchSize     = 256
	bruteForceAccountHistoryRoundTripKind = "pipeline_affected_account_history"
	bruteForceListLimitParam              = "limit"
	cacheFlushStatusNotFlushed            = "not flushed"
)

type bruteForceListPageQuery struct {
	limit   int64
	offset  int64
	enabled bool
}

type bruteForceBanIndexEntry struct {
	network  string
	bannedAt float64
}

// Enabled reports whether the caller requested a paged brute-force list.
func (query bruteForceListPageQuery) Enabled() bool {
	return query.enabled
}

// Stop returns the inclusive Redis range stop used to overfetch one item.
func (query bruteForceListPageQuery) Stop() int64 {
	if !query.Enabled() {
		return -1
	}

	return query.offset + query.limit
}

// PageInfo converts this query and has-more state into response metadata.
func (query bruteForceListPageQuery) PageInfo(hasMore bool) *bf.PageInfo {
	if !query.Enabled() {
		return nil
	}

	return &bf.PageInfo{
		Limit:      int(query.limit),
		Offset:     int(query.offset),
		NextOffset: int(query.offset + query.limit),
		HasMore:    hasMore,
	}
}

func (deps restAdminDeps) effectiveLogger() *slog.Logger {
	return deps.Logger
}

func (deps restAdminDeps) effectiveCfg() config.File {
	return deps.Cfg
}

func (deps restAdminDeps) effectiveRedis() rediscli.Client {
	return deps.Redis
}

// effectiveAuthCacheInvalidator returns the injected invalidator or the process-wide composite.
func (deps restAdminDeps) effectiveAuthCacheInvalidator() AuthCacheInvalidator {
	if deps.AuthCacheInvalidator != nil {
		return deps.AuthCacheInvalidator
	}

	return defaultAuthCacheInvalidator
}

// effectiveCacheFlushRunner returns the injected callback runner or the configured production adapter.
func (deps restAdminDeps) effectiveCacheFlushRunner() userCacheFlushScriptRunner {
	if deps.CacheFlushRunner != nil {
		return deps.CacheFlushRunner
	}

	return configuredUserCacheFlushScriptRunner{
		cfg:    deps.effectiveCfg(),
		logger: deps.effectiveLogger(),
		redis:  deps.effectiveRedis(),
	}
}

// NewBruteForceListHandler constructs a Gin handler for the BruteForce list endpoint
// using injected dependencies.
func NewBruteForceListHandler(cfg config.File, logger *slog.Logger, redisClient rediscli.Client) gin.HandlerFunc {
	deps := restAdminDeps{Cfg: cfg, Logger: logger, Redis: redisClient}

	return func(ctx *gin.Context) {
		if err := deps.validate(); err != nil {
			ctx.AbortWithStatus(http.StatusInternalServerError)

			return
		}

		handleBruteForceList(ctx, deps)
	}
}

// parseBruteForceListPageQuery parses optional paging controls shared by GET and POST list requests.
func parseBruteForceListPageQuery(ctx *gin.Context) (bruteForceListPageQuery, error) {
	hasLimit, hasOffset := bruteForceListPagingFlags(ctx)
	if !hasLimit && !hasOffset {
		return bruteForceListPageQuery{
			limit:  bruteForceListNoPageLimit,
			offset: bruteForceListNoPageOffset,
		}, nil
	}

	limit, err := parseBruteForceListLimit(ctx, hasLimit)
	if err != nil {
		return bruteForceListPageQuery{}, err
	}

	offset, err := parseBruteForceListOffset(ctx, hasOffset)
	if err != nil {
		return bruteForceListPageQuery{}, err
	}

	return bruteForceListPageQuery{
		limit:   limit,
		offset:  offset,
		enabled: true,
	}, nil
}

// bruteForceListPagingFlags reports which paging controls are present.
func bruteForceListPagingFlags(ctx *gin.Context) (bool, bool) {
	_, hasLimit := ctx.GetQuery(bruteForceListLimitParam)
	_, hasOffset := ctx.GetQuery(bruteForceListOffsetParam)

	return hasLimit, hasOffset
}

// parseBruteForceListLimit parses the optional limit control.
func parseBruteForceListLimit(ctx *gin.Context, hasLimit bool) (int64, error) {
	limit := bruteForceListDefaultLimit

	if hasLimit {
		parsedLimit, err := parseBruteForceListNonNegativeInt(ctx.Query(bruteForceListLimitParam), bruteForceListLimitParam)
		if err != nil {
			return 0, err
		}

		if parsedLimit == 0 {
			return 0, fmt.Errorf("query parameter %q must be greater than zero", bruteForceListLimitParam)
		}

		if parsedLimit > bruteForceListMaxLimit {
			return 0, fmt.Errorf("query parameter %q must not exceed %d", bruteForceListLimitParam, bruteForceListMaxLimit)
		}

		limit = parsedLimit
	}

	return limit, nil
}

// parseBruteForceListOffset parses the optional offset control.
func parseBruteForceListOffset(ctx *gin.Context, hasOffset bool) (int64, error) {
	offset := bruteForceListNoPageOffset

	if hasOffset {
		parsedOffset, err := parseBruteForceListNonNegativeInt(ctx.Query(bruteForceListOffsetParam), bruteForceListOffsetParam)
		if err != nil {
			return 0, err
		}

		offset = parsedOffset
	}

	return offset, nil
}

// parseBruteForceListNonNegativeInt parses a non-negative query parameter value.
func parseBruteForceListNonNegativeInt(rawValue string, name string) (int64, error) {
	value, err := strconv.ParseInt(rawValue, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("query parameter %q must be a non-negative integer", name)
	}

	if value < 0 {
		return 0, fmt.Errorf("query parameter %q must be a non-negative integer", name)
	}

	return value, nil
}

// NewBruteForceFlushHandler constructs a Gin handler for the BruteForce flush endpoint
// using injected dependencies.
func NewBruteForceFlushHandler(cfg config.File, logger *slog.Logger, redisClient rediscli.Client) gin.HandlerFunc {
	return NewBruteForceFlushHandlerWithEvents(cfg, logger, redisClient, nil)
}

// NewBruteForceFlushHandlerWithEvents constructs the BruteForce flush handler that reports released bans.
func NewBruteForceFlushHandlerWithEvents(
	cfg config.File,
	logger *slog.Logger,
	redisClient rediscli.Client,
	events bruteforce.EventEmitter,
) gin.HandlerFunc {
	deps := restAdminDeps{Cfg: cfg, Logger: logger, Redis: redisClient, BruteForceEvents: events}

	return func(ctx *gin.Context) {
		deps.HandleBruteForceFlush(ctx)
	}
}

// NewBruteForceFlushAsyncHandler constructs a Gin handler for the BruteForce flush async endpoint
// using injected dependencies.
func NewBruteForceFlushAsyncHandler(cfg config.File, logger *slog.Logger, redisClient rediscli.Client) gin.HandlerFunc {
	return NewBruteForceFlushAsyncHandlerWithEvents(cfg, logger, redisClient, nil)
}

// NewBruteForceFlushAsyncHandlerWithEvents constructs the async BruteForce flush handler that reports released bans.
func NewBruteForceFlushAsyncHandlerWithEvents(
	cfg config.File,
	logger *slog.Logger,
	redisClient rediscli.Client,
	events bruteforce.EventEmitter,
) gin.HandlerFunc {
	deps := restAdminDeps{Cfg: cfg, Logger: logger, Redis: redisClient, BruteForceEvents: events}

	return func(ctx *gin.Context) {
		deps.HandleBruteForceRuleFlushAsync(ctx)
	}
}

// For brief documentation of this file please have a look at the Markdown document REST-API.md.

type masterUserIdentity struct {
	targetUser string
	masterUser string
	active     bool
}

// parseMasterUserIdentity validates the configured master-user login syntax.
func parseMasterUserIdentity(username string, masterUser *config.MasterUser) masterUserIdentity {
	if !masterUser.IsEnabled() {
		return masterUserIdentity{}
	}

	targetUser, masterUserName, ok := config.ParseMasterUserLogin(username, masterUser.GetUserFormat())
	if !ok {
		return masterUserIdentity{}
	}

	return masterUserIdentity{
		targetUser: targetUser,
		masterUser: masterUserName,
		active:     true,
	}
}

// masterUserIdentity returns the parsed master-user request identity.
func (a *AuthState) masterUserIdentity() masterUserIdentity {
	if a == nil || a.deps.Cfg == nil {
		return masterUserIdentity{}
	}

	return parseMasterUserIdentity(a.Request.Username, a.deps.Cfg.GetServer().GetMasterUser())
}

// handleMasterUserMode switches between master and target identity lookups for one request.
func (a *AuthState) handleMasterUserMode() string {
	identity := a.masterUserIdentity()
	if !identity.active {
		return a.Request.Username
	}

	if a.Runtime.MasterUserMode {
		a.Runtime.MasterUserMode = false

		// Return real user
		return identity.targetUser
	}

	a.Runtime.MasterUserMode = true

	// Return master user
	return identity.masterUser
}

func (a *AuthState) auditAuthFSMTransition(from authFSMState, event authFSMEvent, to authFSMState) {
	a.Runtime.AuthFSMEventPath = append(a.Runtime.AuthFSMEventPath, string(event))
	if isAuthFSMTerminal(to) {
		a.Runtime.AuthFSMTerminalState = string(to)
	}

	stats.GetMetrics().GetAuthFSMTransitionsTotal().WithLabelValues(string(from), string(event), string(to)).Inc()
	observability.DefaultRecorder().RecordFSMTransition(a.Ctx(), observability.FSMMeasurement{
		Result:         observability.ResultSuccess,
		FSMEventMarker: string(event),
		Operation:      a.policyOperation(),
		Stage:          authFSMMetricStage(event),
	})

	if a.deps.Logger == nil || a.deps.Cfg == nil {
		return
	}

	if a.deps.Cfg.GetServer().GetLog().GetLogLevel() < definitions.LogLevelDebug {
		return
	}

	level.Debug(a.deps.Logger).Log(
		definitions.LogKeyGUID, a.Runtime.GUID,
		"component", "auth_fsm",
		"from", string(from),
		"event", string(event),
		"to", string(to),
	)
}

func (a *AuthState) advanceAuthFSM(current authFSMState, event authFSMEvent) (authFSMState, error) {
	next, err := nextAuthFSMState(current, event)
	if err != nil {
		return "", err
	}

	a.auditAuthFSMTransition(current, event, next)

	return next, nil
}

func (a *AuthState) applyAuthFSMMarkers(markers []string) error {
	if a == nil || len(markers) == 0 || len(a.Runtime.AuthFSMEventPath) > 0 || a.Runtime.AuthFSMTerminalState != "" {
		return nil
	}

	current := authFSMStateInit
	for _, marker := range markers {
		next, err := a.advanceAuthFSM(current, authFSMEvent(marker))
		if err != nil {
			return err
		}

		current = next
	}

	return nil
}

func authFSMMetricStage(event authFSMEvent) policy.Stage {
	switch event {
	case authFSMEventAuthEvaluated:
		return policy.StageAuthBackend
	case authFSMEventAccountProviderEvaluated:
		return policy.StageAccountProvider
	case authFSMEventAuthPermit, authFSMEventAuthDeny, authFSMEventAuthTempFail, authFSMEventAuthEmptyUser, authFSMEventAuthEmptyPass:
		return policy.StageAuthDecision
	default:
		return policy.StagePreAuth
	}
}

func mapAuthPasswordResultToFSMEvent(result definitions.AuthResult) (authFSMEvent, bool) {
	switch result {
	case definitions.AuthResultOK:
		return authFSMEventAuthPermit, true
	case definitions.AuthResultFail:
		return authFSMEventAuthDeny, true
	case definitions.AuthResultTempFail:
		return authFSMEventAuthTempFail, true
	case definitions.AuthResultEmptyUsername:
		return authFSMEventAuthEmptyUser, true
	case definitions.AuthResultEmptyPassword:
		return authFSMEventAuthEmptyPass, true
	default:
		return "", false
	}
}

// listBlockedIPAddresses retrieves a list of blocked IP addresses from Redis using the
// sharded ZSET ban index and per-network ban keys with TTL.
func listBlockedIPAddresses(ctx context.Context, deps restAdminDeps, filterCmd *bf.FilterCmd, pageQuery bruteForceListPageQuery, guid string) (*bf.BlockedIPAddresses, error) {
	blockedIPAddresses, err := validateBlockedIPListDeps(deps)
	if err != nil {
		return blockedIPAddresses, err
	}

	defer stats.GetMetrics().GetRedisReadCounter().Inc()

	cfg := deps.effectiveCfg()
	prefix := cfg.GetServer().GetRedis().GetPrefix()
	ruleMap := bruteForceBanTimeByBucket(cfg)

	if filterCmd != nil && len(filterCmd.IPAddress) > 0 {
		entries := collectFilteredBruteForceBanIndexEntries(ctx, deps, filterCmd.IPAddress, guid)
		hasMore := false

		if pageQuery.Enabled() {
			entries, hasMore = pageBruteForceBanIndexEntries(entries, pageQuery)
		}

		return buildBlockedIPAddressesFromIndexEntries(ctx, deps, prefix, ruleMap, entries, pageQuery, hasMore, guid)
	}

	entries, err := readBruteForceBanIndexEntries(ctx, deps, pageQuery, guid)
	if err != nil {
		errMsg := err.Error()
		blockedIPAddresses.Error = &errMsg

		return blockedIPAddresses, err
	}

	var hasMore bool
	if pageQuery.Enabled() {
		entries, hasMore = pageBruteForceBanIndexEntries(entries, pageQuery)
	}

	return buildBlockedIPAddressesFromIndexEntries(ctx, deps, prefix, ruleMap, entries, pageQuery, hasMore, guid)
}

// validateBlockedIPListDeps prepares the response object and validates required dependencies.
func validateBlockedIPListDeps(deps restAdminDeps) (*bf.BlockedIPAddresses, error) {
	blockedIPAddresses := &bf.BlockedIPAddresses{}

	if deps.Cfg == nil {
		err := stderrors.New("config is nil")
		errMsg := err.Error()
		blockedIPAddresses.Error = &errMsg

		return blockedIPAddresses, err
	}

	if deps.Redis == nil {
		err := stderrors.New("redis client is nil")
		errMsg := err.Error()
		blockedIPAddresses.Error = &errMsg

		return blockedIPAddresses, err
	}

	return blockedIPAddresses, nil
}

// bruteForceBanTimeByBucket builds a lookup map from bucket name to configured ban time.
func bruteForceBanTimeByBucket(cfg config.File) map[string]time.Duration {
	ruleMap := make(map[string]time.Duration)

	if bfCfg := cfg.GetBruteForce(); bfCfg != nil {
		for i := range bfCfg.Buckets {
			ruleMap[bfCfg.Buckets[i].Name] = bfCfg.Buckets[i].GetBanTime()
		}
	}

	return ruleMap
}

// readBruteForceBanIndexEntries reads bounded candidate entries from all ban-index shards.
func readBruteForceBanIndexEntries(
	ctx context.Context,
	deps restAdminDeps,
	pageQuery bruteForceListPageQuery,
	guid string,
) ([]bruteForceBanIndexEntry, error) {
	cfg := deps.effectiveCfg()
	logger := deps.effectiveLogger()
	prefix := cfg.GetServer().GetRedis().GetPrefix()
	indexKeys := rediscli.GetAllBruteForceBanIndexKeys(prefix)

	dCtxR, cancelR := util.GetCtxWithDeadlineRedisRead(ctx, cfg)
	defer cancelR()

	pipe := deps.Redis.GetReadHandle().Pipeline()
	rangeCmds := make([]*redis.ZSliceCmd, len(indexKeys))

	for i, key := range indexKeys {
		rangeCmds[i] = pipe.ZRangeWithScores(dCtxR, key, 0, pageQuery.Stop())
	}

	_, err := pipe.Exec(dCtxR)
	if err != nil && !stderrors.Is(err, redis.Nil) {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Error reading ban index shards",
			definitions.LogKeyError, err,
		)

		return nil, err
	}

	return decodeBruteForceBanIndexEntries(rangeCmds), nil
}

// decodeBruteForceBanIndexEntries normalizes Redis ZSET members into ban-index entries.
func decodeBruteForceBanIndexEntries(rangeCmds []*redis.ZSliceCmd) []bruteForceBanIndexEntry {
	entries := make([]bruteForceBanIndexEntry, 0)
	seenNetworks := make(map[string]struct{})

	for _, cmd := range rangeCmds {
		if cmd == nil {
			continue
		}

		for _, z := range cmd.Val() {
			var networkStr string

			switch v := z.Member.(type) {
			case string:
				networkStr = v
			case []byte:
				networkStr = string(v)
			default:
				networkStr = fmt.Sprint(v)
			}

			if networkStr == "" {
				continue
			}

			if _, exists := seenNetworks[networkStr]; exists {
				continue
			}

			seenNetworks[networkStr] = struct{}{}

			entries = append(entries, bruteForceBanIndexEntry{network: networkStr, bannedAt: z.Score})
		}
	}

	return entries
}

// collectFilteredBruteForceBanIndexEntries derives candidate ban networks from explicit IP filters.
func collectFilteredBruteForceBanIndexEntries(
	ctx context.Context,
	deps restAdminDeps,
	ipAddresses []string,
	guid string,
) []bruteForceBanIndexEntry {
	cfg := deps.effectiveCfg()
	entries := make([]bruteForceBanIndexEntry, 0)
	seenNetworks := make(map[string]struct{})

	for _, ipAddress := range uniqueStrings(ipAddresses) {
		parsedIP := net.ParseIP(ipAddress)
		if parsedIP == nil {
			continue
		}

		bm := createBucketManager(ctx, deps, guid, ipAddress, "", "", "")
		isIPv4 := parsedIP.To4() != nil

		for _, rule := range cfg.GetBruteForceRules() {
			if rule.IPv4 != isIPv4 {
				continue
			}

			_, network, err := bm.GetBruteForceBanRedisKey(&rule)
			if err != nil || network == "" {
				continue
			}

			if _, exists := seenNetworks[network]; exists {
				continue
			}

			seenNetworks[network] = struct{}{}
			entries = append(entries, bruteForceBanIndexEntry{network: network})
		}
	}

	return entries
}

// buildBlockedIPAddressesFromIndexEntries hydrates candidate networks into response entries.
func buildBlockedIPAddressesFromIndexEntries(
	ctx context.Context,
	deps restAdminDeps,
	prefix string,
	ruleMap map[string]time.Duration,
	entries []bruteForceBanIndexEntry,
	pageQuery bruteForceListPageQuery,
	hasMore bool,
	guid string,
) (*bf.BlockedIPAddresses, error) {
	blockedIPAddresses := &bf.BlockedIPAddresses{}
	if len(entries) == 0 {
		blockedIPAddresses.Entries = []bf.BanEntry{}
		blockedIPAddresses.Page = pageQuery.PageInfo(false)

		return blockedIPAddresses, nil
	}

	logger := deps.effectiveLogger()

	getCmds, ttlCmds, err := queueBruteForceBanDetailReads(ctx, deps, prefix, entries)
	if err != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Error hydrating brute-force ban entries",
			definitions.LogKeyError, err,
		)

		errMsg := err.Error()
		blockedIPAddresses.Error = &errMsg

		return blockedIPAddresses, err
	}

	banEntries, cleanupNetworks := buildHydratedBruteForceBanEntries(time.Now(), ruleMap, entries, getCmds, ttlCmds)

	cleanupStaleBruteForceBanIndexEntries(deps, prefix, cleanupNetworks, guid, logger)

	blockedIPAddresses.Entries = banEntries
	blockedIPAddresses.Page = pageQuery.PageInfo(hasMore)

	return blockedIPAddresses, nil
}

// queueBruteForceBanDetailReads queues per-network bucket and TTL reads.
func queueBruteForceBanDetailReads(
	ctx context.Context,
	deps restAdminDeps,
	prefix string,
	entries []bruteForceBanIndexEntry,
) ([]*redis.StringCmd, []*redis.DurationCmd, error) {
	cfg := deps.effectiveCfg()

	dCtxR, cancelR := util.GetCtxWithDeadlineRedisRead(ctx, cfg)
	defer cancelR()

	pipe := deps.Redis.GetReadHandle().Pipeline()
	getCmds := make([]*redis.StringCmd, len(entries))
	ttlCmds := make([]*redis.DurationCmd, len(entries))

	for i, entry := range entries {
		banKey := rediscli.GetBruteForceBanKey(prefix, entry.network)
		getCmds[i] = pipe.Get(dCtxR, banKey)
		ttlCmds[i] = pipe.TTL(dCtxR, banKey)
	}

	_, err := pipe.Exec(dCtxR)
	if err != nil && !stderrors.Is(err, redis.Nil) {
		return nil, nil, err
	}

	return getCmds, ttlCmds, nil
}

// buildHydratedBruteForceBanEntries converts Redis read results into response entries.
func buildHydratedBruteForceBanEntries(
	now time.Time,
	ruleMap map[string]time.Duration,
	entries []bruteForceBanIndexEntry,
	getCmds []*redis.StringCmd,
	ttlCmds []*redis.DurationCmd,
) ([]bf.BanEntry, []string) {
	cleanupNetworks := make([]string, 0)
	banEntries := make([]bf.BanEntry, 0, len(entries))

	for i, entry := range entries {
		bucket, getErr := getCmds[i].Result()
		if getErr != nil || bucket == "" {
			cleanupNetworks = append(cleanupNetworks, entry.network)

			continue
		}

		ttlVal, ttlErr := ttlCmds[i].Result()
		if ttlErr != nil || ttlVal < 0 {
			cleanupNetworks = append(cleanupNetworks, entry.network)

			continue
		}

		configuredBanTime := definitions.DefaultBanTime
		if bt, found := ruleMap[bucket]; found {
			configuredBanTime = bt
		}

		banEntries = append(banEntries, bf.BanEntry{
			Network:  entry.network,
			Bucket:   bucket,
			BanTime:  configuredBanTime,
			TTL:      ttlVal,
			BannedAt: now.Add(-(configuredBanTime - ttlVal)),
		})
	}

	return banEntries, cleanupNetworks
}

// cleanupStaleBruteForceBanIndexEntries removes stale ban-index members in the background.
func cleanupStaleBruteForceBanIndexEntries(
	deps restAdminDeps,
	prefix string,
	networks []string,
	guid string,
	logger *slog.Logger,
) {
	if len(networks) == 0 {
		return
	}

	cfg := deps.effectiveCfg()
	go func() {
		cleanupCtx, cleanupCancel := util.GetCtxWithDeadlineRedisWrite(context.Background(), cfg)
		defer cleanupCancel()

		cleanupPipe := deps.Redis.GetWriteHandle().Pipeline()

		for _, network := range networks {
			shard := rediscli.GetBanIndexShard(network)
			shardKey := rediscli.GetBruteForceBanIndexShardKey(prefix, shard)
			cleanupPipe.ZRem(cleanupCtx, shardKey, network)
		}

		if _, err := cleanupPipe.Exec(cleanupCtx); err != nil {
			_ = level.Warn(logger).Log(
				definitions.LogKeyGUID, guid,
				definitions.LogKeyMsg, "Lazy cleanup of stale ban index entries failed",
				definitions.LogKeyError, err,
			)
		}
	}()
}

// pageBruteForceBanIndexEntries sorts and slices ban-index entries for a page.
func pageBruteForceBanIndexEntries(entries []bruteForceBanIndexEntry, pageQuery bruteForceListPageQuery) ([]bruteForceBanIndexEntry, bool) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].bannedAt == entries[j].bannedAt {
			return entries[i].network < entries[j].network
		}

		return entries[i].bannedAt < entries[j].bannedAt
	})

	start := pageQuery.offset
	if start >= int64(len(entries)) {
		return []bruteForceBanIndexEntry{}, false
	}

	end := start + pageQuery.limit

	hasMore := int64(len(entries)) > end
	if end > int64(len(entries)) {
		end = int64(len(entries))
	}

	return entries[int(start):int(end)], hasMore
}

// listBlockedAccounts retrieves affected accounts and their known IP history from Redis.
func listBlockedAccounts(ctx context.Context, deps restAdminDeps, filterCmd *bf.FilterCmd, pageQuery bruteForceListPageQuery, guid string) (*bf.BlockedAccounts, error) {
	blockedAccounts, err := validateBlockedAccountsDeps(deps)
	if err != nil {
		return blockedAccounts, err
	}

	logger := deps.effectiveLogger()
	cfg := deps.effectiveCfg()
	prefix := cfg.GetServer().GetRedis().GetPrefix()
	key := rediscli.GetAffectedAccountsKey(prefix)

	accounts, hasMore, err := selectBlockedAccountNames(ctx, deps, filterCmd, pageQuery, key, blockedAccounts)
	if err != nil {
		if !stderrors.Is(err, redis.Nil) {
			_ = level.Error(logger).Log(
				definitions.LogKeyGUID, guid,
				definitions.LogKeyMsg, "Error retrieving accounts from Redis",
				definitions.LogKeyError, err,
			)

			errMsg := err.Error()
			blockedAccounts.Error = &errMsg
		} else {
			err = nil
		}

		return blockedAccounts, err
	}

	if err = populateBlockedAccountIPHistory(ctx, deps, accounts, blockedAccounts, guid); err != nil {
		return blockedAccounts, err
	}

	blockedAccounts.Error = nil
	blockedAccounts.Page = pageQuery.PageInfo(hasMore)

	return blockedAccounts, err
}

// validateBlockedAccountsDeps prepares the response object and validates required dependencies.
func validateBlockedAccountsDeps(deps restAdminDeps) (*bf.BlockedAccounts, error) {
	blockedAccounts := &bf.BlockedAccounts{Accounts: make(map[string][]string)}

	if deps.Cfg == nil {
		err := stderrors.New("config is nil")
		errMsg := err.Error()
		blockedAccounts.Error = &errMsg

		return blockedAccounts, err
	}

	if deps.Redis == nil {
		err := stderrors.New("redis client is nil")
		errMsg := err.Error()
		blockedAccounts.Error = &errMsg

		return blockedAccounts, err
	}

	return blockedAccounts, nil
}

// populateBlockedAccountIPHistory attaches known password-history IPs to each account.
//
// The IP sets are read with bounded pipelines (see bruteForceAccountHistoryBatchSize). Results keep the
// serial contract: an account without history is listed with an empty IP list, every IP list is complete,
// and the first failing read stops the listing with an error after the accounts read before it.
func populateBlockedAccountIPHistory(
	ctx context.Context,
	deps restAdminDeps,
	accounts []string,
	blockedAccounts *bf.BlockedAccounts,
	guid string,
) error {
	batches := rediscli.ReadPipelineBatches{
		Client:        deps.Redis,
		Cfg:           deps.effectiveCfg(),
		RoundTripKind: bruteForceAccountHistoryRoundTripKind,
		BatchSize:     bruteForceAccountHistoryBatchSize,
	}

	err := rediscli.RunReadPipelineBatches(ctx, batches, bruteforce.PWHistIPsRedisKeys(deps.effectiveCfg(), deps.tenants, accounts...),
		func(ctx context.Context, pipe redis.Pipeliner, history bruteforce.AccountHistoryKey) *redis.StringSliceCmd {
			// The same key builder decides history existence in the affected-account maintenance.
			return pipe.SMembers(ctx, history.Key)
		},
		func(history bruteforce.AccountHistoryKey, cmd *redis.StringSliceCmd) error {
			if accountIPs, cmdErr := cmd.Result(); cmdErr == nil {
				blockedAccounts.Accounts[history.Account] = mergeHistoryIPs(blockedAccounts.Accounts[history.Account], accountIPs)
			}

			return nil
		},
	)
	if err == nil {
		return nil
	}

	_ = level.Error(deps.effectiveLogger()).Log(
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, "Error retrieving IP addresses for account from Redis",
		definitions.LogKeyError, err,
	)

	errMsg := err.Error()
	blockedAccounts.Error = &errMsg

	return err
}

// mergeHistoryIPs adds the addresses of one tenant's history set to those already read for the account. The first
// set is kept as read, so an account without history keeps its empty list; later sets add unseen addresses only.
func mergeHistoryIPs(known []string, added []string) []string {
	if known == nil {
		return added
	}

	for _, ip := range added {
		if !slices.Contains(known, ip) {
			known = append(known, ip)
		}
	}

	return known
}

// selectBlockedAccountNames applies the requested account resolution mode and records its per-name
// resolutions on the response; the default mode keeps the literal account filter contract.
func selectBlockedAccountNames(
	ctx context.Context,
	deps restAdminDeps,
	filterCmd *bf.FilterCmd,
	pageQuery bruteForceListPageQuery,
	key string,
	blockedAccounts *bf.BlockedAccounts,
) ([]string, bool, error) {
	if !filterCmd.UsesAccountMapping() {
		return listBlockedAccountNames(ctx, deps, filterCmd, pageQuery, key)
	}

	listing := listMappedBlockedAccountNames(ctx, deps, filterCmd.Accounts, key, pageQuery)
	blockedAccounts.AccountResolution = bf.AccountResolutionAccountMapping
	blockedAccounts.Resolutions = listing.resolutions

	return listing.accounts, listing.hasMore, listing.err
}

// listBlockedAccountNames selects account names using filters, the legacy set, or the paged index.
func listBlockedAccountNames(
	ctx context.Context,
	deps restAdminDeps,
	filterCmd *bf.FilterCmd,
	pageQuery bruteForceListPageQuery,
	key string,
) ([]string, bool, error) {
	if filterCmd != nil && len(filterCmd.Accounts) > 0 {
		return listFilteredBlockedAccountNames(ctx, deps, filterCmd.Accounts, key, pageQuery)
	}

	if pageQuery.Enabled() {
		return listPagedBlockedAccountNames(ctx, deps, pageQuery)
	}

	stats.GetMetrics().GetRedisReadCounter().Inc()

	accounts, err := deps.Redis.GetReadHandle().SMembers(ctx, key).Result()

	return accounts, false, err
}

// listFilteredBlockedAccountNames checks requested accounts directly against the affected-account set.
func listFilteredBlockedAccountNames(
	ctx context.Context,
	deps restAdminDeps,
	wantedAccounts []string,
	key string,
	pageQuery bruteForceListPageQuery,
) ([]string, bool, error) {
	accounts, err := readAffectedAccountMembers(ctx, deps, key, uniqueStrings(wantedAccounts))
	if err != nil {
		return nil, false, err
	}

	return pageStringSlice(accounts, pageQuery)
}

// readAffectedAccountMembers returns the given distinct names that are members of the affected-account
// set, in input order, using one SISMEMBER pipeline.
func readAffectedAccountMembers(ctx context.Context, deps restAdminDeps, key string, names []string) ([]string, error) {
	if len(names) == 0 {
		return []string{}, nil
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, deps.effectiveCfg())
	defer cancel()

	pipe := deps.Redis.GetReadHandle().Pipeline()
	memberCmds := make([]*redis.BoolCmd, len(names))

	for index, account := range names {
		memberCmds[index] = pipe.SIsMember(dCtx, key, account)
	}

	if _, err := pipe.Exec(dCtx); err != nil && !stderrors.Is(err, redis.Nil) {
		return nil, err
	}

	stats.GetMetrics().GetRedisReadCounter().Inc()

	members := make([]string, 0, len(names))

	for index, cmd := range memberCmds {
		isMember, err := cmd.Result()
		if err != nil && !stderrors.Is(err, redis.Nil) {
			return nil, err
		}

		if isMember {
			members = append(members, names[index])
		}
	}

	return members, nil
}

// listPagedBlockedAccountNames reads a bounded account page from the sorted account index.
func listPagedBlockedAccountNames(
	ctx context.Context,
	deps restAdminDeps,
	pageQuery bruteForceListPageQuery,
) ([]string, bool, error) {
	cfg := deps.effectiveCfg()
	prefix := cfg.GetServer().GetRedis().GetPrefix()
	indexKey := rediscli.GetAffectedAccountsIndexKey(prefix)

	accounts, err := readPagedBlockedAccountIndex(ctx, deps, indexKey, pageQuery)
	if err != nil {
		return nil, false, err
	}

	return trimOverfetchedStrings(accounts, pageQuery.limit), len(accounts) > int(pageQuery.limit), nil
}

// readPagedBlockedAccountIndex reads one overfetched account page from the sorted account index.
func readPagedBlockedAccountIndex(
	ctx context.Context,
	deps restAdminDeps,
	indexKey string,
	pageQuery bruteForceListPageQuery,
) ([]string, error) {
	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, deps.effectiveCfg())
	defer cancel()

	stats.GetMetrics().GetRedisReadCounter().Inc()

	return deps.Redis.GetReadHandle().ZRange(dCtx, indexKey, pageQuery.offset, pageQuery.Stop()).Result()
}

// pageStringSlice applies page controls to an in-memory string slice.
func pageStringSlice(values []string, pageQuery bruteForceListPageQuery) ([]string, bool, error) {
	if !pageQuery.Enabled() {
		return values, false, nil
	}

	if pageQuery.offset >= int64(len(values)) {
		return []string{}, false, nil
	}

	end := pageQuery.offset + pageQuery.limit

	hasMore := int64(len(values)) > end
	if end > int64(len(values)) {
		end = int64(len(values))
	}

	return values[int(pageQuery.offset):int(end)], hasMore, nil
}

// trimOverfetchedStrings removes the extra lookahead element from a paged string slice.
func trimOverfetchedStrings(values []string, limit int64) []string {
	if int64(len(values)) <= limit {
		return values
	}

	return values[:int(limit)]
}

// uniqueStrings removes duplicate strings while preserving first-seen order.
func uniqueStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))

	for _, value := range values {
		if value == "" {
			continue
		}

		if _, exists := seen[value]; exists {
			continue
		}

		seen[value] = struct{}{}
		result = append(result, value)
	}

	return result
}

func (deps restAdminDeps) effectiveChannel() backend.Channel {
	if deps.Channel != nil {
		return deps.Channel
	}

	return nil
}

func (deps restAdminDeps) validate() error {
	if deps.Cfg == nil {
		return stderrors.New("config is nil")
	}

	if deps.Redis == nil {
		return stderrors.New("redis client is nil")
	}

	return nil
}

// handleBruteForceList renders blocked IP and account data for the management list endpoint.
func handleBruteForceList(ctx *gin.Context, deps restAdminDeps) {
	logger := deps.effectiveLogger()

	// A Bearer token and a scoped Basic credential both need a scope of the listing.
	if caller := mdauth.CallerFromContext(ctx); caller != nil && !caller.Grants(definitions.SecurityReadScopes()...) {
		ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{policyAttributeSuffixError: oidcbearer.MissingScopeMessage(definitions.SecurityReadScopes()...)})

		return
	}

	var filterCmd *bf.FilterCmd

	guid := ctx.GetString(definitions.CtxGUIDKey)
	httpStatusCode := http.StatusOK

	pageQuery, err := parseBruteForceListPageQuery(ctx)
	if err != nil {
		ctx.AbortWithStatusJSON(http.StatusBadRequest, gin.H{policyAttributeSuffixError: err.Error()})

		return
	}

	if ctx.Request.Method == http.MethodPost {
		filterCmd, err = bindOptionalBruteForceFilter(ctx)
		if err != nil {
			HandleJSONError(ctx, err)

			return
		}

		if err = validateBruteForceAccountResolution(filterCmd); err != nil {
			HandleJSONValidationError(ctx, bruteForceAccountResolutionField, err.Error())

			return
		}
	}

	// A listing without a filter still runs the selection, so a pinned listener restricts it to its tenant.
	deps, selected := deps.withTenantSelection(ctx, filterTenant(filterCmd))
	if !selected {
		return
	}

	blockedIPAddresses, err := listBlockedIPAddresses(ctx, deps, filterCmd, pageQuery, guid)
	if err != nil {
		httpStatusCode = http.StatusInternalServerError
	}

	blockedAccounts, err := listBlockedAccounts(ctx, deps, filterCmd, pageQuery, guid)
	if err != nil {
		httpStatusCode = http.StatusInternalServerError
	}

	level.Info(logger).Log(definitions.LogKeyGUID, guid, definitions.LogKeyMsg, definitions.ServList)

	ctx.JSON(httpStatusCode, &restdto.Result{
		GUID:      guid,
		Object:    definitions.CatBruteForce,
		Operation: definitions.ServList,
		Result:    []any{blockedIPAddresses, blockedAccounts},
	})
}

// filterTenant returns the tenant a brute-force listing filter names, or an empty string without a filter.
func filterTenant(filterCmd *bf.FilterCmd) string {
	if filterCmd == nil {
		return ""
	}

	return filterCmd.Tenant
}

// bindOptionalBruteForceFilter binds a POST filter body while allowing an empty optional body.
func bindOptionalBruteForceFilter(ctx *gin.Context) (*bf.FilterCmd, error) {
	if ctx.Request.Body == nil {
		return nil, nil
	}

	rawBody, err := io.ReadAll(ctx.Request.Body)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(string(rawBody)) == "" {
		return nil, nil
	}

	ctx.Request.Body = io.NopCloser(bytes.NewReader(rawBody))

	filterCmd := &bf.FilterCmd{}
	if err = ctx.ShouldBindJSON(filterCmd); err != nil {
		return nil, err
	}

	return filterCmd, nil
}

// Flush User

func (deps restAdminDeps) HandleUserFlush(ctx *gin.Context) {
	deps = deps.withBruteForceFlushAudit(ctx, pluginapi.BruteForceReleaseUserFlush)
	guid := ctx.GetString(definitions.CtxGUIDKey)
	userCmd := &admin.FlushUserCmd{}
	logger := deps.effectiveLogger()

	level.Info(logger).Log(definitions.LogKeyGUID, guid, definitions.CatCache, definitions.ServFlush)

	if err := ctx.ShouldBindJSON(userCmd); err != nil {
		HandleJSONError(ctx, err)

		return
	}

	deps, selected := deps.withTenantSelection(ctx, userCmd.Tenant)
	if !selected {
		return
	}

	// Report the restriction that applies, which a pinned listener may have replaced.
	userCmd.Tenant = deps.tenants.Tenant()

	removedKeys, noUserAccoundFound := processFlushCache(ctx, deps, userCmd, guid)
	if len(ctx.Errors) > 0 {
		ctx.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": userFlushFailureMessage(ctx.Errors.Last().Err)})

		return
	}

	statusMsg := fmt.Sprintf("%d keys flushed", len(removedKeys))

	if noUserAccoundFound || len(removedKeys) == 0 {
		statusMsg = cacheFlushStatusNotFlushed
	}

	sendCacheStatus(ctx, logger, guid, userCmd, statusMsg, removedKeys)
}

// NewUserFlushHandler constructs a Gin handler for the user cache flush endpoint
// using injected dependencies.
func NewUserFlushHandler(cfg config.File, logger *slog.Logger, redisClient rediscli.Client, tokenFlusher ...TokenFlusher) gin.HandlerFunc {
	return NewUserFlushHandlerWithEvents(cfg, logger, redisClient, nil, tokenFlusher...)
}

// NewUserFlushHandlerWithEvents constructs the user flush handler that reports released bans.
func NewUserFlushHandlerWithEvents(
	cfg config.File,
	logger *slog.Logger,
	redisClient rediscli.Client,
	events bruteforce.EventEmitter,
	tokenFlusher ...TokenFlusher,
) gin.HandlerFunc {
	deps := newUserFlushDeps(cfg, logger, redisClient, events, tokenFlusher...)

	return func(ctx *gin.Context) {
		deps.HandleUserFlush(ctx)
	}
}

// newUserFlushDeps builds the shared dependencies of the synchronous and asynchronous user flush handlers.
func newUserFlushDeps(
	cfg config.File,
	logger *slog.Logger,
	redisClient rediscli.Client,
	events bruteforce.EventEmitter,
	tokenFlusher ...TokenFlusher,
) restAdminDeps {
	deps := restAdminDeps{Cfg: cfg, Logger: logger, Redis: redisClient, BruteForceEvents: events}

	if len(tokenFlusher) > 0 {
		deps.TokenFlusher = tokenFlusher[0]
	}

	return deps
}

// processFlushCache takes a user command and a GUID and processes the
// instance-local cache flush. The endpoint also applies to split deployments
// where an edge may use only remote backends but still owns local IDP tokens,
// session-adjacent Redis keys, and optional edge cache state.
func processFlushCache(ctx *gin.Context, deps restAdminDeps, userCmd *admin.FlushUserCmd, guid string) (removedKeys []string, noUserAccountFound bool) {
	return processUserCmd(ctx, deps, userCmd, guid)
}

type userCacheFlushScope struct {
	cleanupAccountNames []string
	tokenAccountNames   []string
	hashFields          config.StringSet
	username            string
}

// processUserCmd flushes cache state, brute-force state, and identity tokens for one user command.
func processUserCmd(ctx *gin.Context, deps restAdminDeps, userCmd *admin.FlushUserCmd, guid string) (removedKeys []string, noUserAccountFound bool) {
	if err := backend.NewIdentityCache(deps.effectiveCfg(), deps.effectiveRedis()).Invalidate(ctx.Request.Context()); err != nil {
		_ = ctx.Error(err)
		level.Error(deps.effectiveLogger()).Log(definitions.LogKeyMsg, "Identity cache invalidation failed", definitions.LogKeyError, err)

		return nil, false
	}

	luaResult, luaAdditionalKeys := runUserCacheFlushScript(ctx.Request.Context(), deps, userCmd.User, guid)

	scope, err := resolveUserCacheFlushScope(ctx.Request.Context(), deps, userCmd.User, guid, luaResult)
	if err != nil {
		_ = ctx.Error(err)
		_ = level.Error(deps.effectiveLogger()).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Cache flush stopped: account mappings could not be read",
			definitions.LogKeyUsername, userCmd.User,
			definitions.LogKeyError, err,
		)

		return nil, false
	}

	localRemoved := deps.effectiveAuthCacheInvalidator().InvalidateIdentities(scope.cleanupAccountNames...)
	_ = level.Info(deps.effectiveLogger()).Log(
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, "Invalidated local authentication caches",
		"removed", localRemoved,
	)
	userKeys, ipAddressSet := collectUserCacheFlushKeys(ctx, deps, guid, scope)
	removedKeySet := flushUserBruteForceIPKeys(ctx, deps, guid, ipAddressSet)

	flushPasswordHistorySets(ctx, deps, guid, scope.cleanupAccountNames, removedKeySet)
	flushAffectedAccounts(ctx, deps, guid, scope.cleanupAccountNames, removedKeySet)

	removedKeys = removeUserFromCache(ctx, deps, userCmd, userKeys, guid, scope.hashFields.GetStringSlice())
	for _, removedKey := range removedKeys {
		removedKeySet.Set(removedKey)
	}

	flushIDPTokens(ctx.Request.Context(), deps, guid, scope.tokenAccountNames)
	unlinkLuaAdditionalKeys(ctx, deps, guid, luaAdditionalKeys, removedKeySet)

	return removedKeySet.GetStringSlice(), noUserAccountFound
}

// runUserCacheFlushScript executes the optional Lua cache-flush hook and logs hook failures.
func runUserCacheFlushScript(ctx context.Context, deps restAdminDeps, username string, guid string) (*cacheflush.Result, []string) {
	logger := deps.effectiveLogger()

	luaResult, luaErr := deps.effectiveCacheFlushRunner().Run(ctx, username, guid)
	if luaErr != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Error executing Lua cache flush script",
			definitions.LogKeyError, luaErr,
		)

		return nil, nil
	}

	if luaResult == nil {
		return nil, nil
	}

	return luaResult, luaResult.AdditionalKeys
}

// resolveUserCacheFlushScope resolves account names and hash fields affected by a cache flush.
//
// A Lua-provided account takes precedence; otherwise the shared read-only account-mapping resolver is
// used. A mapping read failure is returned so the flush fails visibly instead of silently skipping the
// canonical account.
func resolveUserCacheFlushScope(ctx context.Context, deps restAdminDeps, username string, guid string, luaResult *cacheflush.Result) (userCacheFlushScope, error) {
	mappedAccounts, hashFields, err := resolveFlushAccountMappings(ctx, deps, username, guid, luaResult)
	if err != nil {
		return userCacheFlushScope{}, err
	}

	cleanupAccounts := config.NewStringSet()
	tokenAccounts := config.NewStringSet()

	for _, accountName := range mappedAccounts.GetStringSlice() {
		cleanupAccounts.Set(accountName)
		tokenAccounts.Set(accountName)
	}

	cleanupAccounts.Set(username)

	// The bare-username field predates composite mapping fields and belongs to the default tenant.
	if deps.tenants.Includes(config.DefaultTenantName) {
		hashFields.Set(username)
	}

	if len(tokenAccounts) == 0 {
		tokenAccounts.Set(username)
	}

	cleanupAccountNames := cleanupAccounts.GetStringSlice()
	sort.Strings(cleanupAccountNames)

	tokenAccountNames := tokenAccounts.GetStringSlice()
	sort.Strings(tokenAccountNames)

	return userCacheFlushScope{
		cleanupAccountNames: cleanupAccountNames,
		tokenAccountNames:   tokenAccountNames,
		hashFields:          hashFields,
		username:            username,
	}, nil
}

// resolveFlushAccountMappings returns the accounts and owned user-hash fields of one flushed login name.
//
// A Lua-provided account replaces the mapped accounts, but the login name still owns its composite
// `<username>|<protocol>|<oidc_cid>` fields. They are read best effort on that path: a read failure only
// leaves those fields in place and never fails the flush.
func resolveFlushAccountMappings(
	ctx context.Context,
	deps restAdminDeps,
	username string,
	guid string,
	luaResult *cacheflush.Result,
) (config.StringSet, config.StringSet, error) {
	if luaResult == nil || luaResult.AccountName == "" {
		return collectUserAccountMappings(ctx, deps, username)
	}

	logger := deps.effectiveLogger()

	_ = level.Info(logger).Log(
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, "Lua cache flush script provided account name, using it instead of mapped accounts",
		"account", luaResult.AccountName,
	)

	accounts := config.NewStringSet()
	accounts.Set(luaResult.AccountName)

	_, fields, err := collectUserAccountMappings(ctx, deps, username)
	if err != nil {
		_ = level.Warn(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Owned account-mapping fields could not be read; only the legacy field is flushed",
			definitions.LogKeyUsername, username,
			definitions.LogKeyError, err,
		)

		fields = config.NewStringSet()
	}

	return accounts, fields, nil
}

// collectUserCacheFlushKeys gathers Redis cache keys and brute-force IPs for the flush scope.
func collectUserCacheFlushKeys(ctx context.Context, deps restAdminDeps, guid string, scope userCacheFlushScope) (config.StringSet, config.StringSet) {
	userKeys := config.NewStringSet()
	ipAddressSet := config.NewStringSet()
	loginIdentities := scope.hashFields.GetStringSlice()

	sort.Strings(loginIdentities)
	addAffinityUserKeys(userKeys, deps, scope.username, loginIdentities)

	for _, accountName := range scope.cleanupAccountNames {
		ipAddresses, keys := prepareRedisUserKeys(ctx, deps, guid, accountName, loginIdentities)
		for _, ipAddress := range ipAddresses {
			ipAddressSet.Set(ipAddress)
		}

		for _, key := range keys.GetStringSlice() {
			userKeys.Set(key)
		}
	}

	return userKeys, ipAddressSet
}

// flushUserBruteForceIPKeys flushes the brute-force state of every collected IP address and returns the removed keys
// of all of them.
func flushUserBruteForceIPKeys(ctx *gin.Context, deps restAdminDeps, guid string, ipAddressSet config.StringSet) config.StringSet {
	logger := deps.effectiveLogger()
	removedKeySet := config.NewStringSet()

	ipAddresses := ipAddressSet.GetStringSlice()
	sort.Strings(ipAddresses)

	for _, ipAddress := range ipAddresses {
		_, removedIPKeys, err := processBruteForceRules(ctx, deps, &bf.FlushRuleCmd{
			IPAddress: ipAddress,
			RuleName:  "*",
		}, guid)

		for _, removedKey := range removedIPKeys {
			removedKeySet.Set(removedKey)
		}

		if err != nil {
			level.Error(logger).Log(
				definitions.LogKeyGUID, guid,
				definitions.LogKeyMsg, "Error while flushing brute force rules",
				definitions.LogKeyError, err,
			)
		}
	}

	return removedKeySet
}

// flushPasswordHistorySets removes the password-history IP sets of all affected accounts in the selected tenants.
func flushPasswordHistorySets(ctx context.Context, deps restAdminDeps, guid string, accountNames []string, removedKeySet config.StringSet) {
	logger := deps.effectiveLogger()
	redisClient := deps.effectiveRedis()
	cfg := deps.effectiveCfg()

	for _, history := range bruteforce.PWHistIPsRedisKeys(cfg, deps.tenants, accountNames...) {
		stats.GetMetrics().GetRedisWriteCounter().Inc()

		// Remove PW_HIST_SET from Redis (use UNLINK to avoid blocking)
		key := history.Key
		if result, err := redisClient.GetWriteHandle().Unlink(ctx, key).Result(); err != nil {
			level.Error(logger).Log(
				definitions.LogKeyGUID, guid,
				definitions.LogKeyMsg, "Error while flushing PW_HIST_SET",
				definitions.LogKeyError, err,
			)
		} else if result > 0 {
			removedKeySet.Set(key)
		}
	}
}

// flushAffectedAccounts removes the flush scope from the affected-account set, retention ZSET and index.
//
// All removals share one explicit write pipeline and are evaluated per command. SREM runs before ZREM of the
// retention entry on the same slot; a writer that lands in between only leaves a member without deadline,
// which maintenance adopts with a fresh deadline. The index lives in another slot and is not atomic with them. A
// tenant-restricted flush keeps the accounts that other tenants still hold history for.
func flushAffectedAccounts(ctx context.Context, deps restAdminDeps, guid string, accountNames []string, removedKeySet config.StringSet) {
	logger := deps.effectiveLogger()

	if !deps.tenants.IsAll() {
		var err error

		if accountNames, err = accountsWithoutHistory(ctx, deps, accountNames); err != nil {
			logAffectedAccountFlushError(logger, guid, "Error while checking the history of other tenants", err)

			return
		}
	}

	if len(accountNames) == 0 {
		return
	}

	members := rediscli.StringsToArgs(accountNames)

	keys, keysErr := bruteforce.NewAffectedAccountKeys(deps.effectiveCfg().GetServer().GetRedis().GetPrefix())

	var setCmd, retentionCmd, indexCmd *redis.IntCmd

	cmds, execErr := deps.effectiveRedis().GetWriteHandle().Pipelined(ctx, func(pipe redis.Pipeliner) error {
		setCmd = pipe.SRem(ctx, keys.Set, members...)

		if keysErr == nil {
			retentionCmd = pipe.ZRem(ctx, keys.Retention, members...)
		}

		indexCmd = pipe.ZRem(ctx, keys.Index, members...)

		return nil
	})

	stats.GetMetrics().GetRedisWriteCounter().Add(float64(len(cmds)))

	if result, err := setCmd.Result(); err != nil {
		logAffectedAccountFlushError(logger, guid, "Error while flushing AFFECTED_ACCOUNTS", err)
	} else if result > 0 {
		removedKeySet.Set(keys.Set)
	}

	if retentionCmd != nil {
		if err := retentionCmd.Err(); err != nil {
			logAffectedAccountFlushError(logger, guid, "Error while flushing affected-account retention deadlines", err)
		}
	}

	if err := indexCmd.Err(); err != nil {
		logAffectedAccountFlushError(logger, guid, "Error while flushing affected-account index", err)
	}

	if err := rediscli.UnattributedPipelineError(execErr, cmds); err != nil {
		logAffectedAccountFlushError(logger, guid, "Error while flushing affected accounts", err)
	}
}

// logAffectedAccountFlushError logs one failed command of the affected-account flush pipeline.
func logAffectedAccountFlushError(logger *slog.Logger, guid string, msg string, err error) {
	_ = level.Error(logger).Log(
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, msg,
		definitions.LogKeyError, err,
	)
}

// flushIDPTokens delegates token removal for all affected backend accounts.
func flushIDPTokens(ctx context.Context, deps restAdminDeps, guid string, accountNames []string) {
	if deps.TokenFlusher != nil {
		logger := deps.effectiveLogger()

		for _, accountName := range accountNames {
			if err := deps.flushAccountTokens(ctx, guid, accountName); err != nil {
				level.Error(logger).Log(
					definitions.LogKeyGUID, guid,
					definitions.LogKeyMsg, "Error while flushing IDP tokens",
					definitions.LogKeyError, err,
				)
			} else {
				level.Info(logger).Log(
					definitions.LogKeyGUID, guid,
					definitions.LogKeyMsg, "IDP tokens flushed for user",
					"account", accountName,
				)
			}
		}
	}
}

// unlinkLuaAdditionalKeys removes Redis keys returned by the optional Lua cache-flush hook.
func unlinkLuaAdditionalKeys(ctx context.Context, deps restAdminDeps, guid string, additionalKeys []string, removedKeySet config.StringSet) {
	if len(additionalKeys) == 0 {
		return
	}

	logger := deps.effectiveLogger()
	redisClient := deps.effectiveRedis()

	stats.GetMetrics().GetRedisWriteCounter().Inc()

	unlinkResult, unlinkErr := redisClient.GetWriteHandle().Unlink(ctx, additionalKeys...).Result()
	if unlinkErr != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Error while unlinking Lua-provided additional keys",
			definitions.LogKeyError, unlinkErr,
		)

		return
	}

	if unlinkResult > 0 {
		for _, key := range additionalKeys {
			removedKeySet.Set(key)
		}
	}
}

// getIPsFromPWHistSet returns the password-history addresses of accountName in the selected tenants.
func getIPsFromPWHistSet(ctx context.Context, deps restAdminDeps, accountName string) ([]string, error) {
	var ips []string

	redisClient := deps.effectiveRedis()

	for _, history := range bruteforce.PWHistIPsRedisKeys(deps.Cfg, deps.tenants, accountName) {
		result, err := redisClient.GetReadHandle().SMembers(ctx, history.Key).Result()
		if err != nil && !stderrors.Is(err, redis.Nil) {
			return nil, err
		}

		ips = mergeHistoryIPs(ips, result)
	}

	return ips, nil
}

// addDefaultPositiveCacheKey adds the legacy default positive-cache key of the account in the selected tenants.
func addDefaultPositiveCacheKey(userKeys config.StringSet, deps restAdminDeps, prefix string, accountName string) {
	for _, account := range deps.tenants.Accounts(deps.effectiveCfg(), []string{accountName}) {
		userKeys.Set(backend.PositivePasswordCacheKey(prefix, definitions.DefaultPositiveCacheName, account))
	}
}

// addPasswordHistoryKeys adds the account-scoped password-history sets of the selected tenant account forms and the
// IP-scoped set for one scoped address.
func addPasswordHistoryKeys(userKeys config.StringSet, prefix string, tenantAccounts []string, scopedIP string) {
	for _, account := range tenantAccounts {
		userKeys.Set(bruteforce.PasswordHistoryRedisKey(prefix, account, scopedIP))
	}

	userKeys.Set(bruteforce.PasswordHistoryRedisKey(prefix, "", scopedIP))
}

// addTolerationKeys adds the toleration hash and ZSET keys of one scoped identifier.
func addTolerationKeys(userKeys config.StringSet, prefix string, identifier string) {
	for _, key := range tolerate.RedisKeys(prefix, identifier) {
		userKeys.Set(key)
	}
}

// addRWPAllowanceKeys adds the repeating-wrong-password windows of every login identity for one scoped address.
func addRWPAllowanceKeys(userKeys config.StringSet, prefix string, scopedIP string, identities []string) {
	for _, identity := range identities {
		userKeys.Set(bruteforce.RWPAllowanceRedisKey(prefix, scopedIP, identity))
	}
}

// addAffinityUserKeys adds the known networks and known fact values of every login identity and the pass-through
// budget of the username in the selected tenants. Known networks or fact values of a compromised login would otherwise keep admitting its
// attacker through later bans.
func addAffinityUserKeys(userKeys config.StringSet, deps restAdminDeps, username string, identities []string) {
	cfg := deps.effectiveCfg()
	prefix := cfg.GetServer().GetRedis().GetPrefix()
	facts := cfg.GetBruteForce().GetAffinityFacts()

	for _, identity := range identities {
		userKeys.Set(bruteforce.AffinityNetworksRedisKey(prefix, identity))

		for _, fact := range facts {
			userKeys.Set(bruteforce.AffinityFactsRedisKey(prefix, identity, fact.Fact))
		}
	}

	if username == "" {
		return
	}

	for _, budgetIdentity := range deps.tenants.Accounts(cfg, []string{username}) {
		budgetKey := bruteforce.AffinityLoginBudgetRedisKey(prefix, budgetIdentity)
		userKeys.Set(budgetKey)
		userKeys.Set(bruteforce.AffinityBudgetHoldersRedisKey(budgetKey))
	}
}

// addAddressFlushKeys adds the per-address state that is not a bucket: the verification lease of every flushed ban
// network and the pass-through budget of the address's known network.
func addAddressFlushKeys(plan *bruteForceFlushPlan, cfg config.File, ipAddress string) {
	prefix := cfg.GetServer().GetRedis().GetPrefix()
	keys := make([]string, 0, len(plan.banTargets)+1)

	for _, target := range plan.banTargets {
		keys = append(keys, bruteforce.VerificationLeaseRedisKey(prefix, target.network))
	}

	if network := bruteforce.AffinityNetwork(cfg, ipAddress); network != "" {
		budgetKey := bruteforce.AffinityNetworkBudgetRedisKey(prefix, network)
		keys = append(keys, budgetKey, bruteforce.AffinityBudgetHoldersRedisKey(budgetKey))
	}

	plan.addUnlinkKeys(keys)
}

// rwpScopedIPs returns the raw address and, when IP scoping changes it, its RWP-scoped form. The raw form
// covers state written before the scoping was configured.
func rwpScopedIPs(scoper ipscoper.IPScoper, ip string) []string {
	scoped := scoper.Scope(ipscoper.ScopeRepeatingWrongPassword, ip)
	if scoped == ip {
		return []string{ip}
	}

	return []string{ip, scoped}
}

// addIPScopedUserKeys adds all IP-derived keys for an account.
//
// RWP windows are keyed by login identity: the account-mapping fields of the flushed login name for named
// logins, and the account names of the selected tenants for requests without a username.
func addIPScopedUserKeys(userKeys config.StringSet, deps restAdminDeps, prefix string, accountName string, ip string, loginIdentities []string) {
	cfg := deps.effectiveCfg()
	tenantAccounts := deps.tenants.Accounts(cfg, []string{accountName})
	rwpIdentities := append(slices.Clone(tenantAccounts), loginIdentities...)
	scoper := ipscoper.NewIPScoper().WithCfg(cfg)

	for _, scopedIP := range rwpScopedIPs(scoper, ip) {
		addPasswordHistoryKeys(userKeys, prefix, tenantAccounts, scopedIP)
		addRWPAllowanceKeys(userKeys, prefix, scopedIP, rwpIdentities)
	}

	addTolerationKeys(userKeys, prefix, scoper.Scope(ipscoper.ScopeTolerations, ip))
}

// addProtocolPositiveCacheKeys adds positive-cache keys for all configured protocols in the selected tenants.
func addProtocolPositiveCacheKeys(userKeys config.StringSet, cfg config.File, deps restAdminDeps, prefix string, accountName string) {
	keys := backend.PositiveCacheKeys(cfg, deps.tenants, deps.effectiveChannel(), prefix, backend.PositiveCacheProtocols(cfg), []string{accountName})
	for _, key := range keys.GetStringSlice() {
		userKeys.Set(key)
	}
}

// prepareRedisUserKeys generates a set of Redis keys related to the provided user and their IPs for cleanup or processing.
func prepareRedisUserKeys(ctx context.Context, deps restAdminDeps, guid string, accountName string, loginIdentities []string) ([]string, config.StringSet) {
	cfg := deps.effectiveCfg()
	logger := deps.effectiveLogger()

	ips, err := getIPsFromPWHistSet(ctx, deps, accountName)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Error while retrieving IPs from PW_HIST_SET",
			definitions.LogKeyError, err,
		)
	}

	userKeys := config.NewStringSet()
	prefix := cfg.GetServer().GetRedis().GetPrefix()

	addDefaultPositiveCacheKey(userKeys, deps, prefix, accountName)

	for _, ip := range ips {
		addIPScopedUserKeys(userKeys, deps, prefix, accountName, ip, loginIdentities)
	}

	addProtocolPositiveCacheKeys(userKeys, cfg, deps, prefix, accountName)

	return ips, userKeys
}

// removeUserFromCache removes the owned user-hash fields and the collected per-user keys in one pipeline.
// It returns the keys whose UNLINK removed data.
func removeUserFromCache(ctx context.Context, deps restAdminDeps, userCmd *admin.FlushUserCmd, userKeys config.StringSet, guid string, hashFields []string) []string {
	removedKeys := make([]string, 0)

	cfg := deps.effectiveCfg()
	logger := deps.effectiveLogger()
	redisClient := deps.effectiveRedis()

	prefix := cfg.GetServer().GetRedis().GetPrefix()

	// Increment write counter once for the whole pipeline execution
	defer stats.GetMetrics().GetRedisWriteCounter().Inc()

	keys := userKeys.GetStringSlice()
	sort.Strings(keys)

	pipe := redisClient.GetWriteHandle().Pipeline()
	hashCommands := queueUserHashRemoval(ctx, pipe, prefix, userCmd.User, hashFields)

	// Queue deletion of all user keys
	for _, userKey := range keys {
		// Use UNLINK to avoid blocking Redis on large keys
		pipe.Unlink(ctx, userKey)
	}

	cmds, err := pipe.Exec(ctx)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Error while flushing user keys",
			definitions.LogKeyError, err,
		)

		return removedKeys
	}

	return appendRemovedUserKeys(logger, guid, keys, cmds, hashCommands, removedKeys)
}

// queueUserHashRemoval queues the removal of the owned user-hash fields and returns the number of queued commands.
// Without owned fields nothing is queued: a tenant-restricted flush must not fall back to the bare-username field,
// which belongs to the default tenant.
func queueUserHashRemoval(ctx context.Context, pipe redis.Pipeliner, prefix string, username string, hashFields []string) int {
	if len(hashFields) == 0 {
		return 0
	}

	fields := append([]string(nil), hashFields...)

	sort.Strings(fields)
	pipe.HDel(ctx, rediscli.GetUserHashKey(prefix, username), fields...)

	return 1
}

// appendRemovedUserKeys appends keys whose Redis UNLINK result removed at least one key.
func appendRemovedUserKeys(logger *slog.Logger, guid string, keys []string, cmds []redis.Cmder, offset int, removedKeys []string) []string {
	for i, userKey := range keys {
		idx := i + offset
		if idx < 0 || idx >= len(cmds) {
			continue
		}

		intCmd, ok := cmds[idx].(*redis.IntCmd)
		if !ok {
			level.Error(logger).Log(
				definitions.LogKeyGUID, guid,
				definitions.LogKeyMsg, "Unexpected command type in pipeline result",
			)

			continue
		}

		if val, cerr := intCmd.Result(); cerr == nil && val > 0 {
			removedKeys = append(removedKeys, userKey)
			level.Info(logger).Log(definitions.LogKeyGUID, guid, "keys", userKey, "status", "flushed")
		}
	}

	return removedKeys
}

// sendCacheStatus sends a JSON response with the cache flush status, including user details and removed keys.
func sendCacheStatus(ctx *gin.Context, logger *slog.Logger, guid string, userCmd *admin.FlushUserCmd, statusMsg string, removedKeys []string) {
	level.Info(logger).Log(definitions.LogKeyGUID, guid, definitions.LogKeyMsg, statusMsg)

	sort.Strings(removedKeys)

	ctx.JSON(http.StatusOK, &restdto.Result{
		GUID:      guid,
		Object:    definitions.CatCache,
		Operation: definitions.ServFlush,
		Result: &admin.FlushUserCmdStatus{
			User:        userCmd.User,
			Tenant:      userCmd.Tenant,
			RemovedKeys: removedKeys,
			Status:      statusMsg,
		},
	})
}

func (deps restAdminDeps) HandleBruteForceFlush(ctx *gin.Context) {
	deps = deps.withBruteForceFlushAudit(ctx, pluginapi.BruteForceReleaseAdminFlush)

	var (
		removedKeys []string
		err         error
	)

	guid := ctx.GetString(definitions.CtxGUIDKey)
	logger := deps.effectiveLogger()

	level.Info(logger).Log(definitions.LogKeyGUID, guid, definitions.CatBruteForce, definitions.ServFlush)

	ipCmd := &bf.FlushRuleCmd{}

	if err = ctx.ShouldBindJSON(ipCmd); err != nil {
		HandleJSONError(ctx, err)

		return
	}

	level.Info(logger).Log(definitions.LogKeyGUID, guid, "ip_address", ipCmd.IPAddress)

	_, removedKeys, err = processBruteForceRules(ctx, deps, ipCmd, guid)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Error while flushing brute force rules",
			definitions.LogKeyError, err,
		)
		ctx.AbortWithStatus(http.StatusInternalServerError)

		return
	}

	statusMsg := fmt.Sprintf("%d keys flushed", len(removedKeys))

	if len(removedKeys) == 0 {
		statusMsg = "not flushed"
	}

	level.Info(logger).Log(definitions.LogKeyGUID, guid, definitions.LogKeyMsg, statusMsg)

	sort.Strings(removedKeys)

	ctx.JSON(http.StatusOK, &restdto.Result{
		GUID:      guid,
		Object:    definitions.CatBruteForce,
		Operation: definitions.ServFlush,
		Result: &bf.FlushRuleCmdStatus{
			IPAddress:   ipCmd.IPAddress,
			RuleName:    ipCmd.RuleName,
			Protocol:    ipCmd.Protocol,
			OIDCCID:     ipCmd.OIDCCID,
			RemovedKeys: removedKeys,
			Status:      statusMsg,
		},
	})
}

// --- Async job infrastructure ---

const (
	jobStatusQueued     = "QUEUED"
	jobStatusInProgress = "INPROGRESS"
	jobStatusDone       = "DONE"
	jobStatusError      = "ERROR"
)

type asyncJobState string

type asyncJobEvent string

const (
	asyncJobStateQueued     asyncJobState = jobStatusQueued
	asyncJobStateInProgress asyncJobState = jobStatusInProgress
	asyncJobStateDone       asyncJobState = jobStatusDone
	asyncJobStateError      asyncJobState = jobStatusError
)

const (
	asyncJobEventStart   asyncJobEvent = "start"
	asyncJobEventSucceed asyncJobEvent = "succeed"
	asyncJobEventFail    asyncJobEvent = "fail"
)

const (
	asyncJobFieldCreatedAt   = "createdAt"
	asyncJobFieldFinishedAt  = "finishedAt"
	asyncJobFieldJobID       = "jobId"
	asyncJobFieldResultCount = "resultCount"
	asyncJobFieldStartedAt   = "startedAt"
	asyncJobFieldStatus      = "status"
)

var errAsyncJobNotFound = stderrors.New("async job not found")

// Test seams for determinism and stubbing in unit tests.
// They preserve default behavior in production builds but can be overridden in tests.
var (
	genJobID             = generateJobID
	asyncStarterWithDeps = startAsync
	nowFunc              = time.Now
)

type asyncJobDeps struct {
	Cfg    config.File
	Logger *slog.Logger
	Redis  rediscli.Client
}

func (deps asyncJobDeps) validate() error {
	if deps.Cfg == nil {
		return fmt.Errorf("config is nil")
	}

	if deps.Logger == nil {
		return fmt.Errorf("logger is nil")
	}

	if deps.Redis == nil {
		return fmt.Errorf("redis client is nil")
	}

	return nil
}

func asyncJobKey(cfg config.File, jobID string) string {
	var sb strings.Builder

	sb.WriteString(cfg.GetServer().GetRedis().GetPrefix())
	sb.WriteString("async:job:")
	sb.WriteString(jobID)

	return sb.String()
}

func nextAsyncJobState(current asyncJobState, event asyncJobEvent) (asyncJobState, error) {
	switch current {
	case asyncJobStateQueued:
		if event == asyncJobEventStart {
			return asyncJobStateInProgress, nil
		}
	case asyncJobStateInProgress:
		switch event {
		case asyncJobEventSucceed:
			return asyncJobStateDone, nil
		case asyncJobEventFail:
			return asyncJobStateError, nil
		}
	}

	return "", fmt.Errorf("invalid async job transition: state=%s event=%s", current, event)
}

func applyAsyncJobTransition(
	ctx context.Context,
	deps asyncJobDeps,
	jobID string,
	event asyncJobEvent,
	fields map[string]any,
) (asyncJobState, error) {
	key := asyncJobKey(deps.Cfg, jobID)

	var nextState asyncJobState

	for range 3 {
		err := deps.Redis.GetWriteHandle().Watch(ctx, func(tx *redis.Tx) error {
			status, err := tx.HGet(ctx, key, "status").Result()
			if err != nil {
				if stderrors.Is(err, redis.Nil) {
					return errAsyncJobNotFound
				}

				return err
			}

			nextState, err = nextAsyncJobState(asyncJobState(status), event)
			if err != nil {
				return err
			}

			updates := make(map[string]any, len(fields)+1)
			updates["status"] = string(nextState)

			maps.Copy(updates, fields)

			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.HSet(ctx, key, updates)

				return nil
			})

			return err
		}, key)
		if err == nil {
			stats.GetMetrics().GetRedisWriteCounter().Inc()

			return nextState, nil
		}

		if stderrors.Is(err, redis.TxFailedErr) {
			continue
		}

		return "", err
	}

	return "", fmt.Errorf("async job transition failed due to concurrent updates: job=%s event=%s", jobID, event)
}

// generateJobID creates a random URL-safe identifier.
func generateJobID() string {
	// Generate a 16-byte random ID encoded as hex with a time prefix for debugging order
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	}

	return fmt.Sprintf("%d-%s", time.Now().UTC().UnixNano(), hex.EncodeToString(b))
}

// createAsyncJob persists a new job with QUEUED status and TTL.
func createAsyncJob(ctx context.Context, jobType string, deps asyncJobDeps) (string, error) {
	if err := deps.validate(); err != nil {
		return "", err
	}

	// Capture the time source once to avoid races in tests that temporarily override `nowFunc`.
	now := nowFunc

	jobID := genJobID()
	key := asyncJobKey(deps.Cfg, jobID)

	defer stats.GetMetrics().GetRedisWriteCounter().Inc()

	// Use ordered field/values to make unit testing with redismock deterministic
	if _, err := deps.Redis.GetWriteHandle().HSet(
		ctx,
		key,
		"status", jobStatusQueued,
		"type", jobType,
		asyncJobFieldCreatedAt, now().UTC().Format(time.RFC3339Nano),
		asyncJobFieldResultCount, 0,
	).Result(); err != nil {
		return "", err
	}

	// Apply TTL (reuse NegCacheTTL if no dedicated TTL exists)
	_, _ = deps.Redis.GetWriteHandle().Expire(ctx, key, deps.Cfg.GetServer().Redis.NegCacheTTL).Result()

	stats.GetMetrics().GetRedisWriteCounter().Inc()

	return jobID, nil
}

// startAsync runs fn in a background goroutine using the service root context.
func startAsync(deps asyncJobDeps, jobID string, guid string, fn func(context.Context) (int, []string, error)) {
	if err := deps.validate(); err != nil {
		level.Error(deps.Logger).Log(definitions.LogKeyGUID, guid, definitions.LogKeyMsg, "async job misconfigured", definitions.LogKeyError, err)

		return
	}

	// Capture the time source before the goroutine starts so callers may safely restore test overrides after return.
	now := nowFunc

	go func() {
		base := svcctx.Get()

		// Mark INPROGRESS
		if _, err := applyAsyncJobTransition(base, deps, jobID, asyncJobEventStart, map[string]any{
			asyncJobFieldStartedAt: now().UTC().Format(time.RFC3339Nano),
		}); err != nil {
			level.Error(deps.Logger).Log(
				definitions.LogKeyGUID, guid,
				definitions.LogKeyMsg, "async job start transition failed",
				asyncJobFieldJobID, jobID,
				definitions.LogKeyError, err,
			)

			return
		}

		// Execute task
		count, _, err := fn(base)

		// Persist final state
		updates := map[string]any{
			asyncJobFieldFinishedAt:  now().UTC().Format(time.RFC3339Nano),
			asyncJobFieldResultCount: count,
		}

		key := asyncJobKey(deps.Cfg, jobID)

		event := asyncJobEventSucceed
		if err != nil {
			event = asyncJobEventFail
			updates[policyAttributeSuffixError] = err.Error()
			level.Error(deps.Logger).Log(definitions.LogKeyGUID, guid, definitions.LogKeyMsg, "async job failed", definitions.LogKeyError, err)
		}

		if _, transitionErr := applyAsyncJobTransition(base, deps, jobID, event, updates); transitionErr != nil {
			level.Error(deps.Logger).Log(
				definitions.LogKeyGUID, guid,
				definitions.LogKeyMsg, "async job completion transition failed",
				asyncJobFieldJobID, jobID,
				definitions.LogKeyError, transitionErr,
			)

			return
		}

		_, _ = deps.Redis.GetWriteHandle().Expire(base, key, deps.Cfg.GetServer().Redis.NegCacheTTL).Result()

		stats.GetMetrics().GetRedisWriteCounter().Inc()
	}()
}

// NewAsyncJobStatusHandler constructs a Gin handler for querying async job status
// using injected dependencies.
func NewAsyncJobStatusHandler(cfg config.File, logger *slog.Logger, redisClient rediscli.Client) gin.HandlerFunc {
	deps := asyncJobDeps{Cfg: cfg, Logger: logger, Redis: redisClient}

	return func(ctx *gin.Context) {
		deps.HandleAsyncJobStatus(ctx)
	}
}

func (deps asyncJobDeps) HandleAsyncJobStatus(ctx *gin.Context) {
	guid := ctx.GetString(definitions.CtxGUIDKey)

	if err := deps.validate(); err != nil {
		level.Error(deps.Logger).Log(definitions.LogKeyGUID, guid, definitions.LogKeyMsg, "async job status misconfigured", definitions.LogKeyError, err)
		ctx.AbortWithStatus(http.StatusInternalServerError)

		return
	}

	jobID := ctx.Param(asyncJobFieldJobID)
	key := asyncJobKey(deps.Cfg, jobID)

	defer stats.GetMetrics().GetRedisReadCounter().Inc()

	data, err := deps.Redis.GetReadHandle().HGetAll(ctx.Request.Context(), key).Result()
	if err != nil || len(data) == 0 {
		ctx.AbortWithStatus(http.StatusNotFound)

		return
	}

	ctx.JSON(http.StatusOK, &restdto.Result{
		GUID:      guid,
		Object:    "async",
		Operation: asyncJobFieldStatus,
		Result: gin.H{
			asyncJobFieldJobID:         jobID,
			asyncJobFieldStatus:        data[asyncJobFieldStatus],
			"type":                     data["type"],
			asyncJobFieldCreatedAt:     data[asyncJobFieldCreatedAt],
			asyncJobFieldStartedAt:     data[asyncJobFieldStartedAt],
			asyncJobFieldFinishedAt:    data[asyncJobFieldFinishedAt],
			asyncJobFieldResultCount:   data[asyncJobFieldResultCount],
			policyAttributeSuffixError: data[policyAttributeSuffixError],
		},
	})
}

// NewUserFlushAsyncHandler constructs a Gin handler for the async user cache flush endpoint
// using injected dependencies.
func NewUserFlushAsyncHandler(cfg config.File, logger *slog.Logger, redisClient rediscli.Client, tokenFlusher ...TokenFlusher) gin.HandlerFunc {
	return NewUserFlushAsyncHandlerWithEvents(cfg, logger, redisClient, nil, tokenFlusher...)
}

// NewUserFlushAsyncHandlerWithEvents constructs the async user flush handler that reports released bans.
func NewUserFlushAsyncHandlerWithEvents(
	cfg config.File,
	logger *slog.Logger,
	redisClient rediscli.Client,
	events bruteforce.EventEmitter,
	tokenFlusher ...TokenFlusher,
) gin.HandlerFunc {
	deps := newUserFlushDeps(cfg, logger, redisClient, events, tokenFlusher...)

	return func(ctx *gin.Context) {
		deps.HandleUserFlushAsync(ctx)
	}
}

func (deps restAdminDeps) HandleUserFlushAsync(ctx *gin.Context) {
	deps = deps.withBruteForceFlushAudit(ctx, pluginapi.BruteForceReleaseUserFlush)
	guid := ctx.GetString(definitions.CtxGUIDKey)
	userCmd := &admin.FlushUserCmd{}
	logger := deps.effectiveLogger()

	if err := ctx.ShouldBindJSON(userCmd); err != nil {
		HandleJSONError(ctx, err)

		return
	}

	deps, selected := deps.withTenantSelection(ctx, userCmd.Tenant)
	if !selected {
		return
	}

	jobDeps := asyncJobDeps{Cfg: deps.Cfg, Logger: deps.Logger, Redis: deps.Redis}

	jobID, err := createAsyncJob(ctx.Request.Context(), "CACHE_FLUSH", jobDeps)
	if err != nil {
		ctx.AbortWithStatus(http.StatusInternalServerError)

		return
	}

	asyncStarterWithDeps(jobDeps, jobID, guid, func(base context.Context) (int, []string, error) {
		gctx := &gin.Context{}
		gctx.Request = ctx.Request.Clone(base)
		removedKeys, _ := processFlushCache(gctx, deps, userCmd, guid)
		if len(gctx.Errors) > 0 {
			return len(removedKeys), removedKeys, gctx.Errors.Last().Err
		}

		return len(removedKeys), removedKeys, nil
	})

	level.Debug(logger).Log(definitions.LogKeyGUID, guid, definitions.LogKeyMsg, "async cache flush enqueued", asyncJobFieldJobID, jobID)

	ctx.JSON(http.StatusAccepted, &restdto.Result{
		GUID:      guid,
		Object:    definitions.CatCache,
		Operation: definitions.ServFlush + "_async",
		Result: gin.H{
			asyncJobFieldJobID:  jobID,
			asyncJobFieldStatus: jobStatusQueued,
		},
	})
}

func (deps restAdminDeps) HandleBruteForceRuleFlushAsync(ctx *gin.Context) {
	deps = deps.withBruteForceFlushAudit(ctx, pluginapi.BruteForceReleaseAdminFlush)
	guid := ctx.GetString(definitions.CtxGUIDKey)
	ipCmd := &bf.FlushRuleCmd{}

	if err := ctx.ShouldBindJSON(ipCmd); err != nil {
		HandleJSONError(ctx, err)

		return
	}

	jobDeps := asyncJobDeps{Cfg: deps.Cfg, Logger: deps.Logger, Redis: deps.Redis}

	jobID, err := createAsyncJob(ctx.Request.Context(), "BF_FLUSH", jobDeps)
	if err != nil {
		ctx.AbortWithStatus(http.StatusInternalServerError)

		return
	}

	startAsync(jobDeps, jobID, guid, func(base context.Context) (int, []string, error) {
		gctx := &gin.Context{}
		gctx.Request = ctx.Request.Clone(base)
		_, removed, err := processBruteForceRules(gctx, deps, ipCmd, guid)

		return len(removed), removed, err
	})

	ctx.JSON(http.StatusAccepted, &restdto.Result{
		GUID:      guid,
		Object:    definitions.CatBruteForce,
		Operation: definitions.ServFlush + "_async",
		Result: gin.H{
			asyncJobFieldJobID: jobID,
			"status":           jobStatusQueued,
		},
	})
}

// createBucketManager builds the bucket manager of one protocol, OIDC client and tenant combination of a flush. An
// empty tenant is the default tenant.
func createBucketManager(ctx context.Context, deps restAdminDeps, guid string, ipAddress string, protocol string, oidcCID string, tenant string) bruteforce.BucketManager {
	cfg := deps.effectiveCfg()
	logger := deps.effectiveLogger()
	redisClient := deps.effectiveRedis()

	bm := bruteforce.NewBucketManagerWithDeps(ctx, guid, ipAddress, bruteforce.BucketManagerDeps{
		Cfg:    cfg,
		Logger: logger,
		Redis:  redisClient,
		Tenant: tenant,
	})

	// Set the protocol if specified
	if protocol != "" {
		bm = bm.WithProtocol(protocol)
	}

	// Set the OIDC Client ID if specified
	if oidcCID != "" {
		bm = bm.WithOIDCCID(oidcCID)
	}

	return bm
}

// isRuleApplicable determines if a brute force rule is applicable based on IP version and rule name criteria.
func isRuleApplicable(r config.BruteForceRule, isIPv4 bool, cmd *bf.FlushRuleCmd) bool {
	if r.IPv4 != isIPv4 {
		return false
	}

	return cmd.RuleName == "*" || r.Name == cmd.RuleName
}

type bruteForceBanFlushTarget struct {
	rule     *config.BruteForceRule
	key      string
	network  string
	ruleName string
}

// storedRule returns the rule a selective flush verified as the ban value; a wildcard flush does not read it.
func (t bruteForceBanFlushTarget) storedRule() string {
	if t.ruleName == "*" {
		return ""
	}

	return t.ruleName
}

type bruteForceFlushPlan struct {
	banTargets    map[string]bruteForceBanFlushTarget
	bucketTargets map[string]bruteForceBucketFlushTarget
	bucketKeys    config.StringSet
}

func newBruteForceFlushPlan() *bruteForceFlushPlan {
	return &bruteForceFlushPlan{
		banTargets:    make(map[string]bruteForceBanFlushTarget),
		bucketTargets: make(map[string]bruteForceBucketFlushTarget),
		bucketKeys:    config.NewStringSet(),
	}
}

func (plan *bruteForceFlushPlan) addBanTarget(target bruteForceBanFlushTarget) {
	if target.key == "" || target.network == "" {
		return
	}

	existing, found := plan.banTargets[target.key]
	if !found || (existing.ruleName != "*" && target.ruleName == "*") {
		plan.banTargets[target.key] = target
	}
}

// addUnlinkKeys adds keys that the flush unlinks in one pipeline: bucket windows and seals, toleration sets,
// verification leases, and affinity budgets.
func (plan *bruteForceFlushPlan) addUnlinkKeys(keys []string) {
	for _, key := range keys {
		if key == "" {
			continue
		}

		plan.bucketKeys.Set(key)
	}
}

// collectBruteForceBanTarget adds the ban of the rule network and returns that network.
func collectBruteForceBanTarget(plan *bruteForceFlushPlan, bm bruteforce.BucketManager, rule *config.BruteForceRule, ruleName string) (string, error) {
	banKey, network, err := bm.GetBruteForceBanRedisKey(rule)
	if err != nil {
		return "", err
	}

	plan.addBanTarget(bruteForceBanFlushTarget{
		rule:     rule,
		key:      banKey,
		network:  network,
		ruleName: ruleName,
	})

	return network, nil
}

// collectBruteForceFlushTargets adds the ban of the rule network and the bucket windows and seal of the bucket manager's
// protocol, OIDC client and tenant combination.
func collectBruteForceFlushTargets(plan *bruteForceFlushPlan, bm bruteforce.BucketManager, rule *config.BruteForceRule, ruleName string) error {
	network, err := collectBruteForceBanTarget(plan, bm, rule, ruleName)
	if err != nil {
		return err
	}

	bucketKeys := bm.GetBucketKeys(rule)
	plan.addUnlinkKeys(bucketKeys)

	// A flushed bucket starts over, so it must not stay frozen by the seal of the ban it triggered.
	plan.addUnlinkKeys([]string{bm.GetBucketSealKey(rule)})

	for _, key := range bucketKeys {
		if _, found := plan.bucketTargets[key]; !found && key != "" {
			plan.bucketTargets[key] = bruteForceBucketFlushTarget{rule: rule, network: network}
		}
	}

	return nil
}

// bruteForceFlushTenants returns the tenants whose buckets of rule a flush covers. A rule without a tenant filter
// keeps one global bucket, named here by the empty tenant. A tenant-filtered rule has one bucket per filtered tenant;
// the flush covers those the request selected, which may be none.
func bruteForceFlushTenants(rule *config.BruteForceRule, selection accountcache.TenantSelection) []string {
	filter := rule.GetFilterByTenant()
	if len(filter) == 0 {
		return []string{""}
	}

	tenants := make([]string, 0, len(filter))

	for _, tenant := range filter {
		if selection.Includes(tenant) {
			tenants = append(tenants, tenant)
		}
	}

	return tenants
}

// collectBruteForceRuleTargets collects the ban and bucket keys of one rule for every tenant the flush covers: the
// exact combination the request names and every combination derived from the rule filters. A rule that counts only
// for tenants outside the selection keeps its buckets; the flush still removes the global ban of its network.
func collectBruteForceRuleTargets(plan *bruteForceFlushPlan, ctx *gin.Context, deps restAdminDeps, guid string, cmd *bf.FlushRuleCmd, rule *config.BruteForceRule) error {
	tenants := bruteForceFlushTenants(rule, deps.tenants)
	if len(tenants) == 0 {
		bm := createBucketManager(ctx.Request.Context(), deps, guid, cmd.IPAddress, cmd.Protocol, cmd.OIDCCID, "")
		_, err := collectBruteForceBanTarget(plan, bm, rule, cmd.RuleName)

		return err
	}

	for _, tenant := range tenants {
		bm := createBucketManager(ctx.Request.Context(), deps, guid, cmd.IPAddress, cmd.Protocol, cmd.OIDCCID, tenant)
		if err := collectBruteForceFlushTargets(plan, bm, rule, cmd.RuleName); err != nil {
			return err
		}

		if err := collectBruteForceCombinations(plan, ctx, deps, guid, cmd, rule, tenant); err != nil {
			return err
		}
	}

	return nil
}

// collectBruteForceCombinations collects combinations of protocols and OIDC Client IDs defined in a brute force rule
// for the buckets of one tenant.
func collectBruteForceCombinations(plan *bruteForceFlushPlan, ctx *gin.Context, deps restAdminDeps, guid string, cmd *bf.FlushRuleCmd, rule *config.BruteForceRule, tenant string) error {
	cfg := deps.effectiveCfg()

	// 1) Cartesian product of FilterByProtocol × FilterByOIDCCID
	for _, proto := range rule.FilterByProtocol {
		oidcCids := rule.FilterByOIDCCID
		if len(oidcCids) == 0 {
			oidcCids = []string{""} // protocol-only variant
		}

		for _, cid := range oidcCids {
			bm := createBucketManager(ctx.Request.Context(), deps, guid, cmd.IPAddress, proto, cid, tenant)

			if err := collectBruteForceFlushTargets(plan, bm, rule, cmd.RuleName); err != nil {
				return err
			}
		}
	}

	// 2) OIDC-CID only (when no protocol filters are present)
	if len(rule.FilterByProtocol) == 0 {
		for _, cid := range rule.FilterByOIDCCID {
			bm := createBucketManager(ctx.Request.Context(), deps, guid, cmd.IPAddress, "", cid, tenant)

			if err := collectBruteForceFlushTargets(plan, bm, rule, cmd.RuleName); err != nil {
				return err
			}
		}
	}

	// 3) Safety net: iterate over every configured protocol
	for _, proto := range cfg.GetAllProtocols() {
		bm := createBucketManager(ctx.Request.Context(), deps, guid, cmd.IPAddress, proto, "", tenant)

		if err := collectBruteForceFlushTargets(plan, bm, rule, cmd.RuleName); err != nil {
			return err
		}
	}

	return nil
}

func sortBruteForceBanTargets(targets map[string]bruteForceBanFlushTarget) []bruteForceBanFlushTarget {
	keys := make([]string, 0, len(targets))
	for key := range targets {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	sortedTargets := make([]bruteForceBanFlushTarget, 0, len(keys))
	for _, key := range keys {
		sortedTargets = append(sortedTargets, targets[key])
	}

	return sortedTargets
}

// bulkUnlink removes all provided keys using a single write pipeline with UNLINK.
// Returns the subset of keys that were actually removed.
func bulkUnlink(ctx context.Context, deps restAdminDeps, guid string, keys []string) ([]string, error) {
	if len(keys) == 0 {
		return nil, nil
	}

	logger := deps.effectiveLogger()
	cfg := deps.effectiveCfg()
	redisClient := deps.effectiveRedis()

	defer stats.GetMetrics().GetRedisWriteCounter().Inc()

	pipe := redisClient.GetWriteHandle().Pipeline()
	for _, k := range keys {
		pipe.Unlink(ctx, k)
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, cfg)
	defer cancel()

	// A failed pipeline can still have removed some keys; those are returned with the error so callers report them.
	cmds, err := pipe.Exec(dCtx)

	removed := make([]string, 0, len(keys))
	for i, k := range keys {
		if i < len(cmds) {
			if intCmd, ok := cmds[i].(*redis.IntCmd); ok {
				if n, resultErr := intCmd.Result(); resultErr == nil && n > 0 {
					removed = append(removed, k)
					level.Info(logger).Log(definitions.LogKeyGUID, guid, "key", k, "status", "flushed")
				}
			}
		}
	}

	return removed, err
}

func removeBruteForceBansFromIndex(ctx context.Context, deps restAdminDeps, guid string, removedTargets []bruteForceBanFlushTarget) {
	if len(removedTargets) == 0 {
		return
	}

	cfg := deps.effectiveCfg()
	logger := deps.effectiveLogger()
	redisClient := deps.effectiveRedis()
	prefix := cfg.GetServer().GetRedis().GetPrefix()

	pipe := redisClient.GetWriteHandle().Pipeline()

	for _, target := range removedTargets {
		shardKey := rediscli.GetBruteForceBanIndexShardKey(prefix, rediscli.GetBanIndexShard(target.network))
		pipe.ZRem(ctx, shardKey, target.network)
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, cfg)
	defer cancel()

	if _, err := pipe.Exec(dCtx); err != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Error removing networks from brute force ban index ZSET",
			definitions.LogKeyError, err,
		)

		return
	}

	stats.GetMetrics().GetRedisWriteCounter().Inc()
}

func bulkDeleteBruteForceBanTargets(ctx context.Context, deps restAdminDeps, guid string, targets []bruteForceBanFlushTarget) ([]string, error) {
	if len(targets) == 0 {
		return nil, nil
	}

	logger := deps.effectiveLogger()
	cfg := deps.effectiveCfg()
	redisClient := deps.effectiveRedis()

	pipe := redisClient.GetWriteHandle().Pipeline()
	for _, target := range targets {
		pipe.Del(ctx, target.key)
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, cfg)
	defer cancel()

	// A failed pipeline can still have deleted some bans; those are returned with the error so callers report them.
	cmds, err := pipe.Exec(dCtx)

	stats.GetMetrics().GetRedisWriteCounter().Inc()

	removed := make([]string, 0, len(targets))
	removedTargets := make([]bruteForceBanFlushTarget, 0, len(targets))

	for index, target := range targets {
		if index >= len(cmds) {
			continue
		}

		intCmd, ok := cmds[index].(*redis.IntCmd)
		if !ok {
			continue
		}

		if removedCount, resultErr := intCmd.Result(); resultErr == nil && removedCount > 0 {
			removed = append(removed, target.key)
			removedTargets = append(removedTargets, target)
			_ = level.Info(logger).Log(definitions.LogKeyGUID, guid, "key", target.key, "status", "flushed")
		}
	}

	removeBruteForceBansFromIndex(ctx, deps, guid, removedTargets)

	return removed, err
}

func deleteMatchingBruteForceBanTargets(ctx context.Context, deps restAdminDeps, guid string, targets []bruteForceBanFlushTarget) ([]string, error) {
	if len(targets) == 0 {
		return nil, nil
	}

	cfg := deps.effectiveCfg()
	redisClient := deps.effectiveRedis()

	pipe := redisClient.GetReadHandle().Pipeline()
	for _, target := range targets {
		pipe.Get(ctx, target.key)
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, cfg)
	defer cancel()

	cmds, err := pipe.Exec(dCtx)
	if err != nil && !stderrors.Is(err, redis.Nil) {
		return nil, err
	}

	stats.GetMetrics().GetRedisReadCounter().Inc()

	deleteTargets := make([]bruteForceBanFlushTarget, 0, len(targets))
	for index, target := range targets {
		if index >= len(cmds) {
			continue
		}

		stringCmd, ok := cmds[index].(*redis.StringCmd)
		if !ok {
			continue
		}

		current, resultErr := stringCmd.Result()
		if stderrors.Is(resultErr, redis.Nil) {
			continue
		}

		if resultErr != nil {
			return nil, resultErr
		}

		if current == target.ruleName {
			deleteTargets = append(deleteTargets, target)
		}
	}

	return bulkDeleteBruteForceBanTargets(ctx, deps, guid, deleteTargets)
}

func flushBruteForceBanTargets(ctx context.Context, deps restAdminDeps, guid string, targets map[string]bruteForceBanFlushTarget) ([]string, error) {
	if len(targets) == 0 {
		return nil, nil
	}

	sortedTargets := sortBruteForceBanTargets(targets)
	wildcardTargets := make([]bruteForceBanFlushTarget, 0, len(sortedTargets))
	selectiveTargets := make([]bruteForceBanFlushTarget, 0, len(sortedTargets))

	for _, target := range sortedTargets {
		if target.ruleName == "*" {
			wildcardTargets = append(wildcardTargets, target)
		} else {
			selectiveTargets = append(selectiveTargets, target)
		}
	}

	removed, err := bulkDeleteBruteForceBanTargets(ctx, deps, guid, wildcardTargets)
	if err != nil {
		return removed, err
	}

	removedSelective, err := deleteMatchingBruteForceBanTargets(ctx, deps, guid, selectiveTargets)

	return append(removed, removedSelective...), err
}

// executeBruteForceFlushPlan deletes the planned bans and counters. On error it still returns every key that was
// removed before the failure, so the caller can report releases that really happened.
func executeBruteForceFlushPlan(ctx context.Context, deps restAdminDeps, guid string, plan *bruteForceFlushPlan) ([]string, error) {
	removed, err := flushBruteForceBanTargets(ctx, deps, guid, plan.banTargets)
	if err != nil {
		return removed, err
	}

	bucketKeys := plan.bucketKeys.GetStringSlice()
	sort.Strings(bucketKeys)

	removedBucketKeys, err := bulkUnlink(ctx, deps, guid, bucketKeys)

	return append(removed, removedBucketKeys...), err
}

// processBruteForceRules processes and flushes brute force rules based on the provided command and context.
// It evaluates rule applicability, flushes matched rules, and removes derived and tolerable combinations.
func processBruteForceRules(ctx *gin.Context, deps restAdminDeps, cmd *bf.FlushRuleCmd, guid string) (hadError bool, removed []string, err error) {
	cfg := deps.effectiveCfg()
	plan := newBruteForceFlushPlan()

	// Detect address family once – saves many To4() calls later
	ip := net.ParseIP(cmd.IPAddress)
	isIPv4 := ip.To4() != nil

	// Phase 1: pre-filter rules that could possibly match
	for _, rule := range cfg.GetBruteForceRules() {
		if !isRuleApplicable(rule, isIPv4, cmd) {
			continue
		}

		// Phases 2 and 3: flush the exact combination given by the user and all derived combinations (rule filters +
		// safety net) for every covered tenant
		if err = collectBruteForceRuleTargets(plan, ctx, deps, guid, cmd, &rule); err != nil {
			return true, nil, err
		}
	}

	// Phase 4: always drop the toleration keys of the scoped IP, the verification leases, and the pass-through
	// network budget in the same pipeline
	scopedTol := ipscoper.NewIPScoper().WithCfg(cfg).Scope(ipscoper.ScopeTolerations, cmd.IPAddress)
	plan.addUnlinkKeys(tolerate.RedisKeys(cfg.GetServer().GetRedis().GetPrefix(), scopedTol))
	addAddressFlushKeys(plan, cfg, cmd.IPAddress)

	removed, err = executeBruteForceFlushPlan(ctx.Request.Context(), deps, guid, plan)
	reportBruteForceFlush(ctx.Request.Context(), deps, plan, removed)

	if err != nil {
		return true, nil, err
	}

	return false, removed, nil
}
