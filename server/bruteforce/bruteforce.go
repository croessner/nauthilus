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

// Package bruteforce provides bruteforce functionality.
package bruteforce

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	errors2 "errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/bruteforce/l1"
	"github.com/croessner/nauthilus/v4/server/bruteforce/tolerate"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/ipscoper"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"

	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/dspinhirne/netaddr-go"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/singleflight"
)

const (
	ipFamilyIPv4    = "ipv4"
	ipFamilyIPv6    = "ipv6"
	ipFamilyUnknown = "unknown"
)

const (
	// slidingWindowCounterScriptName is the Lua script that reads and increments bucket counters.
	slidingWindowCounterScriptName = "SlidingWindowCounter"

	// rwpCheckScriptName is the RWP check script that joins the pre-authentication pipeline. It does not
	// record the password hash, but it trims expired window entries with ZREMRANGEBYSCORE and therefore
	// runs on the write handle.
	rwpCheckScriptName = "RWPSlidingWindowCheck"

	// addToSetAndExpireLimitScriptName is the Lua script that stores failed password hashes in bounded sets.
	addToSetAndExpireLimitScriptName = "AddToSetAndExpireLimit"
)

// containsString reports whether s is present in the slice.
// Kept unexported and simple to avoid allocations and stay DRY for common membership checks.
func containsString(ss []string, s string) bool {
	return slices.Contains(ss, s)
}

// BlockMessage is the payload for Pub/Sub global synchronization.
type BlockMessage struct {
	Key   string `json:"key"`
	Rule  string `json:"rule"`
	Block bool   `json:"block"`
}

// UpdateL1Cache updates the local L1 decision engine with a global decision.
func UpdateL1Cache(ctx context.Context, key string, block bool, rule string) {
	l1.GetEngine().Set(ctx, key, l1.Decision{Blocked: block, Rule: rule}, 0)
}

// BroadcastBlock sends a block event to all Nauthilus instances via Redis Pub/Sub.
func BroadcastBlock(ctx context.Context, redisClient rediscli.Client, cfg config.File, key string, rule string) {
	msg := BlockMessage{
		Key:   key,
		Rule:  rule,
		Block: true,
	}

	payload, err := json.Marshal(msg)
	if err != nil {
		return
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, cfg)
	defer cancel()

	redisClient.GetWriteHandle().Publish(dCtx, definitions.RedisBFBlocksChannel, payload)
}

// BucketManager defines an interface for managing brute force and password history buckets in a system.
type BucketManager interface {
	// GetLoginAttempts returns the number of login attempts monitored by the bucket manager as an unsigned integer.
	GetLoginAttempts() uint

	// GetPasswordsAccountSeen returns the number of accounts for which passwords have been tracked or seen.
	GetPasswordsAccountSeen() uint

	// GetPasswordsTotalSeen retrieves the total number of unique passwords encountered across all accounts.
	GetPasswordsTotalSeen() uint

	// GetBruteForceError returns the last storage error encountered by this request.
	GetBruteForceError() error

	// GetEnvironmentName returns the name "brute_force" if the system triggered.
	GetEnvironmentName() string

	// GetBruteForceName retrieves the name associated with the specific brute force bucket that triggered.
	GetBruteForceName() string

	// GetBruteForceCounter returns a map containing brute force detection counters associated with specific criteria or keys.
	GetBruteForceCounter() map[string]uint

	// GetBucketPolicyFacts returns the last collected policy facts for configured brute-force buckets.
	GetBucketPolicyFacts() []BucketPolicyFact

	// GetTolerationPolicyFact returns the last collected toleration policy fact.
	GetTolerationPolicyFact() tolerate.PolicyFact

	// CollectBucketPolicyFacts reads current bucket state for policy evaluation without modifying counters.
	CollectBucketPolicyFacts(rules []config.BruteForceRule) ([]BucketPolicyFact, error)

	// GetBruteForceBucketRedisKey generates and returns the Redis key for tracking the brute force bucket associated with the given rule.
	GetBruteForceBucketRedisKey(rule *config.BruteForceRule) (key string)

	// GetBruteForceBanRedisKey returns the Redis ban key and normalized network for a rule.
	GetBruteForceBanRedisKey(rule *config.BruteForceRule) (key string, network string, err error)

	// GetBucketKeys returns all Redis keys associated with a brute force rule (e.g. for flushing).
	GetBucketKeys(rule *config.BruteForceRule) []string

	// GetBucketSealKey returns the key that freezes the rule's bucket while the ban it triggered is active, so a flush
	// can let the bucket count again.
	GetBucketSealKey(rule *config.BruteForceRule) string

	// GetSlidingWindowKeys returns the current and previous window keys for a rule.
	GetSlidingWindowKeys(rule *config.BruteForceRule, network *net.IPNet) (currentKey, prevKey string, weight float64)

	// WithUsername sets the username for the bucket manager, typically for tracking or processing account-specific data.
	WithUsername(username string) BucketManager

	// WithPassword sets the password for the current bucket manager instance.
	WithPassword(password secret.Value) BucketManager

	// WithAccountName sets the account name for the BucketManager instance and returns the updated BucketManager.
	WithAccountName(accountName string) BucketManager

	// WithProtocol sets the protocol for the BucketManager instance and returns the updated BucketManager.
	WithProtocol(protocol string) BucketManager

	// WithOIDCCID sets the OIDC Client ID for the BucketManager instance and returns the updated BucketManager.
	WithOIDCCID(oidcCID string) BucketManager

	// WithRWPDecision sets the RWP enforcement decision (true=enforce, false=RWP active).
	WithRWPDecision(enforce bool) BucketManager

	// LoadAllPasswordHistories retrieves password history metrics (counts and existence) for the current account and IP.
	LoadAllPasswordHistories()

	// CheckRepeatingBruteForcer evaluates if a repeating brute force attack is occurring based on the provided rules and IP network.
	// It returns whether processing should abort, if a rule is already triggered, and the index of the triggered rule.
	CheckRepeatingBruteForcer(rules []config.BruteForceRule, network **net.IPNet, message *string) (withError bool, alreadyTriggered bool, ruleNumber int)

	// CheckBucketOverLimit checks if any brute force rule is violated based on request data, updating the message if necessary.
	// It returns whether an error occurred, if a rule was triggered, and the rule number that was triggered (if any).
	CheckBucketOverLimit(rules []config.BruteForceRule, message *string) (withError bool, ruleTriggered bool, ruleNumber int)

	// ProcessBruteForce processes and evaluates whether a brute force rule should trigger an action based on given parameters.
	// It returns true if the brute force condition for the specified rule is met and properly handled, false otherwise.
	ProcessBruteForce(ruleTriggered, alreadyTriggered bool, rule *config.BruteForceRule, network *net.IPNet, message string, setter func()) bool

	// GetVerificationState reports the verification lease key this manager acquired for a request admitted through a
	// bucket over its limit without an active ban (empty without one; the holder releases it when the request ends),
	// and whether the request was rejected because another request held that lease.
	GetVerificationState() (lease string, busy bool)

	// ProcessPWHist processes the password history for a user and returns the associated account name.
	ProcessPWHist() (accountName string)

	// SaveBruteForceBucketCountersToRedis increments the counters of all given rules with one reputation read
	// and one script pipeline.
	SaveBruteForceBucketCountersToRedis(rules []config.BruteForceRule)

	// SaveBruteForceBucketCounterToRedis stores the current brute force bucket counter in Redis for the given rule.
	SaveBruteForceBucketCounterToRedis(rule *config.BruteForceRule)

	// SaveFailedPasswordCounterInRedis updates the Redis counter for failed password attempts for a specific user or session.
	SaveFailedPasswordCounterInRedis()

	// DeleteIPBruteForceRedis removes the Redis key associated with a brute force rule for a specific IP address.
	DeleteIPBruteForceRedis(rule *config.BruteForceRule, ruleName string) (removedKey string, err error)

	// IsIPAddressBlocked checks if an IP address is blocked due to triggering brute force rules and returns related buckets.
	IsIPAddressBlocked() (buckets []string, found bool)

	// PrepareNetcalc precomputes parsed IP, IP family and unique CIDR networks for active rules.
	// It is idempotent and safe to call multiple times.
	PrepareNetcalc(rules []config.BruteForceRule)

	// ShouldEnforceBucketUpdate determines whether brute force bucket counters should be increased.
	// It returns true if enforcement is needed (i.e., the password is NOT a repeating wrong password),
	// or false if the request should be tolerated (RWP detected).
	ShouldEnforceBucketUpdate() (bool, error)

	// CommitRWPSlidingWindow writes the current password hash into the RWP sliding window in Redis.
	// This must only be called after confirming that the rejection was due to a genuine authentication
	// failure, not a environment-based rejection (e.g., RBL) where the password was never verified.
	CommitRWPSlidingWindow() (bool, error)

	// PrefetchPreAuthState reads the RWP precheck, the cached ban state and the adaptive reputation for the
	// given active rules in one Redis round trip. An L1 block decision skips the prefetch. Later checks of the
	// same request consume the prefetched values instead of issuing their own reads.
	PrefetchPreAuthState(rules []config.BruteForceRule)
}

// BucketPolicyFact is the read-only policy view of one configured brute-force bucket.
type BucketPolicyFact struct {
	Name           string
	ClientNet      string
	Count          float64
	Limit          float64
	EffectiveLimit float64
	Remaining      float64
	Ratio          float64
	Period         time.Duration
	BanTime        time.Duration
	CIDR           uint
	Matched        bool
	OverLimit      bool
	AlreadyBanned  bool
	Repeating      bool

	// window and result keep the counter reply of the pre-check for diagnostic events; counted marks them valid.
	window  slidingWindow
	result  slidingWindowResult
	counted bool
}

type bucketManagerImpl struct {
	lastError            error
	pendingBanHit        *pendingBanHit
	deps                 BucketManagerDeps
	ctx                  context.Context
	now                  func() time.Time
	scoper               ipscoper.IPScoper
	parsedIP             net.IP
	guid                 string
	username             string
	password             secret.Value
	clientIP             string
	accountName          string
	bruteForceName       string
	verificationLease    string
	verificationBusy     bool
	environmentName      string
	protocol             string
	oidcCID              string
	bruteForceCounter    map[string]uint
	bucketPolicyFacts    []BucketPolicyFact
	tolerationPolicyFact tolerate.PolicyFact
	netByCIDR            map[uint]*net.IPNet
	loginAttempts        uint
	passwordsAccountSeen uint
	passwordsTotalSeen   uint
	alreadyTriggered     bool
	ipIsV4               bool
	ipIsV6               bool
	ipv6Validated        bool
	rwpDecision          *bool
	preAuth              *preAuthPrefetch
}

func (bm *bucketManagerImpl) cfg() config.File {
	return bm.deps.Cfg
}

func (bm *bucketManagerImpl) logger() *slog.Logger {
	return bm.deps.Logger
}

func (bm *bucketManagerImpl) redis() rediscli.Client {
	return bm.deps.Redis
}

func (bm *bucketManagerImpl) tolerate() tolerate.Tolerate {
	return bm.deps.Tolerate
}

// sgBurst deduplicates parallel identical burst-gate requests for the same burst key.
var sgBurst singleflight.Group

// GetBruteForceError preserves an unavailable storage outcome across boolean control APIs.
func (bm *bucketManagerImpl) GetBruteForceError() error { return bm.lastError }

// GetLoginAttempts retrieves the current number of login attempts made for the given bucket manager instance.
func (bm *bucketManagerImpl) GetLoginAttempts() uint {
	return bm.loginAttempts
}

// GetPasswordsAccountSeen returns the number of accounts for which passwords have been seen in the bucket manager.
func (bm *bucketManagerImpl) GetPasswordsAccountSeen() uint {
	return bm.passwordsAccountSeen
}

// GetPasswordsTotalSeen returns the total number of passwords seen by the bucket manager.
func (bm *bucketManagerImpl) GetPasswordsTotalSeen() uint {
	return bm.passwordsTotalSeen
}

// GetEnvironmentName returns the name of the environment control managed by the bucketManagerImpl.
func (bm *bucketManagerImpl) GetEnvironmentName() string {
	return bm.environmentName
}

// GetBruteForceName retrieves the BruteForceName associated with the bucketManagerImpl instance.
func (bm *bucketManagerImpl) GetBruteForceName() string {
	return bm.bruteForceName
}

// WithRWPDecision sets the cached RWP enforcement decision (true=enforce, false=RWP active).
func (bm *bucketManagerImpl) WithRWPDecision(enforce bool) BucketManager {
	bm.rwpDecision = &enforce

	return bm
}

// GetBruteForceCounter retrieves the brute force counter map, tracking attempts by their respective identifiers.
func (bm *bucketManagerImpl) GetBruteForceCounter() map[string]uint {
	return bm.bruteForceCounter
}

// GetBucketPolicyFacts returns a copy of the last collected brute-force bucket policy facts.
func (bm *bucketManagerImpl) GetBucketPolicyFacts() []BucketPolicyFact {
	if bm == nil || len(bm.bucketPolicyFacts) == 0 {
		return nil
	}

	return append([]BucketPolicyFact(nil), bm.bucketPolicyFacts...)
}

// GetTolerationPolicyFact returns the last collected toleration policy fact.
func (bm *bucketManagerImpl) GetTolerationPolicyFact() tolerate.PolicyFact {
	if bm == nil {
		return tolerate.PolicyFact{}
	}

	return bm.tolerationPolicyFact
}

// GetBruteForceBucketRedisKey generates a Redis base key for a brute force rule.
func (bm *bucketManagerImpl) GetBruteForceBucketRedisKey(rule *config.BruteForceRule) (key string) {
	logger := bm.logger()

	network, err := bm.getNetwork(rule)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to get network for brute force rule",
			definitions.LogKeyError, err,
		)

		return
	}

	key = bm.getBruteForceBucketBaseKey(rule, network)

	logBruteForceRuleRedisKeyDebug(bm, rule, network, key)

	return key
}

// GetBruteForceBanRedisKey returns the Redis ban key and normalized network for a rule.
func (bm *bucketManagerImpl) GetBruteForceBanRedisKey(rule *config.BruteForceRule) (key string, network string, err error) {
	if rule == nil {
		return "", "", nil
	}

	resolvedNetwork, err := bm.getNetwork(rule)
	if err != nil {
		return "", "", err
	}

	if resolvedNetwork == nil {
		return "", "", nil
	}

	network = resolvedNetwork.String()
	key = rediscli.GetBruteForceBanKey(bm.cfg().GetServer().GetRedis().GetPrefix(), network)

	return key, network, nil
}

// GetBucketKeys returns all Redis keys (current and previous window) for a rule.
func (bm *bucketManagerImpl) GetBucketKeys(rule *config.BruteForceRule) []string {
	network, err := bm.getNetwork(rule)
	if err != nil || network == nil {
		return nil
	}

	cur, prev, _ := bm.getSlidingWindowKeys(rule, network)

	return []string{cur, prev}
}

func (bm *bucketManagerImpl) GetSlidingWindowKeys(rule *config.BruteForceRule, network *net.IPNet) (currentKey, prevKey string, weight float64) {
	return bm.getSlidingWindowKeys(rule, network)
}

// bucketWindowSeconds is the shared Redis precision for bucket identity, weighting and retention.
func bucketWindowSeconds(period time.Duration) int64 {
	return max(1, int64(math.Round(period.Seconds())))
}

// getSlidingWindowKeys resolves adjacent windows using the same period as their Redis retention.
func (bm *bucketManagerImpl) getSlidingWindowKeys(rule *config.BruteForceRule, network *net.IPNet) (currentKey, prevKey string, weight float64) {
	window := bm.slidingWindowFor(rule, network)

	return window.currentKey, window.prevKey, window.weight
}

// clock returns the instant that resolves bucket windows; tests replace it to cross windows deterministically.
func (bm *bucketManagerImpl) clock() time.Time {
	if bm.now != nil {
		return bm.now()
	}

	return time.Now()
}

// slidingWindowFor resolves keys, weight, and window index of one bucket at a single instant.
func (bm *bucketManagerImpl) slidingWindowFor(rule *config.BruteForceRule, network *net.IPNet) slidingWindow {
	if rule == nil || network == nil {
		return slidingWindow{}
	}

	baseKey := bm.getBruteForceBucketBaseKey(rule, network)
	period := bucketWindowSeconds(rule.Period)

	now := bm.clock().Unix()
	currentWindow := now / period

	return slidingWindow{
		baseKey:    baseKey,
		currentKey: bucketWindowKey(baseKey, currentWindow),
		prevKey:    bucketWindowKey(baseKey, currentWindow-1),
		weight:     1.0 - (float64(now%period) / float64(period)),
		index:      currentWindow,
	}
}

// parsedIPFamily reports the parsed client IP family for tracing attributes.
func (bm *bucketManagerImpl) parsedIPFamily() string {
	switch {
	case bm.parsedIP != nil && bm.parsedIP.To4() != nil:
		return ipFamilyIPv4
	case bm.parsedIP != nil && bm.parsedIP.To16() != nil:
		return ipFamilyIPv6
	default:
		return ipFamilyUnknown
	}
}

// bucketContextParts holds the optional key segments of a bucket: the IP family and the protocol, OIDC client ID and
// tenant that the rule filters on. A segment is empty when the rule does not filter on it or the value is not listed.
type bucketContextParts struct {
	ipProto  string
	protocol string
	oidcCID  string
	tenant   string
}

// getBruteForceBucketBaseKey identifies a bucket by its effective period and network context.
func (bm *bucketManagerImpl) getBruteForceBucketBaseKey(rule *config.BruteForceRule, network *net.IPNet) string {
	if rule == nil || network == nil {
		return ""
	}

	netStr := network.String()
	parts := bm.bruteForceBucketContextParts(rule)

	var sb strings.Builder

	sb.WriteString(bm.cfg().GetServer().GetRedis().GetPrefix())
	sb.WriteString(definitions.RedisBruteForceBucketPrefix)
	sb.WriteByte('{')
	sb.WriteString(bruteForceBucketHashTag(netStr, parts))
	sb.WriteString("}:")
	sb.WriteString(strconv.FormatInt(bucketWindowSeconds(rule.Period), 10))
	sb.WriteByte(':')
	sb.WriteString(strconv.FormatUint(uint64(rule.CIDR), 10))
	sb.WriteByte(':')
	sb.WriteString(strconv.FormatUint(uint64(rule.FailedRequests), 10))
	sb.WriteByte(':')
	sb.WriteString(parts.ipProto)
	sb.WriteByte(':')
	sb.WriteString(netStr)

	// Append protocol part with a separator if it exists
	if parts.protocol != "" {
		sb.WriteByte(':')
		sb.WriteString(parts.protocol)
	}

	// Append OIDC Client ID part with a separator if it exists
	if parts.oidcCID != "" {
		sb.WriteString(":oidc:")
		sb.WriteString(parts.oidcCID)
	}

	// Append the tenant part with a separator if it exists
	if parts.tenant != "" {
		sb.WriteString(":tenant:")
		sb.WriteString(parts.tenant)
	}

	return sb.String()
}

// bruteForceBucketContextParts resolves optional key segments for a bucket rule.
func (bm *bucketManagerImpl) bruteForceBucketContextParts(rule *config.BruteForceRule) bucketContextParts {
	return bucketContextParts{
		ipProto:  bruteForceBucketIPProto(rule),
		protocol: matchingOptionalFilter(rule.GetFilterByProtocol(), bm.protocol),
		oidcCID:  matchingOptionalFilter(rule.GetFilterByOIDCCID(), bm.oidcCID),
		tenant:   matchingOptionalFilter(rule.GetFilterByTenant(), bm.tenantName()),
	}
}

// tenantName returns the tenant of the request, the default tenant when none was named.
func (bm *bucketManagerImpl) tenantName() string {
	return config.EffectiveTenantName(bm.deps.Tenant)
}

// matchesRuleContext reports whether rule applies to the protocol, OIDC client, tenant and address of the request.
func (bm *bucketManagerImpl) matchesRuleContext(rule *config.BruteForceRule) bool {
	return rule.MatchesContext(bm.protocol, bm.oidcCID, bm.deps.Tenant, bm.parsedIP)
}

// bruteForceBucketIPProto returns the key suffix used for the rule IP family.
func bruteForceBucketIPProto(rule *config.BruteForceRule) string {
	if rule.IPv4 {
		return "4"
	}

	if rule.IPv6 {
		return "6"
	}

	return ""
}

// matchingOptionalFilter returns a value only when the optional filter includes it.
func matchingOptionalFilter(filter []string, value string) string {
	if len(filter) == 0 || value == "" {
		return ""
	}

	if containsString(filter, value) {
		return value
	}

	return ""
}

// bruteForceBucketHashTag builds the Redis Cluster hash tag for a bucket key.
func bruteForceBucketHashTag(netStr string, parts bucketContextParts) string {
	var hashTag strings.Builder

	hashTag.WriteString(netStr)

	if parts.protocol != "" {
		hashTag.WriteString("|p=")
		hashTag.WriteString(parts.protocol)
	}

	if parts.oidcCID != "" {
		hashTag.WriteString("|oidc=")
		hashTag.WriteString(parts.oidcCID)
	}

	if parts.tenant != "" {
		hashTag.WriteString("|tenant=")
		hashTag.WriteString(parts.tenant)
	}

	return hashTag.String()
}

func (bm *bucketManagerImpl) WithUsername(username string) BucketManager {
	bm.username = username

	return bm
}

// WithPassword sets the password for the bucketManager instance.
func (bm *bucketManagerImpl) WithPassword(password secret.Value) BucketManager {
	bm.password = password

	return bm
}

// WithAccountName sets the account name for the bucket manager and returns the modified BucketManager instance.
func (bm *bucketManagerImpl) WithAccountName(accountName string) BucketManager {
	bm.accountName = accountName

	return bm
}

// WithProtocol sets the protocol for the bucket manager and returns the modified BucketManager instance.
func (bm *bucketManagerImpl) WithProtocol(protocol string) BucketManager {
	bm.protocol = protocol

	return bm
}

// WithOIDCCID sets the OIDC Client ID for the bucket manager and returns the modified BucketManager instance.
func (bm *bucketManagerImpl) WithOIDCCID(oidcCID string) BucketManager {
	bm.oidcCID = oidcCID

	return bm
}

// LoadAllPasswordHistories loads and processes password history metrics (counts) and checks for current password presence.
func (bm *bucketManagerImpl) LoadAllPasswordHistories() {
	if !bm.cfg().HasRuntimeModule(definitions.ControlBruteForce) {
		return
	}

	tr := monittrace.New("nauthilus/bruteforce")

	ctx, sp := tr.Start(bm.ctx, "bruteforce.load_all_password_histories",
		attribute.String("username", bm.username),
		attribute.String("client_ip", bm.clientIP),
	)
	defer sp.End()

	oldCtx := bm.ctx

	bm.ctx = ctx
	defer func() { bm.ctx = oldCtx }()

	readHandle := bm.redis().GetReadHandle()
	plan := bm.preparePasswordHistoryLoad(readHandle)

	plan.load()
}

// passwordHistoryLoadPlan carries request-local password-history keys and read dependencies.
type passwordHistoryLoadPlan struct {
	bm         *bucketManagerImpl
	readHandle redis.UniversalClient

	accountSetKey  string
	ipSetKey       string
	passwordHash   string
	accountSkipMsg string
	hashComputed   bool
}

// preparePasswordHistoryLoad builds password-history Redis keys for one load invocation.
func (bm *bucketManagerImpl) preparePasswordHistoryLoad(readHandle redis.UniversalClient) passwordHistoryLoadPlan {
	scopedIP := bm.scopedPasswordHistoryIP()
	account := bm.passwordHistoryAccount()
	prefix := bm.cfg().GetServer().GetRedis().GetPrefix()
	plan := passwordHistoryLoadPlan{
		bm:             bm,
		readHandle:     readHandle,
		accountSkipMsg: account.skipMsg,
		ipSetKey:       PasswordHistoryRedisKey(prefix, "", scopedIP),
	}

	if account.name != "" {
		plan.accountSetKey = PasswordHistoryRedisKey(prefix, bm.tenantAccount(account.name), scopedIP)
	}

	return plan
}

// passwordHistoryAccount stores the resolved account name or the skip log message for account-scoped reads.
type passwordHistoryAccount struct {
	name    string
	skipMsg string
}

// passwordHistoryAccount resolves account-scoped password-history state without emitting duplicate logs.
func (bm *bucketManagerImpl) passwordHistoryAccount() passwordHistoryAccount {
	if bm.accountName != "" {
		return passwordHistoryAccount{name: bm.accountName}
	}

	if bm.cfg().GetBruteForce().GetPWHistKnownAccountsOnlyOnAlreadyTriggered() && bm.alreadyTriggered {
		return passwordHistoryAccount{skipMsg: "Skipping account-scoped PW_HIST for unknown account on cached block"}
	}

	return passwordHistoryAccount{skipMsg: "Skipping account-scoped history: no accountName"}
}

// scopedPasswordHistoryIP returns the RWP-scoped client IP used in password-history and RWP window keys.
func (bm *bucketManagerImpl) scopedPasswordHistoryIP() string {
	scoped := bm.clientIP
	if bm.scoper != nil {
		scoped = bm.scoper.Scope(ipscoper.ScopeRepeatingWrongPassword, bm.clientIP)
	}

	return scoped
}

// setKey returns the prepared Redis set key for account-scoped or IP-scoped history.
func (p *passwordHistoryLoadPlan) setKey(isAccountScoped bool) string {
	if isAccountScoped {
		return p.accountSetKey
	}

	return p.ipSetKey
}

// passwordHistoryLoadCommands holds the pipelined reads of one password-history load.
// A nil command means that the logical read was skipped.
type passwordHistoryLoadCommands struct {
	accountCount *redis.IntCmd
	membership   *redis.BoolCmd
	ipCount      *redis.IntCmd
}

// load reads the account-scoped count, the current-password membership and the IP-scoped count in one
// pipelined round trip on the read handle. Each command is evaluated on its own, so one failed read
// only zeroes its own result.
func (p *passwordHistoryLoadPlan) load() {
	accountKey := p.setKey(true)
	p.logSetKey(accountKey, true)

	passwordHash := p.membershipPasswordHash(accountKey)

	ipKey := p.setKey(false)
	p.logSetKey(ipKey, false)

	cmds := p.execLoadPipeline(accountKey, passwordHash, ipKey)

	p.bm.passwordsAccountSeen = passwordHistoryCount(cmds.accountCount)

	if passwordHistoryMember(cmds.membership) {
		p.bm.loginAttempts = 1
	}

	p.bm.passwordsTotalSeen = passwordHistoryCount(cmds.ipCount)
}

// membershipPasswordHash logs the membership read and returns the hash to look up, or an empty string
// when the read must be skipped because the account or the password is unknown.
func (p *passwordHistoryLoadPlan) membershipPasswordHash(accountKey string) string {
	p.logSetKey(accountKey, true)

	if accountKey == "" || p.bm.password.IsZero() {
		return ""
	}

	return p.currentPasswordHash()
}

// execLoadPipeline queues the required password-history reads into one read-handle pipeline.
// The pipeline never carries Lua, so clusters keep routing it to read replicas.
func (p *passwordHistoryLoadPlan) execLoadPipeline(accountKey string, passwordHash string, ipKey string) passwordHistoryLoadCommands {
	var cmds passwordHistoryLoadCommands

	if accountKey == "" && ipKey == "" {
		return cmds
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(p.bm.ctx, p.bm.cfg())
	defer cancel()

	stats.GetMetrics().GetRedisRoundtripsTotal().WithLabelValues("pipeline_pw_hist_load").Inc()

	// Pipelined only reports the first failed command; every command is evaluated individually below.
	_, _ = p.readHandle.Pipelined(dCtx, func(pipe redis.Pipeliner) error {
		if accountKey != "" {
			cmds.accountCount = pipe.SCard(dCtx, accountKey)
		}

		if passwordHash != "" {
			cmds.membership = pipe.SIsMember(dCtx, accountKey, passwordHash)
		}

		if ipKey != "" {
			cmds.ipCount = pipe.SCard(dCtx, ipKey)
		}

		return nil
	})

	cmds.countReads()

	return cmds
}

// countReads increments the Redis read counter once per executed logical read.
func (c passwordHistoryLoadCommands) countReads() {
	for _, executed := range []bool{c.accountCount != nil, c.membership != nil, c.ipCount != nil} {
		if executed {
			stats.GetMetrics().GetRedisReadCounter().Inc()
		}
	}
}

// passwordHistoryCount returns a set cardinality, or zero when the read was skipped or failed.
func passwordHistoryCount(cmd *redis.IntCmd) uint {
	if cmd == nil {
		return 0
	}

	count, err := cmd.Result()
	if err != nil {
		return 0
	}

	return uint(count)
}

// passwordHistoryMember reports a confirmed membership; skipped or failed reads never count as a hit.
func passwordHistoryMember(cmd *redis.BoolCmd) bool {
	if cmd == nil {
		return false
	}

	isMember, err := cmd.Result()

	return err == nil && isMember
}

// currentPasswordHash returns the cached full password hash for this load invocation.
func (p *passwordHistoryLoadPlan) currentPasswordHash() string {
	if p.hashComputed {
		return p.passwordHash
	}

	p.hashComputed = true
	p.passwordHash = p.bm.currentPasswordHash()

	return p.passwordHash
}

// logSetKey preserves password-history set-key debug logging for each logical read.
func (p *passwordHistoryLoadPlan) logSetKey(key string, isAccountScoped bool) {
	if p.logMissingAccount(isAccountScoped, key) {
		return
	}

	util.DebugModuleWithCfg(
		p.bm.ctx,
		p.bm.cfg(),
		p.bm.logger(),
		definitions.DbgBf,
		definitions.LogKeyGUID, p.bm.guid,
		definitions.LogKeyClientIP, p.bm.clientIP,
		"key", key,
	)
}

// logMissingAccount emits the historical skip debug line for account-scoped reads without a resolved account.
func (p *passwordHistoryLoadPlan) logMissingAccount(isAccountScoped bool, key string) bool {
	if !isAccountScoped || key != "" {
		return false
	}

	if p.accountSkipMsg != "" {
		level.Debug(p.bm.logger()).Log(
			definitions.LogKeyGUID, p.bm.guid,
			definitions.LogKeyMsg, p.accountSkipMsg,
		)
	}

	return true
}

// CheckRepeatingBruteForcer checks a set of brute force rules against a given network and updates the message if triggered.
// Returns whether an error occurred, if a rule was already triggered, and the triggering rule index.
func (bm *bucketManagerImpl) CheckRepeatingBruteForcer(rules []config.BruteForceRule, network **net.IPNet, message *string) (withError bool, alreadyTriggered bool, ruleNumber int) {
	tr := monittrace.New("nauthilus/bruteforce")

	ctx, sp := tr.Start(bm.ctx, "auth.bruteforce.repeating_check",
		attribute.String("protocol", bm.protocol),
		attribute.String("oidc_cid", bm.oidcCID),
		attribute.Int("rules.total", len(rules)),
	)
	defer sp.End()

	// Propagate span context to all downstream operations inside this method.
	prevCtx := bm.ctx

	bm.ctx = ctx
	defer func() {
		bm.ctx = prevCtx
	}()

	if bm.parsedIP == nil || bm.netByCIDR == nil {
		bm.PrepareNetcalc(rules)
	}

	sp.SetAttributes(attribute.String("ip_family", bm.parsedIPFamily()))

	// Ensure IP/net precalc is available for L1 engine check
	bm.PrepareNetcalc(rules)

	if hit, index := bm.checkRepeatingL1Hit(sp, rules, network, message); hit {
		return false, true, index
	}

	sp.SetAttributes(attribute.Bool("micro_cache.hit", false))

	logger := bm.logger()
	*network = nil

	result := bm.repeatingCandidates(ctx, rules)
	if result.withError {
		return true, false, result.ruleNumber
	}

	if hit, index := bm.applyRepeatingPreResult(sp, logger, rules, result.candidates, network, message); hit {
		return false, true, index
	}

	if bm.lastError != nil {
		return true, false, -1
	}

	if !result.matchedAnyRule {
		bm.logNoMatchingBruteForceBuckets()
		sp.SetAttributes(attribute.Bool("rules.matched_any", false))
	}

	sp.SetAttributes(
		attribute.Bool("triggered", false),
		attribute.Int("candidates.total", len(result.candidates)),
		attribute.Bool("rules.matched_any", result.matchedAnyRule),
	)

	return withError, false, ruleNumber
}

// checkRepeatingL1Hit applies a cached L1 decision when it matches a configured rule.
func (bm *bucketManagerImpl) checkRepeatingL1Hit(
	sp trace.Span,
	rules []config.BruteForceRule,
	network **net.IPNet,
	message *string,
) (bool, int) {
	tr := monittrace.New("nauthilus/bruteforce")

	_, msp := tr.Start(bm.ctx, "auth.bruteforce.repeating_check.l1_engine")
	defer msp.End()

	dec, ok := bm.repeatingL1Decision(rules)
	if !ok || !dec.Blocked {
		return false, 0
	}

	return bm.applyRepeatingL1Decision(sp, rules, network, message, dec)
}

// lookupRepeatingL1Decision returns a burst or network cached decision when available.
func (bm *bucketManagerImpl) lookupRepeatingL1Decision(rules []config.BruteForceRule) (l1.Decision, bool) {
	dec, ok := l1.GetEngine().Get(bm.ctx, l1.KeyBurst(bm.bfBurstKey()))
	if ok {
		return dec, true
	}

	for i := range rules {
		if network, err := bm.getNetwork(&rules[i]); err == nil && network != nil {
			if dec, ok := l1.GetEngine().Get(bm.ctx, l1.KeyNetwork(network.String())); ok && dec.Blocked {
				return dec, true
			}
		}
	}

	return l1.Decision{}, false
}

// applyRepeatingL1Decision maps a cached L1 decision back to rule state.
func (bm *bucketManagerImpl) applyRepeatingL1Decision(
	sp trace.Span,
	rules []config.BruteForceRule,
	network **net.IPNet,
	message *string,
	dec l1.Decision,
) (bool, int) {
	for i := range rules {
		if rules[i].Name != dec.Rule {
			continue
		}

		if resolved, err := bm.getNetwork(&rules[i]); err == nil && resolved != nil {
			*network = resolved
		}

		bm.bruteForceName = dec.Rule
		*message = "Brute force attack detected (L1 engine)"

		bm.deferBanHit(&rules[i], *network, pluginapi.BruteForceHitL1, false)

		stats.GetMetrics().GetBruteForceCacheHitsTotal().WithLabelValues("micro").Inc()
		sp.SetAttributes(
			attribute.Bool("micro_cache.hit", true),
			attribute.Bool("triggered", true),
			attribute.String("rule", dec.Rule),
			attribute.Int("rule.index", i),
		)

		return true, i
	}

	return false, 0
}

type repeatingCandidate struct {
	idx   int
	field string
}

type repeatingCandidateResult struct {
	candidates     []repeatingCandidate
	ruleNumber     int
	matchedAnyRule bool
	withError      bool
}

// gatherRepeatingCandidates resolves matching rule networks for pre-result checks.
func (bm *bucketManagerImpl) gatherRepeatingCandidates(ctx context.Context, rules []config.BruteForceRule) repeatingCandidateResult {
	tr := monittrace.New("nauthilus/bruteforce")

	_, gatherSpan := tr.Start(ctx, "auth.bruteforce.repeating_check.gather_candidates")
	defer gatherSpan.End()

	result := repeatingCandidateResult{candidates: make([]repeatingCandidate, 0, len(rules))}
	logger := bm.logger()

	for i := range rules {
		if !bm.matchesRuleContext(&rules[i]) {
			continue
		}

		network, err := bm.getNetwork(&rules[i])
		if err != nil {
			bm.logBruteForceNetworkError(logger, err)

			result.withError = true
			result.ruleNumber = i

			break
		}

		if network != nil {
			result.matchedAnyRule = true
			result.candidates = append(result.candidates, repeatingCandidate{idx: i, field: network.String()})
		}
	}

	gatherSpan.SetAttributes(
		attribute.Bool("rules.matched_any", result.matchedAnyRule),
		attribute.Int("candidates.total", len(result.candidates)),
	)

	return result
}

// logBruteForceNetworkError logs network resolution failures for brute-force rules.
func (bm *bucketManagerImpl) logBruteForceNetworkError(logger *slog.Logger, err error) {
	level.Error(logger).Log(
		definitions.LogKeyGUID, bm.guid,
		definitions.LogKeyMsg, "Failed to get network for brute force rule",
		definitions.LogKeyError, err,
	)
}

// applyRepeatingPreResult applies the first Redis ban-key hit from candidate checks.
func (bm *bucketManagerImpl) applyRepeatingPreResult(
	sp trace.Span,
	logger *slog.Logger,
	rules []config.BruteForceRule,
	candidates []repeatingCandidate,
	network **net.IPNet,
	message *string,
) (bool, int) {
	if len(candidates) == 0 {
		return false, 0
	}

	cmds, err := bm.existsBanKeys(bm.ctx, repeatingCandidateFields(candidates), "pipeline_exists_ban_preresult")
	if err != nil && !errors2.Is(err, redis.Nil) {
		level.Warn(logger).Log(definitions.LogKeyGUID, bm.guid, definitions.LogKeyMsg, fmt.Sprintf("Pipeline EXISTS ban-key failed: %v", err))

		bm.lastError = err

		return false, 0
	}

	return bm.applyRepeatingBanHit(sp, rules, candidates, cmds, network, message)
}

// repeatingCandidateFields returns Redis ban-key network fields in candidate order.
func repeatingCandidateFields(candidates []repeatingCandidate) []string {
	fields := make([]string, len(candidates))

	for i, candidate := range candidates {
		fields[i] = candidate.field
	}

	return fields
}

// applyRepeatingBanHit maps the first positive EXISTS result back to rule state.
func (bm *bucketManagerImpl) applyRepeatingBanHit(
	sp trace.Span,
	rules []config.BruteForceRule,
	candidates []repeatingCandidate,
	cmds []*redis.IntCmd,
	network **net.IPNet,
	message *string,
) (bool, int) {
	for i, cmd := range cmds {
		exists, err := cmd.Result()
		if err != nil || exists == 0 {
			continue
		}

		ruleNumber := candidates[i].idx
		ruleName := rules[ruleNumber].Name
		bm.bruteForceName = ruleName
		*message = "Brute force attack detected (cached result)"

		if _, resolved, err := net.ParseCIDR(candidates[i].field); err == nil {
			*network = resolved
		}

		bm.deferBanHit(&rules[ruleNumber], *network, pluginapi.BruteForceHitRedis, true)

		sp.SetAttributes(
			attribute.Bool("triggered", true),
			attribute.String("rule", ruleName),
			attribute.Int("rule.index", ruleNumber),
		)

		return true, ruleNumber
	}

	return false, 0
}

// CollectBucketPolicyFacts reads the current state for all configured brute-force buckets.
func (bm *bucketManagerImpl) CollectBucketPolicyFacts(rules []config.BruteForceRule) ([]BucketPolicyFact, error) {
	tr := monittrace.New("nauthilus/bruteforce")

	ctx, sp := tr.Start(bm.ctx, "auth.bruteforce.bucket_policy_facts",
		attribute.String("protocol", bm.protocol),
		attribute.String("oidc_cid", bm.oidcCID),
		attribute.Int("rules.total", len(rules)),
	)
	defer sp.End()

	// Propagate span context to all downstream operations inside this method.
	prevCtx := bm.ctx

	bm.ctx = ctx
	defer func() {
		bm.ctx = prevCtx
	}()

	facts, err := bm.collectBucketPolicyFacts(ctx, rules, true)
	sp.SetAttributes(
		attribute.Int("facts.total", len(facts)),
		attribute.Bool("error", err != nil),
	)

	return facts, err
}

func (bm *bucketManagerImpl) collectBucketPolicyFacts(
	ctx context.Context,
	rules []config.BruteForceRule,
	includeBanState bool,
) ([]BucketPolicyFact, error) {
	facts := newBucketPolicyFacts(rules)

	if bm.parsedIP == nil || bm.netByCIDR == nil {
		bm.PrepareNetcalc(rules)
	}

	cands, err := bm.gatherBucketPolicyCandidates(rules, facts)
	if err != nil {
		bm.bucketPolicyFacts = facts

		return facts, err
	}

	if includeBanState {
		if err := bm.markBucketPolicyBanState(ctx, rules, cands, facts); err != nil {
			bm.bucketPolicyFacts = facts
			return facts, err
		}
	}

	if err := bm.readBucketPolicyCounters(cands, rules, facts); err != nil {
		bm.bucketPolicyFacts = facts

		return facts, err
	}

	bm.bucketPolicyFacts = facts

	return facts, nil
}

// CheckBucketOverLimit evaluates brute force rules for a given network to detect potential brute force attacks.
// Returns flags indicating errors, if a rule was triggered, and the index of the rule that triggered the detection.
func (bm *bucketManagerImpl) CheckBucketOverLimit(rules []config.BruteForceRule, message *string) (withError bool, ruleTriggered bool, ruleNumber int) {
	tr := monittrace.New("nauthilus/bruteforce")

	ctx, sp := tr.Start(bm.ctx, "auth.bruteforce.bucket_over_limit",
		attribute.String("protocol", bm.protocol),
		attribute.String("oidc_cid", bm.oidcCID),
		attribute.Int("rules.total", len(rules)),
	)
	defer sp.End()

	// Propagate span context to all downstream operations inside this method.
	prevCtx := bm.ctx

	bm.ctx = ctx
	defer func() {
		bm.ctx = prevCtx
	}()

	sp.SetAttributes(attribute.String("ip_family", bm.parsedIPFamily()))

	facts, err := bm.collectBucketPolicyFacts(ctx, rules, false)
	if err != nil {
		_ = level.Error(bm.logger()).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to collect brute-force bucket policy facts",
			definitions.LogKeyError, err,
		)

		bm.lastError = err

		return true, false, -1
	}

	result := bm.bucketOverLimitResult(facts, message)
	if !result.matchedAnyRule {
		bm.logNoMatchingBruteForceBuckets()
	}

	if result.ruleTriggered {
		sp.SetAttributes(
			attribute.Bool("triggered", true),
			attribute.String("rule", bm.bruteForceName),
			attribute.Int("rule.index", result.ruleNumber),
			attribute.Float64("count", result.count),
			attribute.Float64("effective_limit", result.effectiveLimit),
		)
	}

	sp.SetAttributes(
		attribute.Bool("triggered", result.ruleTriggered),
		attribute.Bool("rules.matched_any", result.matchedAnyRule),
		attribute.Int("candidates.total", result.candidateCount),
	)

	return withError, result.ruleTriggered, result.ruleNumber
}

type bucketOverLimitResult struct {
	candidateCount int
	ruleNumber     int
	count          float64
	effectiveLimit float64
	matchedAnyRule bool
	ruleTriggered  bool
}

func (bm *bucketManagerImpl) bucketOverLimitResult(facts []BucketPolicyFact, message *string) bucketOverLimitResult {
	result := bucketOverLimitResult{ruleNumber: -1}

	for i := range facts {
		if !facts[i].Matched {
			continue
		}

		result.matchedAnyRule = true
		result.candidateCount++

		if facts[i].OverLimit && !result.ruleTriggered {
			result.ruleTriggered = true
			result.ruleNumber = i
			result.count = facts[i].Count
			result.effectiveLimit = facts[i].EffectiveLimit
			bm.bruteForceName = facts[i].Name
			*message = "Brute force bucket over limit"
		}
	}

	return result
}

func (bm *bucketManagerImpl) logNoMatchingBruteForceBuckets() {
	_ = level.Warn(bm.logger()).Log(
		definitions.LogKeyGUID, bm.guid,
		definitions.LogKeyBruteForce, "No matching brute force buckets found",
		"protocol", bm.protocol,
		"client_ip", bm.clientIP)
}

func newBucketPolicyFacts(rules []config.BruteForceRule) []BucketPolicyFact {
	facts := make([]BucketPolicyFact, len(rules))

	for i := range rules {
		effectiveLimit := math.Max(0, float64(rules[i].FailedRequests)-1)

		facts[i] = BucketPolicyFact{
			Name:           rules[i].Name,
			Limit:          float64(rules[i].FailedRequests),
			EffectiveLimit: effectiveLimit,
			Remaining:      effectiveLimit,
			Period:         rules[i].GetPeriod(),
			BanTime:        rules[i].GetBanTime(),
			CIDR:           rules[i].GetCIDR(),
		}
	}

	return facts
}

func (bm *bucketManagerImpl) gatherBucketPolicyCandidates(
	rules []config.BruteForceRule,
	facts []BucketPolicyFact,
) ([]bkcand, error) {
	cands := make([]bkcand, 0, len(rules))
	logger := bm.logger()

	for i := range rules {
		if !bm.matchesRuleContext(&rules[i]) {
			continue
		}

		network, err := bm.getNetwork(&rules[i])
		if err != nil {
			_ = level.Error(logger).Log(
				definitions.LogKeyGUID, bm.guid,
				definitions.LogKeyMsg, "Failed to get network for brute force rule",
				definitions.LogKeyError, err,
			)

			return cands, err
		}

		if network == nil {
			continue
		}

		facts[i].Matched = true
		facts[i].ClientNet = network.String()
		cands = append(cands, bkcand{idx: i, network: network})
	}

	return cands, nil
}

// markBucketPolicyBanState reads ban facts without treating unavailable storage as an absent ban.
func (bm *bucketManagerImpl) markBucketPolicyBanState(
	ctx context.Context,
	rules []config.BruteForceRule,
	cands []bkcand,
	facts []BucketPolicyFact,
) error {
	if len(cands) == 0 {
		return nil
	}

	networks := make([]string, len(cands))
	for i := range cands {
		networks[i] = cands[i].network.String()
	}

	cmds, err := bm.existsBanKeys(ctx, networks, "pipeline_exists_ban_policy_facts")
	if err != nil && !errors2.Is(err, redis.Nil) {
		_ = level.Warn(bm.logger()).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, fmt.Sprintf("Pipeline EXISTS ban-key for policy facts failed: %v", err),
		)

		return err
	}

	for i, cmd := range cmds {
		exists, err := cmd.Result()
		if err != nil {
			return err
		}

		if exists == 0 {
			continue
		}

		idx := cands[i].idx
		facts[idx].AlreadyBanned = true
		facts[idx].Repeating = true

		if bm.bruteForceName == "" {
			bm.bruteForceName = rules[idx].Name
		}
	}

	return nil
}

func (bm *bucketManagerImpl) readBucketPolicyCounters(
	cands []bkcand,
	rules []config.BruteForceRule,
	facts []BucketPolicyFact,
) error {
	if len(cands) == 0 {
		return nil
	}

	logger := bm.logger()

	scriptSHA, errUpload := rediscli.UploadScript(bm.ctx, bm.redis(), slidingWindowCounterScriptName, rediscli.LuaScripts[slidingWindowCounterScriptName])
	if errUpload != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to upload SlidingWindowCounter script",
			definitions.LogKeyError, errUpload,
		)

		return errUpload
	}

	adaptiveEnabled, minPct, maxPct, scaleFactor, staticPct, positive := bm.getAdaptiveScalingConfig()

	defer stats.GetMetrics().GetRedisReadCounter().Inc()

	stats.GetMetrics().GetRedisRoundtripsTotal().WithLabelValues("pipeline_eval_bucket_counter").Inc()

	windows := bm.candidateWindows(cands, rules)

	cmds, errP := bm.execBucketCounterPipeline(cands, windows, rules, scriptSHA, adaptiveEnabled, minPct, maxPct, scaleFactor, staticPct, positive)
	if errP != nil && strings.Contains(errP.Error(), "NOSCRIPT") {
		_ = level.Warn(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Pipeline NOSCRIPT on read handle, re-uploading script to all nodes",
		)

		rediscli.InvalidateScript(slidingWindowCounterScriptName)

		scriptSHA, errUpload = rediscli.UploadScript(bm.ctx, bm.redis(), slidingWindowCounterScriptName, rediscli.LuaScripts[slidingWindowCounterScriptName])
		if errUpload == nil {
			cmds, errP = bm.execBucketCounterPipeline(cands, windows, rules, scriptSHA, adaptiveEnabled, minPct, maxPct, scaleFactor, staticPct, positive)
		}
	}

	if errP != nil {
		_ = level.Warn(logger).Log(definitions.LogKeyGUID, bm.guid, definitions.LogKeyMsg, fmt.Sprintf("Pipeline EVAL bucket counters failed: %v", errP))

		return errP
	}

	if bm.bruteForceCounter == nil {
		bm.bruteForceCounter = make(map[string]uint)
	}

	for i, cmd := range cmds {
		res, err := cmd.Result()
		if err != nil {
			return err
		}

		bm.applyBucketPolicyCounterResult(cands[i].idx, windows[i], res, rules, facts)
	}

	return nil
}

func (bm *bucketManagerImpl) applyBucketPolicyCounterResult(
	index int,
	window slidingWindow,
	result any,
	rules []config.BruteForceRule,
	facts []BucketPolicyFact,
) {
	decoded, ok := parseSlidingWindowResult(result, math.Max(0, float64(rules[index].FailedRequests)-1))
	if !ok {
		return
	}

	total, effectiveLimit, exceeded := decoded.total, decoded.limit, decoded.exceeded

	facts[index].window = window
	facts[index].result = decoded
	facts[index].counted = true
	facts[index].Count = total
	facts[index].EffectiveLimit = effectiveLimit
	facts[index].Remaining = math.Max(0, effectiveLimit-total)
	facts[index].Ratio = bucketPolicyRatio(total, effectiveLimit)
	facts[index].OverLimit = exceeded
	facts[index].Repeating = facts[index].Repeating || facts[index].OverLimit
	bm.bruteForceCounter[rules[index].Name] = uint(math.Round(total))
}

func bucketPolicyRatio(count float64, effectiveLimit float64) float64 {
	if effectiveLimit <= 0 {
		if count > 0 {
			return 1
		}

		return 0
	}

	return count / effectiveLimit
}

// bkcand pairs a rule index with its resolved client network for brute-force bucket evaluation.
type bkcand struct {
	idx     int
	network *net.IPNet
}

// execBucketCounterPipeline builds and executes a Redis pipeline that runs EvalSha
// for each brute-force candidate on a read handle. It returns the resulting commands
// and any pipeline execution error.
func (bm *bucketManagerImpl) execBucketCounterPipeline(
	cands []bkcand, windows []slidingWindow, rules []config.BruteForceRule, scriptSHA string,
	adaptiveEnabled int, minPct, maxPct uint8, scaleFactor float64, staticPct uint8, positive int64,
) ([]*redis.Cmd, error) {
	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(bm.ctx, bm.cfg())
	defer cancel()

	pipe := bm.redis().GetReadHandle().Pipeline()
	cmds := make([]*redis.Cmd, 0, len(cands))

	for i, c := range cands {
		rule := &rules[c.idx]
		currentKey, prevKey, weight := windows[i].currentKey, windows[i].prevKey, windows[i].weight
		ttl := 2 * bucketWindowSeconds(rule.Period)
		limit := int64(rule.FailedRequests) - 1

		// rwp_floor = 0: read-only check path must never modify counters
		cmds = append(cmds, pipe.EvalSha(dCtx, scriptSHA, []string{currentKey, prevKey},
			0, weight, ttl, limit,
			adaptiveEnabled, minPct, maxPct, scaleFactor, staticPct, positive, 0))
	}

	_, errP := pipe.Exec(dCtx)

	return cmds, errP
}

// candidateWindows resolves the window pair of every counter candidate once, so keys and diagnostics agree.
func (bm *bucketManagerImpl) candidateWindows(cands []bkcand, rules []config.BruteForceRule) []slidingWindow {
	windows := make([]slidingWindow, len(cands))
	for i, c := range cands {
		windows[i] = bm.slidingWindowFor(&rules[c.idx], c.network)
	}

	return windows
}

// bfBurstKey builds a short, privacy-safe Redis key for burst gating by hashing
// salient request properties to collapse parallel identical attempts. The user segment is tenant-qualified like
// all other account state, so equal usernames of two tenants never share a burst gate or its L1 decision; the
// default tenant keeps its historic key.
func (bm *bucketManagerImpl) bfBurstKey() string {
	// Build a strict semantic key: protocol|tenantScopedUserOrAccount|scopedIP|oidcCID
	user := bm.username
	if user == "" && bm.accountName != "" {
		user = bm.accountName
	}

	user = bm.tenantAccount(user)

	// Scope IP if scoper configured (e.g., to /64 for IPv6)
	scoped := bm.clientIP
	if bm.scoper != nil {
		scoped = bm.scoper.Scope(ipscoper.ScopeRepeatingWrongPassword, bm.clientIP)
	}

	proto := bm.protocol
	if proto == "" {
		proto = "-"
	}

	var sb strings.Builder

	sb.WriteString(proto)
	sb.WriteByte('\x00')
	sb.WriteString(user)
	sb.WriteByte('\x00')
	sb.WriteString(scoped)
	sb.WriteByte('\x00')
	sb.WriteString(bm.oidcCID)

	base := sb.String()
	sum := sha1.Sum([]byte(base))
	h := hex.EncodeToString(sum[:])

	return bm.cfg().GetServer().GetRedis().GetPrefix() + definitions.RedisBFBurstPrefix + h
}

// burstLeaderGate returns true for the first caller within the small window; false for followers.
func (bm *bucketManagerImpl) burstLeaderGate(ctx context.Context) bool {
	// Ensure at least 1s because the Lua uses EXPIRE seconds
	ttl := time.Second
	argTTL := strconv.FormatInt(int64(ttl.Seconds()), 10)
	key := bm.bfBurstKey()

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, bm.cfg())

	// Deduplicate identical parallel script calls per burst key.
	resAny, err, _ := sgBurst.Do("burst:"+key, func() (any, error) {
		defer cancel()

		// Redis LUA roundtrip for burst gate
		stats.GetMetrics().GetRedisRoundtripsTotal().WithLabelValues("lua_increment_and_expire").Inc()

		return rediscli.ExecuteScript(dCtx, bm.redis(), "IncrementAndExpire", rediscli.LuaScripts["IncrementAndExpire"], []string{key}, argTTL)
	})

	res := resAny

	if err != nil {
		// Fail-open: better to overcount than miss, and avoid blocking auth
		level.Warn(bm.logger()).Log(definitions.LogKeyGUID, bm.guid, definitions.LogKeyMsg, fmt.Sprintf("Burst gate script error: %v", err))

		return true
	}

	if v, ok := res.(int64); ok && v == 1 {
		return true
	}

	// Follower path; count as cache hit of kind burstLeader
	stats.GetMetrics().GetBruteForceCacheHitsTotal().WithLabelValues("burstLeader").Inc()

	return false
}

// ProcessBruteForce evaluates and handles brute force detection logic, deciding whether further actions are necessary.
func (bm *bucketManagerImpl) ProcessBruteForce(ruleTriggered, alreadyTriggered bool, rule *config.BruteForceRule, network *net.IPNet, message string, setter func()) bool {
	if rule == nil {
		return false
	}

	tr := monittrace.New("nauthilus/bruteforce")

	ctx, sp := tr.Start(bm.ctx, "auth.bruteforce.process",
		attribute.String("protocol", bm.protocol),
		attribute.String("oidc_cid", bm.oidcCID),
		attribute.Bool("rule_triggered", ruleTriggered),
		attribute.Bool("already_triggered", alreadyTriggered),
	)
	defer sp.End()

	// Propagate span context to all downstream operations inside this method.
	prevCtx := bm.ctx

	bm.ctx = ctx
	defer func() {
		bm.ctx = prevCtx
	}()

	sp.SetAttributes(
		attribute.String("ip_family", bm.parsedIPFamily()),
	)

	if alreadyTriggered || ruleTriggered {
		return bm.processTriggeredBruteForce(sp, ruleTriggered, alreadyTriggered, rule, network, message, setter)
	}

	// Also cache negative decision (allow) to avoid immediate redundant HMGET/MGET for identical attempts
	l1.GetEngine().Set(bm.ctx, l1.KeyBurst(bm.bfBurstKey()), l1.Decision{Blocked: false, Rule: ""}, 0)

	sp.SetAttributes(attribute.Bool("triggered", false))

	return false
}

// processTriggeredBruteForce handles the side effects for an active brute-force decision.
func (bm *bucketManagerImpl) processTriggeredBruteForce(
	sp trace.Span,
	ruleTriggered bool,
	alreadyTriggered bool,
	rule *config.BruteForceRule,
	network *net.IPNet,
	message string,
	setter func(),
) bool {
	sp.SetAttributes(attribute.String("rule", rule.Name))

	bm.emitPendingBanHit()
	bm.prepareTriggeredBruteForce(rule, alreadyTriggered)

	defer setter()
	defer bm.LoadAllPasswordHistories()

	logBucketRuleDebug(bm, network, rule)

	if !alreadyTriggered && bm.blockSuppressedByToleration() {
		// Over limit, but toleration keeps the network open: evidence of a suppressed trigger, never a ban.
		bm.emitFactEvent(pluginapi.BruteForceThresholdTolerated, rule, network, nil)

		return false
	}

	if ruleTriggered {
		if bm.admitOverLimitVerification(rule, network) {
			return false
		}

		bm.rejectVerificationBusy(rule)

		return true
	}

	bm.setTriggeredBruteForceName(rule, alreadyTriggered)
	bm.updateAffectedAccount()
	bm.recordBlockedPasswordAttempt()
	logBucketMatchingRule(bm, network, rule, message)

	bm.environmentName = definitions.ControlBruteForce
	l1.GetEngine().Set(bm.ctx, l1.KeyBurst(bm.bfBurstKey()), l1.Decision{Blocked: true, Rule: bm.bruteForceName}, 0)

	sp.SetAttributes(attribute.Bool("triggered", true))

	return true
}

// pendingBanHit is a ban hit found while evaluating the rules. It is reported only when the ban is enforced, so a
// request that an account affinity lets through is never reported as rejected by the ban. The event is built when the
// hit is found, so it describes the bucket state of that moment.
type pendingBanHit struct {
	ruleName      string
	event         pluginapi.BruteForceEvent
	hasEvent      bool
	countRejected bool
}

// deferBanHit remembers the ban hit of rule until the ban is enforced.
func (bm *bucketManagerImpl) deferBanHit(rule *config.BruteForceRule, network *net.IPNet, source string, countRejected bool) {
	event, hasEvent := bm.banHitEvent(rule, network, source)
	bm.pendingBanHit = &pendingBanHit{ruleName: rule.Name, event: event, hasEvent: hasEvent, countRejected: countRejected}
}

// emitPendingBanHit reports the remembered ban hit of an enforced ban: its event and rejection counter.
func (bm *bucketManagerImpl) emitPendingBanHit() {
	hit := bm.pendingBanHit
	if hit == nil {
		return
	}

	bm.pendingBanHit = nil

	if hit.countRejected {
		stats.GetMetrics().GetBruteForceRejected().WithLabelValues(hit.ruleName).Inc()
	}

	if hit.hasEvent {
		bm.emitDiagnosticEvent(hit.event)
	}
}

// prepareTriggeredBruteForce loads counters and records cached-trigger state.
func (bm *bucketManagerImpl) prepareTriggeredBruteForce(rule *config.BruteForceRule, alreadyTriggered bool) {
	bm.alreadyTriggered = alreadyTriggered
	bm.loadBruteForceBucketCounter(rule)
}

// blockSuppressedByToleration returns true when a toleration policy suppresses the block.
func (bm *bucketManagerImpl) blockSuppressedByToleration() bool {
	tol := bm.tolerate()
	if tol == nil {
		return false
	}

	fact := tol.PolicyFact(bm.ctx, bm.clientIP)

	bm.tolerationPolicyFact = fact
	if !fact.Active {
		return false
	}

	fact.SuppressedBlock = true
	bm.tolerationPolicyFact = fact

	_ = level.Info(bm.logger()).Log(definitions.LogKeyGUID, bm.guid, definitions.LogKeyMsg, "IP address is tolerated")

	return true
}

// setTriggeredBruteForceName preserves cached-hit naming semantics for triggered rules.
func (bm *bucketManagerImpl) setTriggeredBruteForceName(rule *config.BruteForceRule, alreadyTriggered bool) {
	if alreadyTriggered {
		// The HMGET pre-result path sets bm.bruteForceName when a cached hit occurs.
		if bm.bruteForceName == "" {
			bm.bruteForceName = fmt.Sprintf("%s,guessed", rule.Name)
		}

		return
	}

	bm.bruteForceName = rule.Name
}

// admitOverLimitVerification lets one request at a time through a bucket that is over its limit while no ban is
// active, which is the state after a ban expired on a window that still holds the counted failures, and reports whether
// it did. The request is not evidence: only its verified failure re-activates the ban (see activateCountedBan), while a
// correct password passes. Otherwise the first request after expiry, usually a legitimate client of the same network,
// would re-ban it until the window drains, and ban_time would not bound the ban. The verification lease limits the
// network to one credential check in flight, so a burst of parallel guesses after expiry gets a single verified guess
// before the ban returns; the others are rejected without writing a ban (see rejectVerificationBusy).
func (bm *bucketManagerImpl) admitOverLimitVerification(rule *config.BruteForceRule, network *net.IPNet) bool {
	if !bm.acquireVerificationLease(rule, network) {
		return false
	}

	bm.bruteForceName = ""

	_ = level.Info(bm.logger()).Log(
		definitions.LogKeyGUID, bm.guid,
		definitions.LogKeyBruteForce, "Bucket over limit without an active ban; verifying credentials",
		"rule", rule.Name,
	)

	return true
}

// acquireVerificationLease takes the verification lease of the rule network; a store error keeps the request blocked.
func (bm *bucketManagerImpl) acquireVerificationLease(rule *config.BruteForceRule, network *net.IPNet) bool {
	if network == nil {
		resolved, err := bm.getNetwork(rule)
		if err != nil || resolved == nil {
			return false
		}

		network = resolved
	}

	key := VerificationLeaseRedisKey(bm.cfg().GetServer().GetRedis().GetPrefix(), network.String())
	lease := rediscli.NewTokenLockWithToken(bm.redis(), key, bm.guid, bm.cfg().GetBruteForce().GetVerificationLeaseTTL()).
		WithWriteDeadline(bm.cfg())

	acquired, err := lease.TryAcquire(bm.ctx)
	if err != nil {
		_ = level.Warn(bm.logger()).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to acquire the brute-force verification lease; request stays blocked",
			definitions.LogKeyError, err,
		)

		observeVerificationLease(VerificationLeaseError)

		return false
	}

	if !acquired {
		observeVerificationLease(VerificationLeaseBusy)

		return false
	}

	bm.verificationLease = key

	observeVerificationLease(VerificationLeaseAcquired)

	return true
}

// rejectVerificationBusy rejects a request whose network's verification lease is held by another request, or could
// not be taken. It met no ban and was not verified, so it gets none of the ban-hit side effects: no L1 block that would
// outlive the lease, no affected account, no password-history write, and no brute-force environment name.
func (bm *bucketManagerImpl) rejectVerificationBusy(rule *config.BruteForceRule) {
	bm.bruteForceName = rule.Name
	bm.verificationBusy = true

	stats.GetMetrics().GetBruteForceRejected().WithLabelValues(rule.Name).Inc()

	_ = level.Info(bm.logger()).Log(
		definitions.LogKeyGUID, bm.guid,
		definitions.LogKeyBruteForce, "Bucket over limit without an active ban; another request is being verified",
		"rule", rule.Name,
	)
}

// GetVerificationState returns the acquired verification lease key and whether the lease was busy.
func (bm *bucketManagerImpl) GetVerificationState() (string, bool) {
	return bm.verificationLease, bm.verificationBusy
}

// ReleaseVerificationLease deletes a verification lease if guid still holds it.
func ReleaseVerificationLease(ctx context.Context, cfg config.File, redisClient rediscli.Client, key string, guid string) error {
	if key == "" || redisClient == nil {
		return nil
	}

	released, err := rediscli.NewTokenLockWithToken(redisClient, key, guid, 0).WithWriteDeadline(cfg).Release(ctx)
	if err != nil {
		observeVerificationLease(VerificationLeaseReleaseFailed)

		return err
	}

	// A lease that expired or passed to another request is not ours to release; only a real delete counts.
	if released {
		observeVerificationLease(VerificationLeaseReleased)
	}

	return nil
}

// activateCountedBan writes the ban of the first bucket that a counted failure leaves over its limit and reports
// whether the over-limit state was handled. A ban is written only from counted evidence; an active ban of this request
// or an active toleration leaves it alone. The counter reply is kept as the rule's fact so the activation event carries
// the window that crossed the limit, and the account of the activating failure is recorded as affected.
func (bm *bucketManagerImpl) activateCountedBan(write *bucketCounterWrite, result slidingWindowResult) bool {
	if banActive := bm.deps.Diagnostic.BanActive; banActive != nil && *banActive {
		return true
	}

	if bm.deps.Diagnostic.ThresholdTolerated {
		return true
	}

	bm.bucketPolicyFacts = append(bm.bucketPolicyFacts, BucketPolicyFact{
		Name: write.rule.Name, window: write.window, result: result, counted: true,
	})

	if bm.blockSuppressedByToleration() {
		bm.emitFactEvent(pluginapi.BruteForceThresholdTolerated, write.rule, write.network, nil)

		return true
	}

	bm.bruteForceName = write.rule.Name

	if bm.activateBruteForceBan(write) {
		observeBanActivation(write.rule.Name, banActivationKind(write, result))
		bm.updateAffectedAccount()
	}

	return true
}

// banActivationKind tells a failure that crossed the limit from a verified failure on a bucket that was already over
// its limit before this increment, which happens after the ban of a still-full bucket ended.
func banActivationKind(write *bucketCounterWrite, result slidingWindowResult) string {
	if result.limit >= 0 && result.total-float64(write.increment) > result.limit {
		return BanActivationVerifiedReactivation
	}

	return BanActivationCounted
}

// activateBruteForceBan writes and broadcasts the ban triggered by write; the ban write also seals the bucket of write
// until the ban's end. An existing ban is never extended.
func (bm *bucketManagerImpl) activateBruteForceBan(write *bucketCounterWrite) bool {
	rule, network := write.rule, write.network

	ban, err := bm.setPreResultBruteForceRedis(rule, write.window)
	if err != nil || !ban.active {
		bm.lastError = err
		return false
	}

	BroadcastBlock(bm.ctx, bm.redis(), bm.cfg(), l1.KeyBurst(bm.bfBurstKey()), bm.bruteForceName)

	if network != nil {
		BroadcastBlock(bm.ctx, bm.redis(), bm.cfg(), l1.KeyNetwork(network.String()), bm.bruteForceName)
	}

	return true
}

// recordBlockedPasswordAttempt counts one failed attempt for pre-blocked requests.
func (bm *bucketManagerImpl) recordBlockedPasswordAttempt() {
	logger := bm.logger()
	if bm.burstLeaderGate(bm.ctx) {
		bm.SaveFailedPasswordCounterInRedis()
		level.Info(logger).Log(definitions.LogKeyGUID, bm.guid, definitions.LogKeyLeadership, "bf_burst_leader")

		return
	}

	level.Info(logger).Log(definitions.LogKeyGUID, bm.guid, definitions.LogKeyLeadership, "bf_burst_follower")
}

// ProcessPWHist processes and records the client IP for password history, ensuring data persistence, logging, and error handling.
func (bm *bucketManagerImpl) ProcessPWHist() (accountName string) {
	if bm.clientIP == "" {
		return
	}

	accountName = bm.resolveAccountNameForHistory()
	if accountName == "" {
		return
	}

	bm.updateAffectedAccount()

	key := GetPWHistIPsRedisKey(bm.tenantAccount(accountName), bm.cfg())
	logger := bm.logger()

	if alreadyLearned, abort := bm.passwordHistoryIPAlreadyLearned(logger, key); abort || alreadyLearned {
		// IP address already stored
		return
	}

	bm.storePasswordHistoryIP(logger, key)

	return
}

// passwordHistoryIPAlreadyLearned reports whether the client IP is already in the PW_HIST set.
// The read deliberately stays in front of the write: it decides whether the set TTL is refreshed, so an
// unconditional SADD and EXPIRE would extend the lifetime of already learned IP sets.
func (bm *bucketManagerImpl) passwordHistoryIPAlreadyLearned(logger *slog.Logger, key string) (bool, bool) {
	defer stats.GetMetrics().GetRedisReadCounter().Inc()

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(bm.ctx, bm.cfg())
	defer cancel()

	alreadyLearned, err := bm.redis().GetReadHandle().SIsMember(dCtx, key, bm.clientIP).Result()
	if err == nil || errors2.Is(err, redis.Nil) {
		return alreadyLearned, false
	}

	level.Error(logger).Log(
		definitions.LogKeyGUID, bm.guid,
		definitions.LogKeyMsg, "Failed to check if IP address is already in PW_HIST_IPS set",
		definitions.LogKeyError, err,
	)

	return false, true
}

// storePasswordHistoryIP writes the client IP into the PW_HIST set.
func (bm *bucketManagerImpl) storePasswordHistoryIP(logger *slog.Logger, key string) {
	// Use pipelining for write operations to reduce network round trips
	defer stats.GetMetrics().GetRedisWriteCounter().Inc()

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(bm.ctx, bm.cfg())
	defer cancel()

	_, err := rediscli.ExecuteWritePipeline(dCtx, bm.redis(), func(pipe redis.Pipeliner) error {
		// 1) store IP in PW_HIST_IPS set
		pipe.SAdd(dCtx, key, bm.clientIP)
		pipe.Expire(dCtx, key, bm.cfg().GetServer().Redis.NegCacheTTL)

		return nil
	})
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to store IP address in PW_HIST_IPS set",
			definitions.LogKeyError, err,
		)
	}
}

// SaveBruteForceBucketCounterToRedis saves the brute force bucket counter to Redis using the provided rule configuration.
// It increments the counter and sets an expiration time for the Redis key if the conditions are met.
// Logs errors encountered during Redis operations and updates Redis write metrics.
func (bm *bucketManagerImpl) SaveBruteForceBucketCounterToRedis(rule *config.BruteForceRule) {
	bm.SaveBruteForceBucketCountersToRedis([]config.BruteForceRule{*rule})
}

// bucketCounterWrite is one prepared sliding-window counter increment of a failed request.
type bucketCounterWrite struct {
	rule      *config.BruteForceRule
	network   *net.IPNet
	call      *rediscli.ScriptCall
	window    slidingWindow
	increment int
}

// SaveBruteForceBucketCountersToRedis increments the sliding-window counters of all given rules.
// It reads the adaptive reputation once and writes every counter with one EVALSHA pipeline on the write
// handle, so a failed login needs two round trips regardless of the number of rules. Each rule keeps its
// own debug log, write metric and error log.
func (bm *bucketManagerImpl) SaveBruteForceBucketCountersToRedis(rules []config.BruteForceRule) {
	writes := bm.prepareBucketCounterWrites(rules)
	if len(writes) == 0 {
		return
	}

	// Reputation count for the client IP and adaptive scaling configuration
	adaptiveEnabled, minPct, maxPct, scaleFactor, staticPct, positive := bm.getAdaptiveScalingConfig()

	// Every first-seen failed password is counted directly; no catch-up is needed.
	rwpFloor := 0

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(bm.ctx, bm.cfg())
	defer cancel()

	stats.GetMetrics().GetRedisRoundtripsTotal().WithLabelValues("pipeline_eval_bucket_counter_save").Inc()

	pipeline := rediscli.NewScriptPipeline(bm.redis(), bm.redis().GetWriteHandle())

	// Every call is evaluated on its own below; the first pipeline error is not authoritative.
	_ = pipeline.Exec(dCtx, func(pctx context.Context, pipe redis.Pipeliner) {
		for i := range writes {
			write := &writes[i]
			ttl := 2 * bucketWindowSeconds(write.rule.Period)

			// Limit is not needed for Save in terms of triggering here, but we pass it anyway
			// to maintain script logic.
			limit := int64(write.rule.FailedRequests) - 1

			// The seal key suppresses the increment while the ban this bucket triggered is active.
			write.call = pipeline.EvalSha(pctx, pipe, slidingWindowCounterScriptName,
				write.window.counterKeys(),
				write.increment, write.window.weight, ttl, limit,
				adaptiveEnabled, minPct, maxPct, scaleFactor, staticPct, positive, rwpFloor)
		}
	})

	// ScriptPipeline counts every executed script as one Redis write.
	banHandled := false

	for i := range writes {
		if err := writes[i].call.Err(); err != nil {
			level.Error(bm.logger()).Log(
				definitions.LogKeyGUID, bm.guid,
				definitions.LogKeyMsg, "Failed to update brute force bucket via Lua",
				definitions.LogKeyError, err,
			)

			continue
		}

		result, ok := counterWriteResult(&writes[i])
		if !ok {
			continue
		}

		if !writes[i].countsIncrement(result) {
			bm.reportSuppressedCounterWrite(&writes[i], result)

			continue
		}

		bm.reportCounterWrite(&writes[i], result)

		// Only a counted increment is evidence; a write of a rule this request is already attributed to adds nothing,
		// and a sealed bucket whose own ban is active took none.
		if !banHandled && result.exceeded {
			banHandled = bm.activateCountedBan(&writes[i], result)
		}
	}
}

// counterWriteResult decodes the sliding-window reply of one applied counter write.
func counterWriteResult(write *bucketCounterWrite) (slidingWindowResult, bool) {
	reply, err := write.call.Result()
	if err != nil {
		return slidingWindowResult{}, false
	}

	return parseSlidingWindowResult(reply, float64(write.rule.FailedRequests)-1)
}

// reportCounterWrite emits the counted event of one applied increment from the reply the pipeline already returned.
func (bm *bucketManagerImpl) reportCounterWrite(write *bucketCounterWrite, result slidingWindowResult) {
	if !bm.diagnosticsEnabled() {
		return
	}

	bm.emitCountedEvent(write, result)
}

// reportSuppressedCounterWrite records an increment that a sealed bucket refused; a write without an increment needs
// no record.
func (bm *bucketManagerImpl) reportSuppressedCounterWrite(write *bucketCounterWrite, result slidingWindowResult) {
	if write.increment <= 0 || !result.sealed {
		return
	}

	observeBucketSeal(BucketSealSuppressed)

	util.DebugModuleWithCfg(bm.ctx, bm.cfg(), bm.logger(), definitions.DbgBf,
		definitions.LogKeyGUID, bm.guid, definitions.LogKeyMsg, "Bucket is sealed by its active ban; increment skipped",
		"rule", write.rule.Name)
}

// prepareBucketCounterWrites resolves the sliding-window keys of every rule that can be counted.
func (bm *bucketManagerImpl) prepareBucketCounterWrites(rules []config.BruteForceRule) []bucketCounterWrite {
	writes := make([]bucketCounterWrite, 0, len(rules))

	for i := range rules {
		rule := &rules[i]

		window, network, ok := bm.prepareSlidingWindowState(rule)
		if !ok {
			continue
		}

		util.DebugModuleWithCfg(bm.ctx, bm.cfg(), bm.logger(), definitions.DbgBf, definitions.LogKeyGUID, bm.guid, "store_key", window.currentKey)

		// Only increment if not already triggered by this rule
		increment := 0
		if bm.bruteForceName != rule.Name {
			increment = 1
		}

		writes = append(writes, bucketCounterWrite{
			rule:      rule,
			network:   network,
			window:    window,
			increment: increment,
		})
	}

	return writes
}

// SaveFailedPasswordCounterInRedis adds the failed password hash to a Redis set for brute force protection.
func (bm *bucketManagerImpl) SaveFailedPasswordCounterInRedis() {
	if !bm.cfg().HasRuntimeModule(definitions.ControlBruteForce) {
		return
	}

	if bm.clientIP == "" {
		return
	}

	logger := bm.logger()

	if bm.password.IsZero() {
		level.Debug(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Skipping SaveFailedPasswordCounterInRedis: password is empty",
		)

		return
	}

	passwordHash := bm.currentPasswordHash()
	if passwordHash == "" {
		return
	}

	calls := bm.saveFailedPasswordHash(passwordHash)

	for _, call := range calls {
		if ok := bm.evaluateFailedPasswordHashSave(logger, call); !ok {
			return
		}
	}
}

// failedPasswordHistoryKeys returns account-scoped and IP-scoped history set keys.
func (bm *bucketManagerImpl) failedPasswordHistoryKeys() []string {
	return []string{
		bm.getPasswordHistoryRedisSetKey(true),
		bm.getPasswordHistoryRedisSetKey(false),
	}
}

// saveFailedPasswordHash stores the password hash in the account-scoped and IP-scoped bounded sets with
// one script pipeline on the write handle. Both keys live in different cluster slots, so the pipeline
// replaces two sequential script round trips.
func (bm *bucketManagerImpl) saveFailedPasswordHash(passwordHash string) []*rediscli.ScriptCall {
	keys := make([]string, 0, 2)

	for _, key := range bm.failedPasswordHistoryKeys() {
		if key == "" {
			continue
		}

		util.DebugModuleWithCfg(bm.ctx, bm.cfg(), bm.logger(), definitions.DbgBf, definitions.LogKeyGUID, bm.guid, "set_key", key)

		keys = append(keys, key)
	}

	if len(keys) == 0 {
		return nil
	}

	argTTL := strconv.FormatInt(int64(bm.cfg().GetServer().GetRedis().GetNegCacheTTL().Seconds()), 10)
	argMaxEntries := strconv.Itoa(int(bm.cfg().GetServer().GetMaxPasswordHistoryEntries()))
	calls := make([]*rediscli.ScriptCall, 0, len(keys))

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(bm.ctx, bm.cfg())
	defer cancel()

	stats.GetMetrics().GetRedisRoundtripsTotal().WithLabelValues("pipeline_pw_hist_save").Inc()

	pipeline := rediscli.NewScriptPipeline(bm.redis(), bm.redis().GetWriteHandle())

	// We use a simple script to add to set and expire, but also respect maxEntries if possible.
	// Since it's now a Set, we don't track counters per password, just existence.
	// ScriptPipeline counts every executed script as one Redis write.
	_ = pipeline.Exec(dCtx, func(pctx context.Context, pipe redis.Pipeliner) {
		for _, key := range keys {
			calls = append(calls, pipeline.EvalSha(pctx, pipe, addToSetAndExpireLimitScriptName, []string{key}, passwordHash, argTTL, argMaxEntries))
		}
	})

	return calls
}

// evaluateFailedPasswordHashSave logs the result of one bounded-set write and reports whether to continue.
func (bm *bucketManagerImpl) evaluateFailedPasswordHashSave(logger *slog.Logger, call *rediscli.ScriptCall) bool {
	res, err := call.Result()
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to update failed password set via Lua",
			definitions.LogKeyError, err,
		)

		return false
	}

	if val, ok := res.(int64); ok && val == 0 {
		level.Info(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Too many password hashes for this account (set limit reached)",
		)
	}

	return true
}

// DeleteIPBruteForceRedis removes an IP-based brute force entry from Redis based on the provided rule and rule name.
// It returns the removed Redis key if successful or an empty string otherwise.
// Parameters: `rule` specifies the brute force rule, `ruleName` determines the entry to delete or all if set to "*".
// It handles Redis hash key operations and logs errors encountered during the deletion process.
// Returns: The key of the removed entry and an error, if any occurs.
func (bm *bucketManagerImpl) DeleteIPBruteForceRedis(rule *config.BruteForceRule, ruleName string) (string, error) {
	var removedKey string

	logger := bm.logger()

	if !bm.ruleMatchesDeleteContext(rule) {
		return "", nil
	}

	banKey, networkStr, err := bm.GetBruteForceBanRedisKey(rule)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to get network for brute force rule",
			definitions.LogKeyError, err,
		)

		return "", err
	}

	if banKey == "" || networkStr == "" {
		return removedKey, nil
	}

	prefix := bm.cfg().GetServer().GetRedis().GetPrefix()

	if ruleName == "*" {
		return bm.deleteRuleBan(logger, rule, prefix, banKey, networkStr), nil
	}

	current, err := bm.currentBruteForceBanName(banKey)
	if err != nil {
		return "", err
	}

	if current == ruleName {
		return bm.deleteRuleBan(logger, rule, prefix, banKey, networkStr), nil
	}

	return removedKey, nil
}

// deleteRuleBan deletes the ban key of rule and, when it was removed, the seal of rule's bucket with it.
func (bm *bucketManagerImpl) deleteRuleBan(logger *slog.Logger, rule *config.BruteForceRule, prefix, banKey, networkStr string) string {
	removed := bm.deleteBruteForceBanKey(logger, prefix, banKey, networkStr)
	if removed != "" {
		bm.releaseBucketSeal(logger, rule)
	}

	return removed
}

// ruleMatchesDeleteContext reports whether the current request context can delete a rule ban.
func (bm *bucketManagerImpl) ruleMatchesDeleteContext(rule *config.BruteForceRule) bool {
	return rule.MatchesFilters(bm.protocol, bm.oidcCID, bm.deps.Tenant)
}

// currentBruteForceBanName reads the current bucket name stored in a ban key.
func (bm *bucketManagerImpl) currentBruteForceBanName(banKey string) (string, error) {
	defer stats.GetMetrics().GetRedisReadCounter().Inc()

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(bm.ctx, bm.cfg())
	defer cancel()

	current, err := bm.redis().GetReadHandle().Get(dCtx, banKey).Result()
	if err != nil && !errors2.Is(err, redis.Nil) {
		return "", err
	}

	return current, nil
}

// deleteBruteForceBanKey removes a ban key and its sharded index entry.
func (bm *bucketManagerImpl) deleteBruteForceBanKey(logger *slog.Logger, prefix, banKey, networkStr string) string {
	defer stats.GetMetrics().GetRedisWriteCounter().Inc()

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(bm.ctx, bm.cfg())
	defer cancel()

	removed, err := bm.redis().GetWriteHandle().Del(dCtx, banKey).Result()
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to delete brute force ban key",
			definitions.LogKeyError, err,
		)

		return ""
	}

	if removed == 0 {
		return ""
	}

	bm.removeBanFromIndex(dCtx, prefix, networkStr, logger)

	return banKey
}

// removeBanFromIndex removes a network from the sharded ZSET ban index.
func (bm *bucketManagerImpl) removeBanFromIndex(ctx context.Context, prefix, networkStr string, logger *slog.Logger) {
	shard := rediscli.GetBanIndexShard(networkStr)
	shardKey := rediscli.GetBruteForceBanIndexShardKey(prefix, shard)

	if err := bm.redis().GetWriteHandle().ZRem(ctx, shardKey, networkStr).Err(); err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Error removing network from ban index ZSET",
			definitions.LogKeyError, err,
		)
	}
}

// IsIPAddressBlocked determines if the client's IP address is blocked based on brute force rules.
// It returns a list of bucket names where the IP is detected and a boolean indicating if any blocks are found.
func (bm *bucketManagerImpl) IsIPAddressBlocked() (buckets []string, found bool) {
	if bm.clientIP == "" {
		return nil, false
	}

	tr := monittrace.New("nauthilus/bruteforce")

	ctx, sp := tr.Start(bm.ctx, "bruteforce.is_ip_blocked", attribute.String("client_ip", bm.clientIP))
	defer sp.End()

	buckets = make([]string, 0)
	rules := bm.cfg().GetBruteForce().Buckets
	logger := bm.logger()
	refs := bm.blockedIPFieldRefs(rules, logger)

	if len(refs) == 0 {
		return buckets, false
	}

	cmds, err := bm.pipelineExistsBanKeys(ctx, banFieldRefNetworks(refs), "pipeline_exists_ban_is_blocked")
	if err != nil && !errors2.Is(err, redis.Nil) {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed pipeline EXISTS in IsIPAddressBlocked",
			definitions.LogKeyError, err,
		)

		return buckets, false
	}

	buckets = blockedBucketsFromExists(cmds, refs)
	sp.SetAttributes(attribute.Int("blocked_buckets_count", len(buckets)))

	return buckets, len(buckets) > 0
}

type banFieldRef struct {
	name    string
	network string
}

// blockedIPFieldRefs resolves rule names and networks for ban-key existence checks.
func (bm *bucketManagerImpl) blockedIPFieldRefs(rules []config.BruteForceRule, logger *slog.Logger) []banFieldRef {
	refs := make([]banFieldRef, 0, len(rules))

	for i := range rules {
		network, err := bm.getNetwork(&rules[i])
		if err != nil {
			level.Error(logger).Log(
				definitions.LogKeyGUID, bm.guid,
				definitions.LogKeyMsg, "Failed to get network for brute force rule",
				definitions.LogKeyError, err,
			)

			continue
		}

		if network != nil {
			refs = append(refs, banFieldRef{name: rules[i].Name, network: network.String()})
		}
	}

	return refs
}

// banFieldRefNetworks returns network strings in the same order as their rule refs.
func banFieldRefNetworks(refs []banFieldRef) []string {
	networks := make([]string, len(refs))

	for i, ref := range refs {
		networks[i] = ref.network
	}

	return networks
}

// blockedBucketsFromExists maps successful EXISTS results back to bucket names.
func blockedBucketsFromExists(cmds []*redis.IntCmd, refs []banFieldRef) []string {
	buckets := make([]string, 0)

	for i, cmd := range cmds {
		exists, err := cmd.Result()
		if err != nil || exists == 0 {
			continue
		}

		buckets = append(buckets, refs[i].name)
	}

	return buckets
}

// pipelineExistsBanKeys checks existence of ban keys for the given networks via a Redis pipeline.
// Returns one BoolCmd per network indicating whether an active ban exists.
func (bm *bucketManagerImpl) pipelineExistsBanKeys(ctx context.Context, networks []string, metricLabel string) ([]*redis.IntCmd, error) {
	if len(networks) == 0 {
		return nil, nil
	}

	prefix := bm.cfg().GetServer().GetRedis().GetPrefix()

	defer stats.GetMetrics().GetRedisReadCounter().Inc()

	if metricLabel != "" {
		stats.GetMetrics().GetRedisRoundtripsTotal().WithLabelValues(metricLabel).Inc()
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, bm.cfg())
	defer cancel()

	pipe := bm.redis().GetReadHandle().Pipeline()
	cmds := make([]*redis.IntCmd, len(networks))

	for i, n := range networks {
		banKey := rediscli.GetBruteForceBanKey(prefix, n)
		cmds[i] = pipe.Exists(dCtx, banKey)
	}

	_, err := pipe.Exec(dCtx)

	return cmds, err
}

var _ BucketManager = (*bucketManagerImpl)(nil)

// ShouldEnforceBucketUpdate determines whether brute force bucket counters should be increased.
// It delegates to the internal checkEnforceBruteForceComputation logic which evaluates RWP.
func (bm *bucketManagerImpl) ShouldEnforceBucketUpdate() (bool, error) {
	enforce, err := bm.checkEnforceBruteForceComputation()
	if err != nil {
		return false, err
	}

	bm.rwpDecision = &enforce

	return enforce, nil
}

// rwpScriptArgs holds the pre-computed arguments shared by both the RWP check and commit scripts.
type rwpScriptArgs struct {
	allowKey     string
	passwordHash string
	argThreshold string
	argTTL       string
	argNow       string
}

// buildRWPScriptArgs computes the common arguments needed by both RWPSlidingWindowCheck and RWPSlidingWindowCommit.
// Returns nil if the key or hash cannot be determined.
func (bm *bucketManagerImpl) buildRWPScriptArgs() *rwpScriptArgs {
	allowKey, passwordHash := bm.buildRWPKeyAndHash()
	if allowKey == "" || passwordHash == "" {
		return nil
	}

	cfg := bm.cfg()

	threshold := max(cfg.GetBruteForce().GetRWPAllowedUniqueHashes(), 1)

	ttl := cfg.GetBruteForce().GetRWPWindow()
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}

	return &rwpScriptArgs{
		allowKey:     allowKey,
		passwordHash: passwordHash,
		argThreshold: strconv.FormatUint(uint64(threshold), 10),
		argTTL:       strconv.FormatInt(max(1, int64(math.Ceil(ttl.Seconds()))), 10),
		argNow:       strconv.FormatInt(time.Now().Unix(), 10),
	}
}

// CommitRWPSlidingWindow writes the current password hash into the RWP sliding window.
// It must only be called when the password was genuinely wrong (not rejected by an environment control).
func (bm *bucketManagerImpl) CommitRWPSlidingWindow() (bool, error) {
	args := bm.buildRWPScriptArgs()
	if args == nil {
		return false, nil
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(bm.ctx, bm.cfg())

	started := time.Now()
	result, execErr := rediscli.ExecuteScript(
		dCtx,
		bm.redis(),
		"RWPSlidingWindowCommit",
		rediscli.LuaScripts["RWPSlidingWindowCommit"],
		[]string{args.allowKey},
		args.passwordHash, args.argNow, args.argTTL, args.argThreshold,
	)

	stats.GetMetrics().GetRWPWindowDuration().Observe(time.Since(started).Seconds())

	cancel()

	if execErr != nil {
		level.Warn(bm.logger()).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, fmt.Sprintf("RWPSlidingWindowCommit script error: %v", execErr),
		)

		return false, execErr
	}

	repeated, ok := result.(int64)
	if !ok {
		return false, fmt.Errorf("invalid RWP commit result: %T", result)
	}

	return bm.accountName != "" && repeated == 1, nil
}

// buildRWPKeyAndHash computes the Redis key and full password hash used by RWP.
// Returns empty strings if the password or account cannot be determined.
func (bm *bucketManagerImpl) buildRWPKeyAndHash() (allowKey string, passwordHash string) {
	if bm.password.IsZero() {
		return "", ""
	}

	passwordHash = bm.currentPasswordHash()
	if passwordHash == "" {
		return "", ""
	}

	identity := bm.rwpIdentity()
	if identity == "" {
		return "", ""
	}

	prefix := bm.cfg().GetServer().GetRedis().GetPrefix()

	return RWPAllowanceRedisKey(prefix, bm.scopedPasswordHistoryIP(), identity), passwordHash
}

// rwpIdentity returns the login identity segment of the RWP key: the account-mapping field of a named
// login, otherwise the tenant-qualified account name. The user flush relies on this order to find the windows.
func (bm *bucketManagerImpl) rwpIdentity() string {
	if bm.username != "" {
		return accountcache.GetAccountMappingField(bm.username, bm.protocol, bm.tenantAccount(bm.oidcCID))
	}

	if bm.accountName == "" {
		return ""
	}

	return bm.tenantAccount(bm.accountName)
}

// tenantAccount qualifies an account-scoped key segment with the request tenant. The default tenant keeps the
// segment unchanged, so single-tenant deployments keep their keys.
func (bm *bucketManagerImpl) tenantAccount(segment string) string {
	return accountcache.TenantScoped(bm.deps.Tenant, segment)
}

// currentPasswordHash returns the full normalized password hash used by every Redis read and write.
func (bm *bucketManagerImpl) currentPasswordHash() string {
	return util.PreparedPasswordHashWithConfig(bm.password, bm.cfg())
}

// isRepeatingWrongPassword implements the RWP allowance logic.
// It returns true if the current wrong password should be tolerated (i.e., buckets should NOT be increased),
// only when its hash is already recorded within the rolling window. New hashes never qualify.
// This is a read-only check; the actual write is deferred to CommitRWPSlidingWindow.
func (bm *bucketManagerImpl) isRepeatingWrongPassword() (repeating bool, err error) {
	if call := bm.preAuth.takeRWPCheck(); call != nil {
		return rwpCheckResult(call.Result())
	}

	logger := bm.logger()

	args := bm.buildRWPScriptArgs()
	if args == nil {
		if bm.password.IsZero() {
			level.Debug(logger).Log(
				definitions.LogKeyGUID, bm.guid,
				definitions.LogKeyMsg, "Skipping isRepeatingWrongPassword: password is empty",
			)
		}

		return false, nil
	}

	// Read-only check using Lua script (no ZADD — the write is deferred to CommitRWPSlidingWindow)
	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(bm.ctx, bm.cfg())
	defer cancel()

	return rwpCheckResult(rediscli.ExecuteScript(
		dCtx,
		bm.redis(),
		rwpCheckScriptName,
		rediscli.LuaScripts[rwpCheckScriptName],
		[]string{args.allowKey},
		args.passwordHash, args.argNow, args.argTTL, args.argThreshold,
	))
}

// checkEnforceBruteForceComputation determines if brute force computation must be enforced based on user and password state.
// It returns true if enforcement is needed, or false if not, along with any errors encountered during evaluation.
func (bm *bucketManagerImpl) checkEnforceBruteForceComputation() (bool, error) {
	/*
		- If a user exists (known account), then check for repeating wrong password.
		  - If it is a repeating wrong password, then skip increasing buckets.
		- Otherwise, or if the user is unknown, enforce the brute forcing computation (increase buckets).

		- On storage error, return the error so authentication can fail temporarily.
	*/
	if bm.accountName == "" {
		return true, nil
	}

	repeating, err := bm.isRepeatingWrongPassword()
	if err != nil {
		return false, err
	}

	if repeating {
		return false, nil
	}

	return true, nil
}

// getNetwork parses the client IP and generates a network object based on the provided brute force rule configuration.
// Returns the network object if valid, or an error if the IP address is incorrect or fails parsing.
func (bm *bucketManagerImpl) getNetwork(rule *config.BruteForceRule) (network *net.IPNet, err error) {
	ipAddress := bm.clientIPAddress()
	if ipAddress == nil {
		return nil, fmt.Errorf("%s '%s'", errors.ErrWrongIPAddress, bm.clientIP)
	}

	ipAddress, bits, ok, err := bm.ruleNetworkIP(rule, ipAddress)
	if err != nil || !ok {
		return nil, err
	}

	if network := bm.cachedCIDRNetwork(rule.CIDR); network != nil {
		return network, nil
	}

	network, err = bm.buildCIDRNetwork(rule.CIDR, ipAddress, bits)
	if err != nil {
		return nil, err
	}

	if bm.netByCIDR != nil {
		bm.netByCIDR[rule.CIDR] = network
	}

	return network, nil
}

// clientIPAddress returns the cached or parsed client IP address.
func (bm *bucketManagerImpl) clientIPAddress() net.IP {
	if bm.parsedIP != nil {
		return bm.parsedIP
	}

	bm.parsedIP = net.ParseIP(bm.clientIP)

	return bm.parsedIP
}

// ruleNetworkIP returns the IP bytes and bit length applicable to a brute-force rule.
func (bm *bucketManagerImpl) ruleNetworkIP(rule *config.BruteForceRule, ipAddress net.IP) (net.IP, int, bool, error) {
	if bm.ipIsV4 || (!bm.ipIsV6 && ipAddress.To4() != nil) {
		bm.ipIsV4 = true
		bm.ipIsV6 = false

		if !rule.IPv4 {
			return nil, 0, false, nil
		}

		return ipAddress.To4(), 32, true, nil
	}

	if bm.ipIsV6 || ipAddress.To16() != nil {
		return bm.ruleIPv6NetworkIP(rule, ipAddress)
	}

	return nil, 0, false, nil
}

// ruleIPv6NetworkIP validates and returns IPv6 bytes for a matching rule.
func (bm *bucketManagerImpl) ruleIPv6NetworkIP(rule *config.BruteForceRule, ipAddress net.IP) (net.IP, int, bool, error) {
	bm.ipIsV6 = true
	bm.ipIsV4 = false

	if !rule.IPv6 {
		return nil, 0, false, nil
	}

	if !bm.ipv6Validated {
		if _, err := netaddr.ParseIPv6(bm.clientIP); err != nil {
			return nil, 0, false, err
		}

		bm.ipv6Validated = true
	}

	return ipAddress.To16(), 128, true, nil
}

// cachedCIDRNetwork returns a precalculated network for a CIDR when available.
func (bm *bucketManagerImpl) cachedCIDRNetwork(cidr uint) *net.IPNet {
	if bm.netByCIDR == nil {
		return nil
	}

	network, ok := bm.netByCIDR[cidr]
	if !ok {
		return nil
	}

	return network
}

// buildCIDRNetwork masks an IP address with the given CIDR and bit length.
func (bm *bucketManagerImpl) buildCIDRNetwork(cidr uint, ipAddress net.IP, bits int) (*net.IPNet, error) {
	mask := net.CIDRMask(int(cidr), bits)
	if mask == nil {
		return nil, fmt.Errorf("invalid CIDR %d for client IP '%s'", cidr, bm.clientIP)
	}

	return &net.IPNet{IP: ipAddress.Mask(mask), Mask: mask}, nil
}

// PrepareNetcalc precomputes parsed IP, family and unique CIDR networks for the provided rules.
// This does not change decision logic; it only caches values for reuse within the request.
func (bm *bucketManagerImpl) PrepareNetcalc(rules []config.BruteForceRule) {
	if bm == nil || bm.deps.Cfg == nil {
		return
	}

	tr := monittrace.New("nauthilus/auth")

	_, span := tr.Start(bm.ctx, "bm.preparenetcalc")
	defer span.End()

	bm.ensureNetcalcCache()

	addr, err := bm.prepareNetcalcAddress()
	if err != nil {
		return
	}

	bm.precomputeRuleNetworks(rules, addr)
}

// ensureNetcalcCache initializes the CIDR network cache when needed.
func (bm *bucketManagerImpl) ensureNetcalcCache() {
	if bm.netByCIDR == nil {
		bm.netByCIDR = make(map[uint]*net.IPNet, 8)
	}
}

// prepareNetcalcAddress parses the client IP and updates cached family flags.
func (bm *bucketManagerImpl) prepareNetcalcAddress() (netip.Addr, error) {
	addr, err := netip.ParseAddr(bm.clientIP)
	if err != nil {
		return netip.Addr{}, err
	}

	addr = addr.Unmap()

	bm.ipIsV4 = addr.Is4()
	bm.ipIsV6 = addr.Is6()

	if bm.parsedIP == nil {
		bm.parsedIP = addr.AsSlice()
	}

	if bm.ipIsV6 && !bm.ipv6Validated {
		bm.ipv6Validated = true
	}

	return addr, nil
}

// precomputeRuleNetworks stores unique CIDR networks applicable to the parsed address family.
func (bm *bucketManagerImpl) precomputeRuleNetworks(rules []config.BruteForceRule, addr netip.Addr) {
	for _, r := range rules {
		if !bm.ruleMatchesPreparedFamily(r) {
			continue
		}

		if _, ok := bm.netByCIDR[r.CIDR]; ok {
			continue
		}

		if network := preparedCIDRNetwork(addr, r.CIDR); network != nil {
			bm.netByCIDR[r.CIDR] = network
		}
	}
}

// ruleMatchesPreparedFamily reports whether a rule applies to the parsed IP family.
func (bm *bucketManagerImpl) ruleMatchesPreparedFamily(rule config.BruteForceRule) bool {
	return (!bm.ipIsV4 || rule.IPv4) && (!bm.ipIsV6 || rule.IPv6)
}

// preparedCIDRNetwork returns a standard-library IPNet for a netip CIDR.
func preparedCIDRNetwork(addr netip.Addr, cidr uint) *net.IPNet {
	prefix, err := addr.Prefix(int(cidr))
	if err != nil {
		return nil
	}

	masked := prefix.Masked().Addr()
	ip := net.IP(masked.AsSlice())
	mask := net.CIDRMask(int(cidr), addr.BitLen())

	return &net.IPNet{IP: ip, Mask: mask}
}

// getPasswordHistoryRedisSetKey generates the Redis set key for password history storage based on username and client IP.
func (bm *bucketManagerImpl) getPasswordHistoryRedisSetKey(withUsername bool) (key string) {
	plan := bm.preparePasswordHistoryLoad(nil)
	key = plan.setKey(withUsername)
	plan.logSetKey(key, withUsername)

	return
}

// loadBruteForceBucketCounter loads a brute force bucket counter for the specified rule if the control is enabled.
// It retrieves the bucket counter from Redis, logs the operation, and updates the in-memory counter mapping for the rule.
func (bm *bucketManagerImpl) loadBruteForceBucketCounter(rule *config.BruteForceRule) {
	tr := monittrace.New("nauthilus/bruteforce")

	ctx, sp := tr.Start(bm.ctx, "bruteforce.load_bucket_counter", attribute.String("rule", rule.Name))
	defer sp.End()

	currentKey, prevKey, weight, ok := bm.prepareSlidingWindow(rule)
	if !ok {
		return
	}

	util.DebugModuleWithCfg(ctx, bm.cfg(), bm.logger(), definitions.DbgBf, definitions.LogKeyGUID, bm.guid, "load_key", currentKey)

	// CheckBucketOverLimit or CollectBucketPolicyFacts already ran the same read-only script with the same
	// keys and reputation for this request; running it again would only repeat that round trip.
	if total, ok := bm.bruteForceCounter[rule.Name]; ok {
		sp.SetAttributes(attribute.Int64("total", int64(total)), attribute.Bool("reused", true))

		return
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, bm.cfg())
	defer cancel()

	// Reputation count for the client IP and adaptive scaling configuration
	adaptiveEnabled, minPct, maxPct, scaleFactor, staticPct, positive := bm.getAdaptiveScalingConfig()

	ttl := 2 * bucketWindowSeconds(rule.Period)
	limit := int64(rule.FailedRequests) - 1

	res, err := rediscli.ExecuteScript(dCtx, bm.redis(), slidingWindowCounterScriptName, rediscli.LuaScripts[slidingWindowCounterScriptName],
		[]string{currentKey, prevKey},
		0, weight, ttl, limit,
		adaptiveEnabled, minPct, maxPct, scaleFactor, staticPct, positive)

	stats.GetMetrics().GetRedisReadCounter().Inc()

	if err != nil {
		level.Error(bm.logger()).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to load brute force bucket via Lua",
			definitions.LogKeyError, err,
		)

		return
	}

	total := uint(0)

	if resParts, ok := res.([]any); ok && len(resParts) > 0 {
		if totalStr, ok := resParts[0].(string); ok {
			totalFloat, _ := strconv.ParseFloat(totalStr, 64)
			total = uint(math.Round(totalFloat))
		}
	}

	sp.SetAttributes(attribute.Int64("total", int64(total)))

	if bm.bruteForceCounter == nil {
		bm.bruteForceCounter = make(map[string]uint)
	}

	bm.bruteForceCounter[rule.Name] = total
}

// setPreResultBruteForceRedis stores a brute force ban in Redis as a dedicated per-network key with TTL.
// It uses SET NX PX in one script to avoid race conditions in multi-instance deployments, reads back the ban's end and
// owner, and maintains a sharded ZSET index. Right after the ban write it seals the bucket of window, the window of the
// crossing write, when the active ban belongs to this request's bucket name (also when a lost reply was retried or a
// concurrent crossing of the same rule won); a zero window seals nothing. It returns whether a ban is active (created
// or already present), whether this request created it, its end, and any error encountered.
func (bm *bucketManagerImpl) setPreResultBruteForceRedis(rule *config.BruteForceRule, window slidingWindow) (banWrite, error) {
	tr := monittrace.New("nauthilus/bruteforce")

	ctx, sp := tr.Start(bm.ctx, "bruteforce.set_pre_result", attribute.String("rule", rule.Name))
	defer sp.End()

	prefix := bm.cfg().GetServer().GetRedis().GetPrefix()
	logger := bm.logger()

	network, err := bm.getNetwork(rule)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Error getting network for brute force rule",
			definitions.LogKeyError, err,
		)

		return banWrite{}, err
	}

	networkStr := network.String()
	banKey := rediscli.GetBruteForceBanKey(prefix, networkStr)

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, bm.cfg())
	defer cancel()

	// SET NX PX: only set if no active ban exists for this network (multi-instance safe).
	ban, err := bm.writeBan(dCtx, banKey, rule.GetBanTime().Milliseconds())
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Error setting brute force ban key in Redis",
			definitions.LogKeyError, err,
		)

		// An unconfirmed ban has no known end, so its bucket is not sealed.
		banActive, verifyErr := bm.verifyBanKeyAfterSetError(ctx, logger, banKey, err)
		if banActive {
			bm.emitBanActivatedEvent(pluginapi.BruteForceBanActivationUnconfirmed, rule, network, time.Now())
		}

		return banWrite{active: banActive}, verifyErr
	}

	// Seal first, so the gap in which a counter write still lands unsuppressed stays as short as possible.
	if ban.sealableBy(bm.bruteForceName) {
		bm.sealTriggeringBucket(ctx, rule, window, ban.endMillis)
	}

	if !ban.created {
		// Ban already exists: a concurrent request created it; this request only hits it.
		bm.emitBanHitEvent(rule, network, pluginapi.BruteForceHitActivationRace)

		return ban, nil
	}

	bm.emitBanActivatedEvent(pluginapi.BruteForceBanActivated, rule, network, time.Now())

	// Best-effort: add network to sharded ZSET index.
	bm.addBanToIndex(dCtx, prefix, networkStr, logger)

	return ban, nil
}

// verifyBanKeyAfterSetError checks whether a ban key exists despite a failed SETNX.
func (bm *bucketManagerImpl) verifyBanKeyAfterSetError(
	ctx context.Context,
	logger *slog.Logger,
	banKey string,
	setErr error,
) (bool, error) {
	stats.GetMetrics().GetRedisReadCounter().Inc()

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, bm.cfg())
	defer cancel()

	exists, existsErr := bm.redis().GetReadHandle().Exists(dCtx, banKey).Result()
	if existsErr != nil && !errors2.Is(existsErr, redis.Nil) {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Error verifying brute force ban key in Redis",
			definitions.LogKeyError, existsErr,
		)
	}

	if existsErr == nil && exists > 0 {
		return true, nil
	}

	return false, setErr
}

// addBanToIndex adds a network to the sharded ZSET ban index (best-effort, not atomic with the ban key).
func (bm *bucketManagerImpl) addBanToIndex(ctx context.Context, prefix, networkStr string, logger *slog.Logger) {
	shard := rediscli.GetBanIndexShard(networkStr)
	shardKey := rediscli.GetBruteForceBanIndexShardKey(prefix, shard)
	score := float64(time.Now().Unix())

	if err := bm.redis().GetWriteHandle().ZAddNX(ctx, shardKey, redis.Z{Score: score, Member: networkStr}).Err(); err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Error adding network to ban index ZSET",
			definitions.LogKeyError, err,
		)
	}
}

// updateAffectedAccount records a blocked account in the affected-account set and index.
// It increments the Redis write counter and logs errors encountered during the operations.
func (bm *bucketManagerImpl) updateAffectedAccount() {
	accountName := bm.resolveAccountNameForHistory()
	if accountName == "" {
		return
	}

	tr := monittrace.New("nauthilus/bruteforce")

	ctx, sp := tr.Start(bm.ctx, "bruteforce.update_affected_account", attribute.String("account", accountName))
	defer sp.End()

	logger := bm.logger()

	rwpActive, err := bm.isRWPActive()
	if err != nil {
		level.Warn(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to evaluate RWP decision for affected accounts",
			definitions.LogKeyError, err,
		)

		return
	}

	if rwpActive {
		return
	}

	bm.addAffectedAccount(ctx, logger, accountName)
}

// addAffectedAccount records one counted or blocked request for an account in one write pipeline.
//
// The retention deadline is written first with ZADD GT, so it only ever moves forward, then SADD adds the
// membership and ZADD NX keeps the first-seen score of an indexed account. No membership read is needed. The
// deadline is written regardless of whether cleanup is enabled, so enabling cleanup later never sees stale
// deadlines. S and L share a slot and node, which keeps their order on one connection; I may live on another
// node. Every command is evaluated on its own because Pipelined only reports the first failure.
func (bm *bucketManagerImpl) addAffectedAccount(ctx context.Context, logger *slog.Logger, accountName string) {
	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, bm.cfg())
	defer cancel()

	stats.GetMetrics().GetRedisRoundtripsTotal().WithLabelValues("pipeline_affected_account").Inc()

	// A prefix without a same-slot retention key only loses the deadline; maintenance refuses to run then.
	keys, keysErr := NewAffectedAccountKeys(bm.cfg().GetServer().GetRedis().GetPrefix())
	now := time.Now()

	var retentionCmd, setCmd, indexCmd *redis.IntCmd

	cmds, execErr := bm.redis().GetWriteHandle().Pipelined(dCtx, func(pipe redis.Pipeliner) error {
		if keysErr == nil {
			retentionCmd = pipe.ZAddGT(dCtx, keys.Retention, redis.Z{
				Score:  affectedAccountDeadline(now, AffectedAccountRetention(bm.cfg())),
				Member: accountName,
			})
		}

		setCmd = pipe.SAdd(dCtx, keys.Set, accountName)
		indexCmd = pipe.ZAddNX(dCtx, keys.Index, redis.Z{
			Score:  float64(now.Unix()),
			Member: accountName,
		})

		return nil
	})

	stats.GetMetrics().GetRedisWriteCounter().Add(float64(len(cmds)))

	bm.logAffectedAccountWriteError(logger, retentionCmd, "Error refreshing the affected-account retention deadline")
	bm.logAffectedAccountWriteError(logger, setCmd, "Error adding account to the affected accounts set")
	bm.logAffectedAccountWriteError(logger, indexCmd, "Error adding account to the affected accounts index")

	if err := rediscli.UnattributedPipelineError(execErr, cmds); err != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Error writing the affected-account pipeline",
			definitions.LogKeyError, err,
		)
	}
}

// logAffectedAccountWriteError logs one failed affected-account pipeline command; a nil command was not queued.
func (bm *bucketManagerImpl) logAffectedAccountWriteError(logger *slog.Logger, cmd *redis.IntCmd, msg string) {
	if cmd == nil {
		return
	}

	if err := cmd.Err(); err != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, msg,
			definitions.LogKeyError, err,
		)
	}
}

func (bm *bucketManagerImpl) isRWPActive() (bool, error) {
	if bm.rwpDecision != nil {
		return !*bm.rwpDecision, nil
	}

	enforce, err := bm.checkEnforceBruteForceComputation()
	if err != nil {
		return false, err
	}

	bm.rwpDecision = &enforce

	return !enforce, nil
}

// resolveAccountNameForHistory returns the account name for account-scoped password-history work.
func (bm *bucketManagerImpl) resolveAccountNameForHistory() string {
	account := bm.passwordHistoryAccount()
	if account.name != "" {
		return account.name
	}

	if account.skipMsg != "" {
		level.Debug(bm.logger()).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, account.skipMsg,
		)
	}

	return ""
}

// getAdaptiveScalingConfig returns the global adaptive scaling settings and the windowed count of distinct successful
// accounts that raise the bucket limits.
func (bm *bucketManagerImpl) getAdaptiveScalingConfig() (adaptiveEnabled int, minPct, maxPct uint8, scaleFactor float64, staticPct uint8, positive int64) {
	if bm.tolerate() != nil {
		positive = bm.reputationPositive(bm.tolerate().PositiveWindow(bm.clientIP))
	}

	bfCfg := bm.cfg().GetBruteForce()
	scaleFactor = 1.0

	if bfCfg != nil {
		if bfCfg.GetAdaptiveToleration() {
			adaptiveEnabled = 1
		}

		minPct = bfCfg.GetMinToleratePercent()
		maxPct = bfCfg.GetMaxToleratePercent()
		scaleFactor = bfCfg.GetScaleFactor()
		staticPct = bfCfg.GetToleratePercent()
	}

	return
}

func (bm *bucketManagerImpl) prepareSlidingWindow(rule *config.BruteForceRule) (currentKey, prevKey string, weight float64, ok bool) {
	window, _, ok := bm.prepareSlidingWindowState(rule)

	return window.currentKey, window.prevKey, window.weight, ok
}

// prepareSlidingWindowState resolves the network and window pair of one rule for counter writes.
func (bm *bucketManagerImpl) prepareSlidingWindowState(rule *config.BruteForceRule) (window slidingWindow, network *net.IPNet, ok bool) {
	if !bm.cfg().HasRuntimeModule(definitions.ControlBruteForce) {
		return
	}

	network, err := bm.getNetwork(rule)
	if err != nil {
		level.Error(bm.logger()).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to get network for brute force rule",
			definitions.LogKeyError, err,
		)

		return slidingWindow{}, nil, false
	}

	window = bm.slidingWindowFor(rule, network)
	if window.currentKey == "" {
		return
	}

	ok = true

	return
}

// BucketManagerDeps bundles dependencies for BucketManager.
type BucketManagerDeps struct {
	// Events receives diagnostic brute-force events; nil disables them.
	Events EventEmitter
	// Diagnostic carries request facts for those events.
	Diagnostic DiagnosticContext
	Cfg        config.File
	Logger     *slog.Logger
	Redis      rediscli.Client
	Tolerate   tolerate.Tolerate
	// Tenant qualifies account-scoped state of named tenants: RWP windows, password history and the burst key.
	Tenant string
}

// NewBucketManagerWithDeps creates a new BucketManager instance.
func NewBucketManagerWithDeps(ctx context.Context, guid, clientIP string, deps BucketManagerDeps) BucketManager {
	return &bucketManagerImpl{
		ctx:      ctx,
		deps:     deps,
		guid:     guid,
		clientIP: clientIP,
		scoper:   ipscoper.NewIPScoper().WithCfg(deps.Cfg),
	}
}

// GetPWHistIPsRedisKey generates the Redis key for storing password history associated with IPs for a specific account.
// A request of a named tenant passes the tenant-qualified account name.
func GetPWHistIPsRedisKey(accountName string, cfg config.File) string {
	key := cfg.GetServer().GetRedis().GetPrefix() + definitions.RedisPWHistIPsKey + ":" + accountName

	return key
}

// AccountHistoryKey names the password-history address set of one account in one tenant.
type AccountHistoryKey struct {
	// Account is the plain account name the set belongs to.
	Account string
	// Key is the Redis key of the set.
	Key string
}

// PWHistIPsRedisKeys returns the password-history address sets of accounts in the selected tenants, default tenant
// first for each account. Administrative listings, flushes and the affected-account maintenance use it, because the
// affected-account index holds plain account names.
func PWHistIPsRedisKeys(cfg config.File, tenants accountcache.TenantSelection, accounts ...string) []AccountHistoryKey {
	keys := make([]AccountHistoryKey, 0, len(accounts))

	for _, account := range accounts {
		for _, tenantAccount := range tenants.Accounts(cfg, []string{account}) {
			keys = append(keys, AccountHistoryKey{Account: account, Key: GetPWHistIPsRedisKey(tenantAccount, cfg)})
		}
	}

	return keys
}

// logBucketRuleDebug logs debug information for a brute force rule, including client IP, rule details, and request counts.
func logBucketRuleDebug(bm *bucketManagerImpl, network *net.IPNet, rule *config.BruteForceRule) {
	util.DebugModuleWithCfg(bm.ctx, bm.cfg(), bm.logger(), definitions.DbgBf,
		definitions.LogKeyGUID, bm.guid,
		"limit", rule.FailedRequests,
		definitions.LogKeyClientIP, bm.clientIP,
		"rule_network", fmt.Sprintf("%v", network),
		"rule", rule.Name,
		"counter", bm.bruteForceCounter[rule.Name],
	)
}

// logBucketMatchingRule logs information about a triggered brute force rule, including rule details and client session data.
func logBucketMatchingRule(bm *bucketManagerImpl, network *net.IPNet, rule *config.BruteForceRule, message string) {
	level.Info(bm.logger()).Log(
		definitions.LogKeyGUID, bm.guid,
		definitions.LogKeyBruteForce, message,
		definitions.LogKeyUsername, bm.username,
		definitions.LogKeyClientIP, bm.clientIP,
		"rule_network", fmt.Sprintf("%v", network),
		"rule", rule.Name,
	)
}

// logBruteForceRuleRedisKeyDebug logs debugging information related to brute force rule configuration and Redis key generation.
// It logs details such as rule properties, client IP, session ID, network info, and the generated Redis key.
func logBruteForceRuleRedisKeyDebug(bm *bucketManagerImpl, rule *config.BruteForceRule, network *net.IPNet, key string) {
	util.DebugModuleWithCfg(
		bm.ctx,
		bm.cfg(),
		bm.logger(),
		definitions.DbgBf,
		definitions.LogKeyGUID, bm.guid,
		definitions.LogKeyClientIP, bm.clientIP,
		"rule", rule.Name,
		"period", rule.Period,
		"cidr", rule.CIDR,
		"ipv4", rule.IPv4,
		"ipv6", rule.IPv6,
		"failed_requests", rule.FailedRequests,
		"rule_network", fmt.Sprintf("%v", network),
		"key", key,
	)
}
