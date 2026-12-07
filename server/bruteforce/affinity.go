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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/ipscoper"
	"github.com/croessner/nauthilus/v4/server/localcache"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/redis/go-redis/v9"
)

const (
	// affinityRecordCleanup is how often the record throttle drops expired entries; Get ignores them before that.
	affinityRecordCleanup = 10 * time.Minute

	// affinityReserveScript names the budget reservation script.
	affinityReserveScript = "AffinityReserve"

	// affinityReleaseScript names the budget refund script.
	affinityReleaseScript = "AffinityRelease"

	// affinityCommitScript names the script that marks a reservation as consumed by a verified failure.
	affinityCommitScript = "AffinityCommit"
)

// Verdicts of the bruteforce_affinity_decisions_total metric.
const (
	AffinityVerdictAdmitted               = "admitted"
	AffinityVerdictNoAffinity             = "no_affinity"
	AffinityVerdictLoginBudgetExhausted   = "login_budget_exhausted"
	AffinityVerdictNetworkBudgetExhausted = "network_budget_exhausted"
	AffinityVerdictFactBudgetExhausted    = "fact_budget_exhausted"
	AffinityVerdictError                  = "error"
)

// affinityRecorded remembers until when a recent success write suppresses the next one, so a polling client does not
// write on every login. Each entry holds its own deadline from the configured record interval.
var affinityRecorded = localcache.NewMemoryShardedCache(16, config.DefaultAffinityRecordInterval, affinityRecordCleanup)

// ResetAffinityRecordThrottle forgets which successes this process wrote recently; tests use it between isolated
// Redis instances.
func ResetAffinityRecordThrottle() {
	affinityRecorded.Clear()
}

// AffinityLogin identifies the login an affinity entry belongs to: the account-mapping field of the typed login, so it
// stays addressable before authentication even when the account cache expired during a ban.
type AffinityLogin struct {
	Username string
	Protocol string
	// OIDCCID is the operator-controlled mapping tail: the OIDC client ID, tenant-qualified for named tenants.
	OIDCCID string
	// Tenant is the tenant of the request; it separates the login budgets of equal usernames in different tenants.
	Tenant string
}

// identity returns the key segment of the known networks: the login on one protocol and OIDC client, or an empty
// string without a username.
func (l AffinityLogin) identity() string {
	if l.Username == "" {
		return ""
	}

	return accountcache.GetAccountMappingField(l.Username, l.Protocol, l.OIDCCID)
}

// budgetIdentity returns the key segment of the login failure budget: the username within its tenant, so one
// person's budget is shared across protocols and OIDC clients instead of multiplied by them, but never across tenants.
func (l AffinityLogin) budgetIdentity() string {
	return AffinityBudgetIdentity(accountcache.TenantScoped(l.Tenant, l.Username))
}

// AffinityNetwork returns the known-network form of clientIP under the affinity scope of ip_scoping, or an empty
// string for an invalid address or a missing configuration.
func AffinityNetwork(cfg config.File, clientIP string) string {
	if cfg == nil || net.ParseIP(clientIP) == nil {
		return ""
	}

	return ipscoper.NewIPScoper().WithCfg(cfg).Scope(ipscoper.ScopeAffinity, clientIP)
}

// AffinityAdmission is the outcome of one pass-through check. Only an admitted request carries reservations; its
// verdict settles them (Commit for a verified wrong password, Refund otherwise).
type AffinityAdmission struct {
	Verdict     string
	reservation []affinityReservation
	Admitted    bool
}

// affinityReservation is one budget member a request uses. generation identifies the hold of an uncommitted member:
// it is set when the request added the member or reused it while another request still held it, and it is empty for
// a reused committed member. Release and commit act only while the member still carries that generation, so a hold
// from before an administrative flush or an expiry can neither free a newer hold nor re-add its member.
type affinityReservation struct {
	kind       string
	key        string
	member     string
	generation string
}

// held reports whether the request holds an uncommitted member.
func (r affinityReservation) held() bool {
	return r.generation != ""
}

// Affinity records the networks from which a login authenticated successfully and admits such logins through an
// active ban against per-login and per-network failure budgets.
type Affinity struct {
	cfg    config.File
	logger *slog.Logger
	redis  rediscli.Client
	now    func() time.Time
}

// NewAffinity returns the affinity component for one request.
func NewAffinity(cfg config.File, logger *slog.Logger, redisClient rediscli.Client) *Affinity {
	return &Affinity{cfg: cfg, logger: logger, redis: redisClient, now: time.Now}
}

// Enabled reports whether the pass-through is configured.
func (a *Affinity) Enabled() bool {
	return a != nil && a.cfg != nil && a.redis != nil && a.cfg.GetBruteForce().IsAffinityEnabled()
}

// RecordSuccess remembers the client network of a verified password success. Write errors are logged only: a missing
// entry costs a later pass-through, never an authentication.
func (a *Affinity) RecordSuccess(ctx context.Context, login AffinityLogin, clientIP string) {
	if !a.Enabled() {
		return
	}

	identity := login.identity()
	network := a.network(clientIP)

	if identity == "" || network == "" {
		observeAffinityRecord(AffinityRecordSkipped, AffinityKeyNetwork)

		return
	}

	throttleKey := identity + "|" + network
	if a.recentlyRecorded(throttleKey) {
		observeAffinityRecord(AffinityRecordThrottled, AffinityKeyNetwork)

		return
	}

	maxNetworks := a.cfg.GetBruteForce().GetAffinityMaxKnownNetworks()
	if err := a.writeMember(ctx, a.networksKey(identity), network, maxNetworks); err != nil {
		observeAffinityRecord(AffinityRecordError, AffinityKeyNetwork)
		level.Warn(a.logger).Log(definitions.LogKeyMsg, "Failed to record account affinity", definitions.LogKeyError, err)

		return
	}

	observeAffinityRecord(AffinityRecordRecorded, AffinityKeyNetwork)

	a.markRecorded(throttleKey)
}

// markRecorded suppresses the next write of throttleKey on this instance for the configured record interval.
func (a *Affinity) markRecorded(throttleKey string) {
	interval := a.cfg.GetBruteForce().GetAffinityRecordInterval()
	affinityRecorded.Set(throttleKey, a.now().Add(interval), interval)
}

// recentlyRecorded reports whether this instance wrote throttleKey within the record interval of the affinity clock.
func (a *Affinity) recentlyRecorded(throttleKey string) bool {
	value, found := affinityRecorded.Get(throttleKey)
	if !found {
		return false
	}

	deadline, ok := value.(time.Time)

	return ok && a.now().Before(deadline)
}

// writeMember stores one known member of a login and trims expired members and members beyond maxMembers in one
// pipeline.
func (a *Affinity) writeMember(ctx context.Context, key string, member string, maxMembers uint) error {
	retention := a.cfg.GetBruteForce().GetAffinityRetention()
	now := a.now()

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, a.cfg)
	defer cancel()

	stats.GetMetrics().GetRedisWriteCounter().Inc()

	_, err := rediscli.ExecuteWritePipeline(dCtx, a.redis, func(pipe redis.Pipeliner) error {
		pipe.ZAdd(dCtx, key, redis.Z{Score: float64(now.Unix()), Member: member})
		pipe.ZRemRangeByScore(dCtx, key, "-inf", "("+strconv.FormatInt(now.Add(-retention).Unix(), 10))
		pipe.ZRemRangeByRank(dCtx, key, 0, -(int64(maxMembers) + 1))
		pipe.Expire(dCtx, key, retention)

		return nil
	})

	return err
}

// Admit decides whether a request behind an active ban gets its password verified. It requires a known network of
// the login and reserves one unit of the username's budget and of the known network's budget; a client retrying one
// password reuses its reservation. Any store error keeps the request blocked.
func (a *Affinity) Admit(ctx context.Context, login AffinityLogin, clientIP string, password secret.Value) AffinityAdmission {
	if !a.Enabled() {
		return AffinityAdmission{Verdict: AffinityVerdictNoAffinity}
	}

	return a.admit(ctx, login, clientIP, password)
}

// ObserveAffinityDecision counts the final pass-through verdict of one request behind an active ban.
func ObserveAffinityDecision(verdict string) {
	stats.GetMetrics().GetAffinityDecisionsTotal().WithLabelValues(verdict).Inc()
}

// admit runs the affinity lookup and both budget reservations.
func (a *Affinity) admit(ctx context.Context, login AffinityLogin, clientIP string, password secret.Value) AffinityAdmission {
	identity := login.identity()
	network := a.network(clientIP)
	passwordHash := util.PreparedPasswordHashWithConfig(password, a.cfg)

	if identity == "" || network == "" || passwordHash == "" {
		return AffinityAdmission{Verdict: AffinityVerdictNoAffinity}
	}

	known, err := a.knownMember(ctx, a.networksKey(identity), network)
	if err != nil {
		return a.admissionError(err)
	}

	if !known {
		return AffinityAdmission{Verdict: AffinityVerdictNoAffinity}
	}

	observeAffinityMatch(AffinityKeyNetwork, ipFamily(clientIP))

	return a.reserveBudgets(ctx, login.budgetIdentity(), passwordHash, affinityBudget{
		kind: AffinityBudgetNetwork, key: a.networkBudgetKey(network),
		limit: a.cfg.GetBruteForce().GetAffinityNetworkFailureBudget(), exhausted: AffinityVerdictNetworkBudgetExhausted,
	})
}

// affinityBudget is the budget a match reserves next to the login budget: the known network's or the fact value's.
type affinityBudget struct {
	kind      string
	key       string
	exhausted string
	limit     uint
}

// reserveBudgets reserves the login budget first and the matched budget second; a refused second reservation
// releases the login reservation again. The two budgets live in different Cluster slots, so the pair is not one atomic
// step: a crash between both calls can leave a login unit held until its window ends.
func (a *Affinity) reserveBudgets(ctx context.Context, budgetIdentity string, passwordHash string, matched affinityBudget) AffinityAdmission {
	bfCfg := a.cfg.GetBruteForce()
	loginReservation := affinityReservation{
		kind: AffinityBudgetLogin, key: a.loginBudgetKey(budgetIdentity), member: passwordHash,
	}

	loginAdmitted, loginGeneration, err := a.reserve(ctx, loginReservation, bfCfg.GetAffinityLoginFailureBudget())
	if err != nil {
		return a.admissionError(err)
	}

	if !loginAdmitted {
		return AffinityAdmission{Verdict: AffinityVerdictLoginBudgetExhausted}
	}

	loginReservation.generation = loginGeneration
	admission := AffinityAdmission{
		Verdict: AffinityVerdictAdmitted, Admitted: true, reservation: []affinityReservation{loginReservation},
	}

	matchedReservation := affinityReservation{kind: matched.kind, key: matched.key, member: budgetIdentity + "|" + passwordHash}

	matchedAdmitted, matchedGeneration, err := a.reserve(ctx, matchedReservation, matched.limit)
	if err != nil || !matchedAdmitted {
		a.release(ctx, admission.reservation, AffinityBudgetReleased)

		if err != nil {
			return a.admissionError(err)
		}

		return AffinityAdmission{Verdict: matched.exhausted}
	}

	matchedReservation.generation = matchedGeneration
	admission.reservation = append(admission.reservation, matchedReservation)

	return admission
}

// Refund releases the held reservations of an admitted request whose credential check did not prove a wrong password.
// A member is removed only when its last holder releases it and no verified failure committed it, so a parallel
// request still being checked keeps the slot.
func (a *Affinity) Refund(ctx context.Context, admission AffinityAdmission) {
	if a == nil || !admission.Admitted {
		return
	}

	a.release(ctx, admission.reservation, AffinityBudgetRefunded)
}

// Commit marks every member of an admitted request whose password the backend rejected as consumed, also a member it
// only reused: the holders are dropped, so no later release removes it, and the score moves to now, so the unit lasts
// one window after the latest verified failure with that password. Errors are logged; a missing commit only returns
// one unit early.
func (a *Affinity) Commit(ctx context.Context, admission AffinityAdmission) {
	if a == nil || !admission.Admitted {
		return
	}

	window := a.budgetWindowSeconds()

	for _, reservation := range admission.reservation {
		if _, err := a.runBudgetScript(ctx, affinityCommitScript, reservation, reservation.generation, a.score(), window); err != nil {
			level.Warn(a.logger).Log(definitions.LogKeyMsg, "Failed to commit account-affinity budget", definitions.LogKeyError, err)

			continue
		}

		observeAffinityBudget(reservation.kind, AffinityBudgetCommitted)
	}
}

// knownMember reports whether member of the known set key was recorded within the retention.
func (a *Affinity) knownMember(ctx context.Context, key string, member string) (bool, error) {
	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, a.cfg)
	defer cancel()

	stats.GetMetrics().GetRedisReadCounter().Inc()

	score, err := a.redis.GetReadHandle().ZScore(dCtx, key, member).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	oldest := a.now().Add(-a.cfg.GetBruteForce().GetAffinityRetention()).Unix()

	return int64(score) >= oldest, nil
}

// reserve runs the atomic budget reservation of one member and returns whether it admitted the request and the
// generation of the hold it took, empty when it reused a committed member.
func (a *Affinity) reserve(ctx context.Context, reservation affinityReservation, budget uint) (bool, string, error) {
	result, err := a.runBudgetScript(ctx, affinityReserveScript, reservation, a.score(),
		a.budgetWindowSeconds(), budget, newAffinityGeneration())
	if err != nil {
		return false, "", err
	}

	parts, ok := result.([]any)
	if !ok || len(parts) != 2 {
		return false, "", fmt.Errorf("invalid affinity reservation result: %T", result)
	}

	admitted, _ := parts[0].(int64)
	generation, _ := parts[1].(string)

	if admitted == 1 {
		observeAffinityBudget(reservation.kind, AffinityBudgetReserved)
	} else {
		observeAffinityBudget(reservation.kind, AffinityBudgetExhausted)
	}

	return admitted == 1, generation, nil
}

// release gives up the held reservations and counts every removed member with outcome. Errors are logged because a
// member left behind only costs budget until its window ends.
func (a *Affinity) release(ctx context.Context, reservations []affinityReservation, outcome string) {
	for _, reservation := range reservations {
		if !reservation.held() {
			continue
		}

		result, err := a.runBudgetScript(ctx, affinityReleaseScript, reservation, reservation.generation)
		if err != nil {
			level.Warn(a.logger).Log(definitions.LogKeyMsg, "Failed to refund account-affinity budget", definitions.LogKeyError, err)

			continue
		}

		if count, ok := result.(int64); ok && count > 0 {
			observeAffinityBudget(reservation.kind, outcome)
		}
	}
}

// runBudgetScript runs one budget script on the member's budget set and its holder hash, which share one Cluster slot.
func (a *Affinity) runBudgetScript(ctx context.Context, script string, reservation affinityReservation, args ...any) (any, error) {
	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, a.cfg)
	defer cancel()

	return rediscli.ExecuteScript(dCtx, a.redis, script, rediscli.LuaScripts[script],
		[]string{reservation.key, AffinityBudgetHoldersRedisKey(reservation.key)}, append([]any{reservation.member}, args...)...)
}

// score returns the score of a budget member: the current time in seconds with a microsecond fraction.
func (a *Affinity) score() string {
	return strconv.FormatFloat(float64(a.now().UnixMicro())/1e6, 'f', 6, 64)
}

// newAffinityGeneration returns a random generation for a new hold.
func newAffinityGeneration() string {
	return strconv.FormatUint(rand.Uint64(), 36)
}

// admissionError logs a store error and keeps the request blocked.
func (a *Affinity) admissionError(err error) AffinityAdmission {
	level.Warn(a.logger).Log(definitions.LogKeyMsg, "Account-affinity check failed; request stays blocked", definitions.LogKeyError, err)

	return AffinityAdmission{Verdict: AffinityVerdictError}
}

// budgetWindowSeconds returns the configured budget window in whole seconds, the unit of the budget scripts.
func (a *Affinity) budgetWindowSeconds() int64 {
	return int64(a.cfg.GetBruteForce().GetAffinityBudgetWindow().Seconds())
}

// network returns the known-network form of clientIP.
func (a *Affinity) network(clientIP string) string {
	return AffinityNetwork(a.cfg, clientIP)
}

// networksKey returns the key of the known networks of one login.
func (a *Affinity) networksKey(identity string) string {
	return AffinityNetworksRedisKey(a.prefix(), identity)
}

// loginBudgetKey returns the key of the pass-through failure budget of one username.
func (a *Affinity) loginBudgetKey(budgetIdentity string) string {
	return AffinityLoginBudgetRedisKey(a.prefix(), budgetIdentity)
}

// networkBudgetKey returns the key of the pass-through failure budget of one known network.
func (a *Affinity) networkBudgetKey(network string) string {
	return AffinityNetworkBudgetRedisKey(a.prefix(), network)
}

// prefix returns the configured Redis key prefix.
func (a *Affinity) prefix() string {
	return a.cfg.GetServer().GetRedis().GetPrefix()
}
