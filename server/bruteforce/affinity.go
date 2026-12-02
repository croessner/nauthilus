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
	"github.com/croessner/nauthilus/v4/server/localcache"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/redis/go-redis/v9"
)

const (
	// affinityBudgetWindow is the window of the pass-through failure budgets.
	affinityBudgetWindow = 24 * time.Hour

	// affinityMaxNetworks bounds the known networks kept per login; the oldest are dropped first.
	affinityMaxNetworks = 20

	// affinityRecordInterval throttles the success write of one login and network per process.
	affinityRecordInterval = time.Hour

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
	AffinityVerdictError                  = "error"
	AffinityVerdictRefunded               = "refunded"
)

// affinityRecorded remembers recent success writes so a polling client does not write on every login.
var affinityRecorded = localcache.NewMemoryShardedCache(16, affinityRecordInterval, affinityRecordInterval)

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
	OIDCCID  string
}

// identity returns the key segment of the known networks: the login on one protocol and OIDC client, or an empty
// string without a username.
func (l AffinityLogin) identity() string {
	if l.Username == "" {
		return ""
	}

	return accountcache.GetAccountMappingField(l.Username, l.Protocol, l.OIDCCID)
}

// budgetIdentity returns the key segment of the login failure budget: the username alone, so one person's budget is
// shared across protocols and OIDC clients instead of multiplied by them.
func (l AffinityLogin) budgetIdentity() string {
	return AffinityBudgetIdentity(l.Username)
}

// AffinityNetwork returns the known-network form of clientIP under the configured affinity prefix lengths, or an empty
// string for an invalid address.
func AffinityNetwork(cfg config.File, clientIP string) string {
	ip := net.ParseIP(clientIP)
	if ip == nil || cfg == nil {
		return ""
	}

	bits, ipv4 := 128, false
	if v4 := ip.To4(); v4 != nil {
		ip, bits, ipv4 = v4, 32, true
	}

	mask := net.CIDRMask(int(cfg.GetBruteForce().GetAffinityCIDR(ipv4)), bits)
	network := &net.IPNet{IP: ip.Mask(mask), Mask: mask}

	return network.String()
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
		return
	}

	throttleKey := identity + "|" + network
	if _, recent := affinityRecorded.Get(throttleKey); recent {
		return
	}

	if err := a.writeSuccess(ctx, identity, network); err != nil {
		level.Warn(a.logger).Log(definitions.LogKeyMsg, "Failed to record account affinity", definitions.LogKeyError, err)

		return
	}

	affinityRecorded.Set(throttleKey, true, affinityRecordInterval)
}

// writeSuccess stores one known network and trims expired and surplus members in one pipeline.
func (a *Affinity) writeSuccess(ctx context.Context, identity string, network string) error {
	bfCfg := a.cfg.GetBruteForce()
	retention := bfCfg.GetAffinityRetention()
	key := a.networksKey(identity)
	now := a.now()

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, a.cfg)
	defer cancel()

	stats.GetMetrics().GetRedisWriteCounter().Inc()

	_, err := rediscli.ExecuteWritePipeline(dCtx, a.redis, func(pipe redis.Pipeliner) error {
		pipe.ZAdd(dCtx, key, redis.Z{Score: float64(now.Unix()), Member: network})
		pipe.ZRemRangeByScore(dCtx, key, "-inf", "("+strconv.FormatInt(now.Add(-retention).Unix(), 10))
		pipe.ZRemRangeByRank(dCtx, key, 0, -(affinityMaxNetworks + 1))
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

	admission := a.admit(ctx, login, clientIP, password)

	stats.GetMetrics().GetAffinityDecisionsTotal().WithLabelValues(admission.Verdict).Inc()

	return admission
}

// admit runs the affinity lookup and both budget reservations.
func (a *Affinity) admit(ctx context.Context, login AffinityLogin, clientIP string, password secret.Value) AffinityAdmission {
	identity := login.identity()
	network := a.network(clientIP)
	passwordHash := util.PreparedPasswordHashWithConfig(password, a.cfg)

	if identity == "" || network == "" || passwordHash == "" {
		return AffinityAdmission{Verdict: AffinityVerdictNoAffinity}
	}

	known, err := a.knownNetwork(ctx, identity, network)
	if err != nil {
		return a.admissionError(err)
	}

	if !known {
		return AffinityAdmission{Verdict: AffinityVerdictNoAffinity}
	}

	return a.reserveBudgets(ctx, login.budgetIdentity(), network, passwordHash)
}

// reserveBudgets reserves the login budget first and the network budget second; a refused network reservation
// releases the login reservation again. The two budgets live in different Cluster slots, so the pair is not one atomic
// step: a crash between both calls can leave a login unit held until its window ends.
func (a *Affinity) reserveBudgets(ctx context.Context, budgetIdentity string, network string, passwordHash string) AffinityAdmission {
	bfCfg := a.cfg.GetBruteForce()
	loginReservation := affinityReservation{key: a.loginBudgetKey(budgetIdentity), member: passwordHash}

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

	networkReservation := affinityReservation{key: a.networkBudgetKey(network), member: budgetIdentity + "|" + passwordHash}

	networkAdmitted, networkGeneration, err := a.reserve(ctx, networkReservation, bfCfg.GetAffinityNetworkFailureBudget())
	if err != nil || !networkAdmitted {
		a.release(ctx, admission.reservation)

		if err != nil {
			return a.admissionError(err)
		}

		return AffinityAdmission{Verdict: AffinityVerdictNetworkBudgetExhausted}
	}

	networkReservation.generation = networkGeneration
	admission.reservation = append(admission.reservation, networkReservation)

	return admission
}

// Refund releases the held reservations of an admitted request whose credential check did not prove a wrong password.
// A member is removed only when its last holder releases it and no verified failure committed it, so a parallel
// request still being checked keeps the slot.
func (a *Affinity) Refund(ctx context.Context, admission AffinityAdmission) {
	if a == nil || !admission.Admitted {
		return
	}

	if a.release(ctx, admission.reservation) > 0 {
		stats.GetMetrics().GetAffinityDecisionsTotal().WithLabelValues(AffinityVerdictRefunded).Inc()
	}
}

// Commit marks every member of an admitted request whose password the backend rejected as consumed, also a member it
// only reused: the holders are dropped, so no later release removes it, and the score moves to now, so the unit lasts
// one window after the latest verified failure with that password. Errors are logged; a missing commit only returns
// one unit early.
func (a *Affinity) Commit(ctx context.Context, admission AffinityAdmission) {
	if a == nil || !admission.Admitted {
		return
	}

	window := int64(affinityBudgetWindow.Seconds())

	for _, reservation := range admission.reservation {
		if _, err := a.runBudgetScript(ctx, affinityCommitScript, reservation, reservation.generation, a.score(), window); err != nil {
			level.Warn(a.logger).Log(definitions.LogKeyMsg, "Failed to commit account-affinity budget", definitions.LogKeyError, err)
		}
	}
}

// knownNetwork reports whether the login authenticated from network within the retention.
func (a *Affinity) knownNetwork(ctx context.Context, identity string, network string) (bool, error) {
	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, a.cfg)
	defer cancel()

	stats.GetMetrics().GetRedisReadCounter().Inc()

	score, err := a.redis.GetReadHandle().ZScore(dCtx, a.networksKey(identity), network).Result()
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
		int64(affinityBudgetWindow.Seconds()), budget, newAffinityGeneration())
	if err != nil {
		return false, "", err
	}

	parts, ok := result.([]any)
	if !ok || len(parts) != 2 {
		return false, "", fmt.Errorf("invalid affinity reservation result: %T", result)
	}

	admitted, _ := parts[0].(int64)
	generation, _ := parts[1].(string)

	return admitted == 1, generation, nil
}

// release gives up the held reservations and returns how many members it removed. Errors are logged because a member
// left behind only costs budget until its window ends.
func (a *Affinity) release(ctx context.Context, reservations []affinityReservation) int {
	removed := 0

	for _, reservation := range reservations {
		if !reservation.held() {
			continue
		}

		result, err := a.runBudgetScript(ctx, affinityReleaseScript, reservation, reservation.generation)
		if err != nil {
			level.Warn(a.logger).Log(definitions.LogKeyMsg, "Failed to refund account-affinity budget", definitions.LogKeyError, err)

			continue
		}

		if count, ok := result.(int64); ok {
			removed += int(count)
		}
	}

	return removed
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
