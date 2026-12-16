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
	"context"
	"fmt"
	"net"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/bruteforce/l1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"

	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// logBruteForceDebug logs debug information related to brute force authentication attempts.
func (a *AuthState) logBruteForceDebug(ctx context.Context) {
	util.DebugModuleWithCfg(
		ctx,
		a.Cfg(),
		a.Logger(),
		definitions.DbgBf,
		definitions.LogKeyGUID, a.Runtime.GUID,
		definitions.LogKeyClientIP, a.Request.ClientIP,
		definitions.LogKeyClientPort, a.Request.XClientPort,
		definitions.LogKeyClientHost, a.Request.ClientHost,
		definitions.LogKeyClientID, a.Request.XClientID,
		definitions.LogKeyLocalIP, a.Request.XLocalIP,
		definitions.LogKeyPort, a.Request.XPort,
		definitions.LogKeyUsername, a.Request.Username,
		definitions.LogKeyProtocol, a.Request.Protocol.Get(),
		"service", util.WithNotAvailable(a.Request.Service),
		"no-auth", a.Request.NoAuth,
		"list-accounts", a.Request.ListAccounts,
	)
}

// filterActiveBruteForceRules filters and returns the active brute force rules based on protocol and IP family criteria.
func (a *AuthState) filterActiveBruteForceRules(ctx *gin.Context, tr monittrace.Tracer, rules []config.BruteForceRule, ip net.IP) []config.BruteForceRule {
	activeRules := make([]config.BruteForceRule, 0, len(rules))

	var ipFamily string

	switch {
	case ip != nil && ip.To4() != nil:
		ipFamily = "ipv4"
	case ip != nil && ip.To16() != nil:
		ipFamily = "ipv6"
	default:
		ipFamily = "unknown"
	}

	proto := ""
	if a.Request.Protocol != nil {
		proto = a.Request.Protocol.Get()
	}

	_, filterSpan := tr.Start(ctx.Request.Context(), "auth.bruteforce.rule_filter",
		attribute.String("protocol", proto),
		attribute.String("client_ip", a.Request.ClientIP),
		attribute.String("oidc_cid", a.Request.OIDCCID),
		attribute.String("tenant", a.TenantName()),
		attribute.String("ip_family", ipFamily),
		attribute.Int("rules.total", len(rules)),
	)
	defer filterSpan.End()

	skipped := 0

	for _, r := range rules {
		if !a.bruteForceRuleMatches(&r, proto, ip) {
			skipped++

			continue
		}

		activeRules = append(activeRules, r)
	}

	filterSpan.SetAttributes(
		attribute.Int("rules.active", len(activeRules)),
		attribute.Int("rules.skipped", skipped),
	)

	return activeRules
}

// CheckBruteForce checks if a client is triggering brute force detection based on predefined rules and configurations.
// It evaluates conditions like authentication state, IP whitelisting, protocol enforcement, and bucket rate limits.
// Returns true if brute force detection is triggered, and false otherwise.
func (a *AuthState) CheckBruteForce(ctx *gin.Context) (blockClientIP bool) {
	tr, cctx, cspan := a.startBruteForceCheckTrace(ctx)
	requestScope := a.scopeRequestContext(cctx, ctx)

	defer requestScope.Restore()
	defer cspan.End()

	if stopOverall := a.startBruteForceOverallTimer(ctx); stopOverall != nil {
		defer stopOverall()
	}

	cfg := a.cfg()
	if a.skipBruteForceCheck(ctx, cspan, cfg) {
		return false
	}

	defer func() {
		a.recordPolicyBruteForce(ctx, blockClientIP && !a.Runtime.BruteForceError)
	}()

	bfCfg := cfg.GetBruteForce()
	if a.isBruteForceWhitelisted(cctx, cspan, bfCfg) {
		return false
	}

	resource := util.RequestResource(ctx, ctx.Request, a.Request.Service)
	stopTimer := stats.PrometheusTimer(a.Cfg(), definitions.PromBruteForce, "brute_force_check_request_total", resource)

	if stopTimer != nil {
		defer stopTimer()
	}

	defer a.observeBruteForceEvaluation(time.Now())

	ruleTriggered := false

	// Defer to set final outcome
	defer func() {
		cspan.SetAttributes(
			attribute.Bool("triggered", ruleTriggered),
			attribute.String("bf.rule", a.Security.BruteForceName),
		)
	}()

	rules := cfg.GetBruteForceRules()
	if len(rules) == 0 {
		return false
	}

	a.logBruteForceDebug(ctx.Request.Context())

	if !a.isBruteForceCheckProtocolEnabled(cfg) {
		return false
	}

	bm := a.newBruteForceBucketManager(ctx)
	activeRules := a.prepareActiveBruteForceRules(ctx, tr, bm, rules)

	// One pipeline fetches the RWP precheck, the cached bans and the reputation before any decision.
	bm.PrefetchPreAuthState(activeRules)
	a.cacheBruteForceRWPDecision(bm)

	if a.Runtime.BruteForceError {
		return true
	}

	triggered, ruleTriggered := a.runBruteForceRuleCheck(ctx, bm, activeRules)

	return triggered
}

// prepareActiveBruteForceRules filters the rules for this request and precomputes their client networks.
func (a *AuthState) prepareActiveBruteForceRules(
	ctx *gin.Context,
	tr monittrace.Tracer,
	bm bruteforce.BucketManager,
	rules []config.BruteForceRule,
) []config.BruteForceRule {
	activeRules := a.filterActiveBruteForceRules(ctx, tr, rules, net.ParseIP(a.Request.ClientIP))
	bm.PrepareNetcalc(activeRules)

	return activeRules
}

// observeBruteForceEvaluation records the elapsed time of one brute-force rule evaluation.
func (a *AuthState) observeBruteForceEvaluation(start time.Time) {
	stats.GetMetrics().GetBruteForceEvalSeconds().Observe(time.Since(start).Seconds())
}

// startBruteForceCheckTrace starts the tracing span for brute-force checks.
func (a *AuthState) startBruteForceCheckTrace(ctx *gin.Context) (monittrace.Tracer, context.Context, trace.Span) {
	tr := monittrace.New("nauthilus/auth")
	cctx, cspan := tr.Start(ctx.Request.Context(), "auth.bruteforce.check",
		attribute.String("service", a.Request.Service),
		attribute.String("username", a.Request.Username),
		attribute.String("client_ip", a.Request.ClientIP),
		attribute.String("protocol", a.Request.Protocol.Get()),
	)

	return tr, cctx, cspan
}

// startBruteForceOverallTimer starts the top-level brute-force check metric timer.
func (a *AuthState) startBruteForceOverallTimer(ctx *gin.Context) func() {
	resource := util.RequestResource(ctx, ctx.Request, a.Request.Service)

	return stats.PrometheusTimer(a.Cfg(), definitions.PromBruteForce, "bf_overall_total", resource)
}

// isBruteForceWhitelisted checks both soft and hard brute-force whitelists.
func (a *AuthState) isBruteForceWhitelisted(ctx context.Context, span trace.Span, bfCfg *config.BruteForceSection) bool {
	return a.isBruteForceSoftWhitelisted(ctx, span, bfCfg) || a.isBruteForceIPWhitelisted(ctx, span, bfCfg)
}

// isBruteForceCheckProtocolEnabled validates protocol enablement and logs disabled protocols.
func (a *AuthState) isBruteForceCheckProtocolEnabled(cfg config.File) bool {
	if bruteForceProtocolEnabled(cfg, a.Request.Protocol.Get()) {
		return true
	}

	level.Warn(a.logger()).Log(
		definitions.LogKeyGUID, a.Runtime.GUID,
		definitions.LogKeyBruteForce, fmt.Sprintf("Not enabled for protocol '%s'", a.Request.Protocol.Get()))

	return false
}

// runBruteForceRuleCheck evaluates the active rules and applies matched brute-force state.
func (a *AuthState) runBruteForceRuleCheck(
	ctx *gin.Context,
	bm bruteforce.BucketManager,
	activeRules []config.BruteForceRule,
) (bool, bool) {
	eval, abort := a.evaluateBruteForceRules(bm, activeRules)
	if abort {
		a.markBruteForceError(bm.GetBruteForceError())
		return true, false
	}

	// The check decided whether this request hits an existing ban; later counter events carry that fact.
	banActive := eval.alreadyTriggered
	a.Runtime.BruteForceBanActive = &banActive

	if !eval.alreadyTriggered && !eval.ruleTriggered {
		return false, eval.ruleTriggered
	}

	if eval.alreadyTriggered && a.resolveBruteForceAffinity(ctx, bm, eval) {
		return false, false
	}

	return a.enforceBruteForceMatch(ctx, bm, eval)
}

// enforceBruteForceMatch applies the side effects of a matched rule or ban hit: the rules-matched metric, the ban-hit
// event and counters, the verification lease, and the Lua context. A request whose account affinity waits for its
// facts runs it later, from the affinity gate.
func (a *AuthState) enforceBruteForceMatch(
	ctx *gin.Context,
	bm bruteforce.BucketManager,
	eval bruteForceRuleEvaluation,
) (bool, bool) {
	stats.GetMetrics().GetBruteForceRulesMatchedTotal().Inc()

	triggered := bm.ProcessBruteForce(eval.ruleTriggered, eval.alreadyTriggered, &eval.rules[eval.ruleNumber], eval.network, eval.message, func() {
		a.applyTriggeredBruteForceRuntime(bm)
	})
	a.Runtime.bruteForceVerificationLease, a.Runtime.bruteForceVerificationBusy = bm.GetVerificationState()

	if err := bm.GetBruteForceError(); err != nil {
		a.markBruteForceError(err)
		return true, eval.ruleTriggered
	}
	a.storeBruteForceRuntimeHints(ctx, eval)

	if triggered || eval.alreadyTriggered {
		a.updateLuaContext(definitions.ControlBruteForce)
	}

	return triggered || eval.alreadyTriggered, eval.ruleTriggered
}

// applyTriggeredBruteForceRuntime copies matched bucket manager state into AuthState.
func (a *AuthState) applyTriggeredBruteForceRuntime(bm bruteforce.BucketManager) {
	a.Runtime.EnvironmentName = bm.GetEnvironmentName()
	a.Security.BruteForceName = bm.GetBruteForceName()
	a.Security.BruteForceCounter = bm.GetBruteForceCounter()
	a.Runtime.BruteForceToleration = bm.GetTolerationPolicyFact()

	if lam := a.ensureLAM(); lam != nil {
		lam.InitFromBucket(bm.GetLoginAttempts())
		a.Security.LoginAttempts = lam.FailCount()

		return
	}

	a.Security.LoginAttempts = bm.GetLoginAttempts()
}

type bruteForceRuleEvaluation struct {
	network          *net.IPNet
	rules            []config.BruteForceRule
	message          string
	ruleNumber       int
	alreadyTriggered bool
	ruleTriggered    bool
}

// skipBruteForceCheck handles early exits before any bucket lookup is needed.
func (a *AuthState) skipBruteForceCheck(ctx *gin.Context, span trace.Span, cfg config.File) bool {
	if a.Request.NoAuth || a.Request.ListAccounts {
		span.SetAttributes(attribute.Bool("skipped", true), attribute.String("reason", "noauth_or_list"))

		return true
	}

	if !cfg.HasRuntimeModule(definitions.ControlBruteForce) {
		span.SetAttributes(attribute.Bool("skipped", true), attribute.String("reason", "control_disabled"))
		a.markPolicyUnavailable(ctx, "brute_force", "control_disabled")

		return true
	}

	return false
}

// isBruteForceSoftWhitelisted checks user/IP soft whitelist decisions and caches positive hits.
func (a *AuthState) isBruteForceSoftWhitelisted(ctx context.Context, span trace.Span, bfCfg *config.BruteForceSection) bool {
	if bfCfg == nil || !bfCfg.HasSoftWhitelist() {
		return false
	}

	engine := l1.GetEngine()

	swlKey := l1.KeySoftWhitelist(a.Request.Username, a.Request.ClientIP)
	if dec, ok := engine.Get(ctx, swlKey); ok && dec.Allowed {
		a.markBruteForceWhitelist(definitions.SoftWhitelisted)
		span.SetAttributes(attribute.Bool("skipped", true), attribute.String("reason", "soft_whitelisted_l1"))

		return true
	}

	match := a.matchSoftAllowlist(managedlist.ConsumerBruteForce, bfCfg.SoftWhitelist)
	if !match.admitted() {
		return false
	}

	a.markBruteForceWhitelist(definitions.SoftWhitelisted)
	span.SetAttributes(attribute.Bool("skipped", true), attribute.String("reason", "soft_whitelisted"))

	if match.cacheable() {
		engine.Set(ctx, swlKey, l1.Decision{Allowed: true, Reason: "SoftWhitelist"}, time.Second)
	}

	return true
}

// isBruteForceIPWhitelisted checks the hard IP whitelist and caches positive hits.
func (a *AuthState) isBruteForceIPWhitelisted(ctx context.Context, span trace.Span, bfCfg *config.BruteForceSection) bool {
	if bfCfg == nil || len(bfCfg.GetIPWhitelist()) == 0 {
		return false
	}

	engine := l1.GetEngine()

	wlKey := l1.KeyWhitelist(a.Request.ClientIP)
	if dec, ok := engine.Get(ctx, wlKey); ok && dec.Allowed {
		a.markBruteForceWhitelist(definitions.Whitelisted)
		span.SetAttributes(attribute.Bool("skipped", true), attribute.String("reason", "ip_whitelisted_l1"))

		return true
	}

	match := a.matchAllowlist(managedlist.ConsumerBruteForce, bfCfg.IPWhitelist)
	if !match.admitted() {
		return false
	}

	a.markBruteForceWhitelist(definitions.Whitelisted)
	span.SetAttributes(attribute.Bool("skipped", true), attribute.String("reason", "ip_whitelisted"))

	if match.cacheable() {
		engine.Set(ctx, wlKey, l1.Decision{Allowed: true, Reason: "IPWhitelist"}, time.Second)
	}

	return true
}

// markBruteForceWhitelist records whitelist state in additional logs.
func (a *AuthState) markBruteForceWhitelist(value string) {
	a.Runtime.AdditionalLogs = append(a.Runtime.AdditionalLogs, definitions.LogKeyBruteForce)
	a.Runtime.AdditionalLogs = append(a.Runtime.AdditionalLogs, value)
}

// newBruteForceBucketManager builds the bucket manager with request identity attributes.
func (a *AuthState) newBruteForceBucketManager(ctx *gin.Context) bruteforce.BucketManager {
	bm := a.newBruteForceRequestBucketManager(ctx, bruteforce.DiagnosticContext{})

	accountName := backend.GetUserAccountFromCache(ctx.Request.Context(), a.Cfg(), a.Logger(), a.deps.Redis, a.AccountCache(), a.Request.Username, a.Request.Protocol.Get(), a.accountMappingScope(), a.Runtime.GUID)

	return bm.WithPassword(a.Request.Password).WithAccountName(accountName).WithUsername(a.Request.Username)
}

// markBruteForceError records that brute-force protection failed technically and keeps err as a possible
// explanation of the resulting temporary failure.
func (a *AuthState) markBruteForceError(err error) {
	a.Runtime.BruteForceError = true
	a.recordTempFailError(err)
}

// cacheBruteForceRWPDecision stores the repeating-wrong-password precheck as the request's RWP candidate.
func (a *AuthState) cacheBruteForceRWPDecision(bm bruteforce.BucketManager) {
	if needEnforce, err := bm.ShouldEnforceBucketUpdate(); err == nil {
		a.Runtime.BFRWP = !needEnforce
	} else {
		a.markBruteForceError(err)
	}
}

// evaluateBruteForceRules evaluates the repeat and over-limit paths for the active rules.
func (a *AuthState) evaluateBruteForceRules(
	bm bruteforce.BucketManager,
	activeRules []config.BruteForceRule,
) (bruteForceRuleEvaluation, bool) {
	eval := bruteForceRuleEvaluation{
		network: &net.IPNet{},
		rules:   activeRules,
	}

	abort, alreadyTriggered, ruleNumber := bm.CheckRepeatingBruteForcer(activeRules, &eval.network, &eval.message)
	if abort {
		return eval, true
	}

	eval.alreadyTriggered = alreadyTriggered

	eval.ruleNumber = ruleNumber
	if !alreadyTriggered {
		abort, eval.ruleTriggered, eval.ruleNumber = bm.CheckBucketOverLimit(activeRules, &eval.message)
		if abort {
			return eval, true
		}
	}

	a.storeBruteForceBucketPolicyFacts(bm, activeRules, eval.alreadyTriggered, eval.ruleTriggered, eval.ruleNumber, eval.network)

	return eval, false
}

// storeBruteForceRuntimeHints stores post-action hint fields from the matched rule.
func (a *AuthState) storeBruteForceRuntimeHints(ctx *gin.Context, eval bruteForceRuleEvaluation) {
	bfClientNet := a.bruteForceClientNetwork(eval)

	bfRepeating := eval.alreadyTriggered || (a.Security.BruteForceCounter[eval.rules[eval.ruleNumber].Name] >= eval.rules[eval.ruleNumber].GetFailedRequests())
	if !bfRepeating && bfClientNet != "" {
		bfRepeating = bruteForceBanExists(ctx.Request.Context(), a.cfg(), a.deps.Redis, bfClientNet)
	}

	a.Runtime.BFClientNet = bfClientNet
	a.Runtime.BFRepeating = bfRepeating || bruteForceBucketFactsRepeat(a.Runtime.BruteForceBuckets)
}

// bruteForceClientNetwork derives the matched client network for post-action hints.
func (a *AuthState) bruteForceClientNetwork(eval bruteForceRuleEvaluation) string {
	if eval.network != nil && eval.network.IP != nil && eval.network.Mask != nil {
		return eval.network.String()
	}

	if a.Request.ClientIP == "" || eval.rules[eval.ruleNumber].CIDR == 0 {
		return ""
	}

	if _, network, err := net.ParseCIDR(fmt.Sprintf("%s/%d", a.Request.ClientIP, eval.rules[eval.ruleNumber].CIDR)); err == nil && network != nil {
		return network.String()
	}

	return ""
}

// bruteForceBanExists checks whether the network has an active ban. Read errors count as "not banned",
// so the runtime hint never blocks an authentication on its own.
func bruteForceBanExists(ctx context.Context, cfg config.File, redisClient rediscli.Client, network string) bool {
	banKey := rediscli.GetBruteForceBanKey(cfg.GetServer().GetRedis().GetPrefix(), network)

	stats.GetMetrics().GetRedisReadCounter().Inc()

	existsVal, err := redisClient.GetReadHandle().Exists(ctx, banKey).Result()

	return err == nil && existsVal > 0
}

func (a *AuthState) storeBruteForceBucketPolicyFacts(
	bm bruteforce.BucketManager,
	rules []config.BruteForceRule,
	alreadyTriggered bool,
	ruleTriggered bool,
	ruleNumber int,
	network *net.IPNet,
) {
	facts := bm.GetBucketPolicyFacts()
	if len(facts) == 0 {
		collected, err := bm.CollectBucketPolicyFacts(rules)
		if err != nil {
			_ = level.Warn(a.logger()).Log(
				definitions.LogKeyGUID, a.Runtime.GUID,
				definitions.LogKeyMsg, "Failed to collect brute-force bucket policy facts",
				definitions.LogKeyError, err,
			)
		}

		facts = collected
	}

	a.Runtime.BruteForceBuckets = markBruteForceBucketPolicyFacts(facts, rules, alreadyTriggered, ruleTriggered, ruleNumber, network)
	if bruteForceBucketFactsRepeat(a.Runtime.BruteForceBuckets) {
		a.Runtime.BFRepeating = true
	}
}

func markBruteForceBucketPolicyFacts(
	facts []bruteforce.BucketPolicyFact,
	rules []config.BruteForceRule,
	alreadyTriggered bool,
	ruleTriggered bool,
	ruleNumber int,
	network *net.IPNet,
) []bruteforce.BucketPolicyFact {
	marked := append([]bruteforce.BucketPolicyFact(nil), facts...)
	if ruleNumber < 0 || ruleNumber >= len(rules) {
		return marked
	}

	rule := rules[ruleNumber]
	if len(marked) == 0 {
		marked = append(marked, bruteForceBucketFactFromRule(rule, network))
	}

	updated := false

	for i := range marked {
		if marked[i].Name != rule.Name {
			continue
		}

		markBruteForceBucketPolicyFact(&marked[i], alreadyTriggered, ruleTriggered, network)

		updated = true
	}

	if !updated {
		fact := bruteForceBucketFactFromRule(rule, network)
		markBruteForceBucketPolicyFact(&fact, alreadyTriggered, ruleTriggered, network)
		marked = append(marked, fact)
	}

	return marked
}

func bruteForceBucketFactFromRule(rule config.BruteForceRule, network *net.IPNet) bruteforce.BucketPolicyFact {
	effectiveLimit := float64(rule.GetFailedRequests()) - 1
	if effectiveLimit < 0 {
		effectiveLimit = 0
	}

	fact := bruteforce.BucketPolicyFact{
		Name:           rule.Name,
		Limit:          float64(rule.GetFailedRequests()),
		EffectiveLimit: effectiveLimit,
		Remaining:      effectiveLimit,
		Period:         rule.GetPeriod(),
		BanTime:        rule.GetBanTime(),
		CIDR:           rule.GetCIDR(),
		Matched:        true,
	}

	if network != nil {
		fact.ClientNet = network.String()
	}

	return fact
}

func markBruteForceBucketPolicyFact(
	fact *bruteforce.BucketPolicyFact,
	alreadyTriggered bool,
	ruleTriggered bool,
	network *net.IPNet,
) {
	if fact == nil {
		return
	}

	fact.Matched = true
	if network != nil && fact.ClientNet == "" {
		fact.ClientNet = network.String()
	}

	if alreadyTriggered {
		fact.AlreadyBanned = true
	}

	if ruleTriggered {
		fact.OverLimit = true
	}

	fact.Repeating = fact.Repeating || alreadyTriggered || ruleTriggered
}

func bruteForceBucketFactsRepeat(facts []bruteforce.BucketPolicyFact) bool {
	for i := range facts {
		if facts[i].Repeating {
			return true
		}
	}

	return false
}

// commitRWPSlidingWindow commits the request's password to the RWP sliding window and marks the request as
// committed. Callers reach it only for evidence bruteForceEvidenceCounts accepted, so an unverified password is
// recorded only when learning opted in.
func (a *AuthState) commitRWPSlidingWindow(bm bruteforce.BucketManager) (bool, error) {
	repeated, err := bm.CommitRWPSlidingWindow()
	if err == nil {
		a.Runtime.BFRWPCommitted = true
	}

	return repeated, err
}

// bruteForceLearningEnabled checks the configured feature and concrete environment aliases.
func bruteForceLearningEnabled(bfCfg *config.BruteForceSection, featureName string, environmentName string) bool {
	if bfCfg == nil {
		return false
	}

	return bfCfg.LearnFromControl(featureName) || bfCfg.LearnFromControl(environmentName)
}

// UpdateBruteForceBucketsCounter updates brute force protection rules based on client and protocol details.
func (a *AuthState) UpdateBruteForceBucketsCounter(ctx *gin.Context) {
	a.updateBruteForceBucketsCounter(ctx, "", bruteforce.CountSourceBackendFailure)
}

// bruteForceUpdateEnabled reports whether a failed request may change brute-force counters at all.
func (a *AuthState) bruteForceUpdateEnabled(ctx *gin.Context) bool {
	cfg := a.cfg()

	if !cfg.HasRuntimeModule(definitions.ControlBruteForce) {
		return false
	}

	bfCfg := cfg.GetBruteForce()
	if bfCfg == nil {
		return false
	}

	a.logBruteForceDebug(ctx.Request.Context())

	if a.Request.NoAuth || a.Request.ListAccounts {
		return false
	}

	if !bruteForceProtocolEnabled(a.cfg(), a.Request.Protocol.Get()) {
		return false
	}

	return !a.isBruteForceUpdateIPWhitelisted(bfCfg)
}

// skipUndecidedRWPCount records an unavailable RWP verdict and leaves the counters untouched.
//
// The verdict is unknown, not negative. Counting here would let a storage outage turn a repeating password into an
// attack signal and ban the address it came from. This is deliberately fail-open for the counter. It is only safe
// because applyBackendResult turns BruteForceError into a temporary failure, which never grants access. Callers that
// reject before authentication answer on their own and are unaffected. Watch
// bruteforce_rwp_decisions_total{verdict="undecided"} against "counted": a sustained rise means accounting is blind,
// not that traffic is clean.
func (a *AuthState) skipUndecidedRWPCount(err error) {
	a.markBruteForceError(err)
	a.Runtime.BFRWP = false

	stats.GetMetrics().GetRWPDecisionsTotal().WithLabelValues("undecided").Inc()
	level.Warn(a.Logger()).Log(
		definitions.LogKeyGUID, a.Runtime.GUID,
		definitions.LogKeyMsg, "RWP verdict unavailable; not counting this request",
		definitions.LogKeyError, err,
	)
}

// policyBruteForceCountSource names the Policy brute_force_update obligation with its learning feature.
func policyBruteForceCountSource(featureName string) string {
	if featureName == "" {
		return bruteforce.CountSourcePolicyUpdatePrefix
	}

	return bruteforce.CountSourcePolicyUpdatePrefix + ":" + featureName
}

// updateBruteForceBucketsCounter updates buckets with optional policy learning-source context. countSource names the
// decision point for diagnostic counted events. Only credential evidence that bruteForceEvidenceCounts accepts reaches
// the RWP window and the buckets.
func (a *AuthState) updateBruteForceBucketsCounter(ctx *gin.Context, learningSource string, countSource string) {
	tr := monittrace.New("nauthilus/auth")
	uctx, uspan := tr.Start(ctx.Request.Context(), "auth.bruteforce.update",
		attribute.String("service", a.Request.Service),
		attribute.String("username", a.Request.Username),
		attribute.String("client_ip", a.Request.ClientIP),
		attribute.String("protocol", a.Request.Protocol.Get()),
		attribute.String("bf.rule", a.Security.BruteForceName),
	)

	requestScope := a.scopeRequestContext(uctx, ctx)

	defer requestScope.Restore()
	defer uspan.End()

	resource := util.RequestResource(ctx, ctx.Request, a.Request.Service)

	// Overall timer for updating BF buckets after an auth failure
	if stop := stats.PrometheusTimer(a.Cfg(), definitions.PromBruteForce, "bf_update_overall_total", resource); stop != nil {
		defer stop()
	}

	if !a.bruteForceUpdateEnabled(ctx) {
		return
	}

	// One request is one failure: a repeated update would classify the request's own committed hash as a repeat and
	// rewrite the verdict that toleration accounting reads.
	if a.Runtime.BFRWPCommitted {
		return
	}

	if !a.bruteForceEvidenceCounts(learningSource, countSource) {
		return
	}

	matchedPeriod := a.matchedBruteForceUpdatePeriod(uspan)
	bm := a.newBruteForceUpdateBucketManager(ctx, bruteforce.DiagnosticContext{
		CountSource: countSource, BanActive: a.Runtime.BruteForceBanActive,
		ThresholdTolerated: a.Runtime.BruteForceToleration.SuppressedBlock,
	})

	// The commit classifies the confirmed failure atomically; precheck hints are not authoritative.
	repeated, err := a.commitRWPSlidingWindow(bm)
	if err != nil {
		a.skipUndecidedRWPCount(err)

		return
	}

	a.Runtime.BFRWP = repeated

	if a.Runtime.BFRWP {
		stats.GetMetrics().GetRWPDecisionsTotal().WithLabelValues("repeated").Inc()
		a.activateRWPAllowance(bm)

		return
	}

	stats.GetMetrics().GetRWPDecisionsTotal().WithLabelValues("counted").Inc()
	a.saveBruteForceBucketCounters(ctx, bm, matchedPeriod)
}

// isBruteForceUpdateIPWhitelisted checks whether bucket updates should skip a whitelisted IP.
func (a *AuthState) isBruteForceUpdateIPWhitelisted(bfCfg *config.BruteForceSection) bool {
	return len(bfCfg.IPWhitelist) > 0 && a.isInAllowlist(managedlist.ConsumerBruteForce, bfCfg.IPWhitelist)
}

// matchedBruteForceUpdatePeriod returns the period of the matched rule for counter updates.
func (a *AuthState) matchedBruteForceUpdatePeriod(span trace.Span) time.Duration {
	matchedPeriod := time.Duration(0)

	for _, rule := range a.cfg().GetBruteForceRules() {
		if a.Security.BruteForceName != rule.Name {
			continue
		}

		matchedPeriod = rule.Period.Round(time.Second)

		span.SetAttributes(
			attribute.String("bf.matched_rule", rule.Name),
			attribute.String("bf.period", matchedPeriod.String()),
		)

		break
	}

	return matchedPeriod
}

// bruteForceRuleMatches reports whether rule applies to the protocol, OIDC client, tenant and address of the request.
func (a *AuthState) bruteForceRuleMatches(rule *config.BruteForceRule, protocol string, ip net.IP) bool {
	return rule.MatchesContext(protocol, a.Request.OIDCCID, a.Request.Tenant, ip)
}

// newBruteForceRequestBucketManager shares request context and dependencies between reads and writes. diagnostic
// carries the request facts of diagnostic brute-force events.
func (a *AuthState) newBruteForceRequestBucketManager(
	ctx *gin.Context,
	diagnostic bruteforce.DiagnosticContext,
) bruteforce.BucketManager {
	deps := a.BucketManagerDeps()
	deps.Events = a.deps.BruteForceEvents
	deps.Diagnostic = diagnostic

	bm := bruteforce.NewBucketManagerWithDeps(ctx.Request.Context(), a.Runtime.GUID, a.Request.ClientIP, deps)
	if a.Request.Protocol != nil {
		bm = bm.WithProtocol(a.Request.Protocol.Get())
	}
	if a.Request.OIDCCID != "" {
		bm = bm.WithOIDCCID(a.Request.OIDCCID)
	}

	return bm.WithUsername(a.Request.Username).WithPassword(a.Request.Password)
}

// newBruteForceUpdateBucketManager resolves the post-authentication account for failed-result accounting.
func (a *AuthState) newBruteForceUpdateBucketManager(
	ctx *gin.Context,
	diagnostic bruteforce.DiagnosticContext,
) bruteforce.BucketManager {
	return a.newBruteForceRequestBucketManager(ctx, diagnostic).WithAccountName(a.bruteForceUpdateAccountName(ctx))
}

// bruteForceUpdateAccountName resolves account name without Redis when local state already knows it.
func (a *AuthState) bruteForceUpdateAccountName(ctx *gin.Context) string {
	accountName := a.GetAccount()
	if accountName != "" {
		return accountName
	}

	if acc, ok := a.AccountCache().Get(a.Request.Username, a.Request.Protocol.Get(), a.accountMappingScope()); ok {
		return acc
	}

	return backend.GetUserAccountFromCache(ctx.Request.Context(), a.Cfg(), a.Logger(), a.deps.Redis, a.AccountCache(), a.Request.Username, a.Request.Protocol.Get(), a.accountMappingScope(), a.Runtime.GUID)
}

// activateRWPAllowance records a confirmed failed request that must not increase brute-force buckets.
func (a *AuthState) activateRWPAllowance(bm bruteforce.BucketManager) bool {
	a.Runtime.BFRWP = true
	a.logRWPAllowanceActive()

	bm.ProcessPWHist()

	return false
}

// logRWPAllowanceActive records the confirmed request-level RWP allowance decision.
func (a *AuthState) logRWPAllowanceActive() {
	level.Info(a.Logger()).Log(
		definitions.LogKeyGUID, a.Runtime.GUID,
		definitions.LogKeyBruteForce, "RWP allowance active",
		definitions.LogKeyUsername, a.Request.Username,
		definitions.LogKeyClientIP, a.Request.ClientIP,
		"allowed_unique_hashes", a.cfg().GetBruteForce().GetRWPAllowedUniqueHashes(),
	)
}

// saveBruteForceBucketCounters writes counters for active rules matching the request context.
// Rules shorter than the matched rule's period are skipped.
//
// The bf_update_loop_total timer observes the batched counter write once per call. It used to observe
// every rule iteration separately; since all selected counters are written in one script pipeline, one
// observation now covers the whole write.
func (a *AuthState) saveBruteForceBucketCounters(ctx *gin.Context, bm bruteforce.BucketManager, matchedPeriod time.Duration) {
	proto := ""
	if a.Request.Protocol != nil {
		proto = a.Request.Protocol.Get()
	}

	ip := net.ParseIP(a.Request.ClientIP)
	rules := a.cfg().GetBruteForceRules()
	selected := make([]config.BruteForceRule, 0, len(rules))

	for _, rule := range rules {
		if !a.bruteForceRuleMatches(&rule, proto, ip) {
			continue
		}

		if matchedPeriod == 0 || rule.Period.Round(time.Second) >= matchedPeriod {
			selected = append(selected, rule)
		}
	}

	resource := util.RequestResource(ctx, ctx.Request, a.Request.Service)
	if stopTimer := stats.PrometheusTimer(a.Cfg(), definitions.PromBruteForce, "bf_update_loop_total", resource); stopTimer != nil {
		defer stopTimer()
	}

	// All selected counters share one reputation read and one script pipeline.
	bm.SaveBruteForceBucketCountersToRedis(selected)

	// A failed ban write leaves an over-limit network open; answer like any unavailable protection.
	if err := bm.GetBruteForceError(); err != nil {
		a.markBruteForceError(err)
	}
}
