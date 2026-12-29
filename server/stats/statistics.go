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

package stats

import (
	"context"
	"log/slog"
	"runtime"
	"sync"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/lualib/connmgr"
	"github.com/croessner/nauthilus/v4/server/util"

	"github.com/mackerelio/go-osstat/cpu"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	reloader     Reloader
	initReloader sync.Once
)

// Reloader defines an interface for components that support reinitialization or refreshing their state or configuration.
type Reloader interface {
	// Reload triggers the reinitialization or refresh of the implementing component, reloading its state or configuration.
	Reload()

	// GetLastReload retrieves the timestamp of the most recent reload operation as a time.Time value.
	GetLastReload() time.Time

	// GetLastReloadFloat64 returns the last reload timestamp as a float64 representing milliseconds since the Unix epoch.
	GetLastReloadFloat64() float64
}

// ReloaderImp is a thread-safe implementation of the Reloader interface, managing state reinitialization timestamps.
type ReloaderImp struct {
	lastReloadTime time.Time
	mu             sync.RWMutex
}

// Reload updates the lastReloadTime with the current timestamp while ensuring thread-safe access via a mutex lock.
func (r *ReloaderImp) Reload() {
	r.mu.Lock()

	defer r.mu.Unlock()

	r.lastReloadTime = time.Now()
}

// GetLastReload returns the timestamp of the last reload action performed by the ReloaderImp instance.
func (r *ReloaderImp) GetLastReload() time.Time {
	r.mu.RLock()

	defer r.mu.RUnlock()

	return r.lastReloadTime
}

// GetLastReloadFloat64 returns the last reload timestamp as a float64 representing milliseconds since the Unix epoch.
func (r *ReloaderImp) GetLastReloadFloat64() float64 {
	return float64(r.GetLastReload().UnixMilli())
}

var _ Reloader = &ReloaderImp{}

// NewReloader creates and returns a new instance of a struct implementing the Reloader interface.
func NewReloader() Reloader {
	return &ReloaderImp{}
}

// GetReloader returns a singleton instance of Reloader, initializing it if not already created.
func GetReloader() Reloader {
	initReloader.Do(func() {
		if reloader == nil {
			reloader = NewReloader()
		}
	})

	return reloader
}

// init initializes metrics for last reload timestamp, application start timestamp, and current server connections.
func init() {
	reloader = GetReloader()

	reloader.Reload()

	promauto.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "last_reload_timestamp",
			Help: "Unix timestamp of the last reload",
		},
		reloader.GetLastReloadFloat64,
	)

	startTime := time.Now()

	promauto.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "start_timestamp",
			Help: "Unix timestamp of the application start",
		},
		func() float64 {
			return float64(startTime.UnixMilli())
		},
	)
}

var (
	metrics     Metrics
	initMetrics sync.Once
)

const (
	metricBackendLabel          = "backend"
	metricBoundaryLabel         = "boundary"
	metricBucketLabel           = "bucket"
	metricCheckpointLabel       = "checkpoint"
	metricVerdictLabel          = "verdict"
	metricTolerationModeLabel   = "mode"
	metricClientIDLabel         = "client_id"
	metricCodeLabel             = "code"
	metricDescriptionLabel      = "description"
	metricDimensionLabel        = "dimension"
	metricDirectionLabel        = "direction"
	metricErrorClassLabel       = "error_class"
	metricEventLabel            = "event"
	metricFamilyLabel           = "family"
	metricFromLabel             = "from"
	metricGrantTypeLabel        = "grant_type"
	metricInstanceNameLabel     = "instance_name"
	metricKeyLabel              = "key"
	metricKindLabel             = "kind"
	metricLoginsLabel           = "logins"
	metricMethodLabel           = "method"
	metricOpLabel               = "op"
	metricOperationLabel        = "operation"
	metricOutcomeLabel          = "outcome"
	metricPathLabel             = "path"
	metricPhaseLabel            = "phase"
	metricPoolLabel             = "pool"
	metricPoolNameLabel         = "pool_name"
	metricProtocolLabel         = "protocol"
	metricReasonLabel           = "reason"
	metricResourceLabel         = "resource"
	metricRBLLabel              = "rbl"
	metricServerStatusLabel     = "server_status"
	metricServiceLabel          = "service"
	metricStatusLabel           = "status"
	metricStateLabel            = "state"
	metricTargetLabel           = "target"
	metricTaskLabel             = "task"
	metricToLabel               = "to"
	metricTransportLabel        = "transport"
	metricTypeLabel             = "type"
	metricVersionLabel          = "version"
	pluginCallMetricResultLabel = "result"
	pluginMetricModuleLabel     = "module"
)

var pluginCallMetricLabels = []string{pluginMetricModuleLabel, "component", "extension_point", metricMethodLabel, pluginCallMetricResultLabel}

var authenticationResponseTimeBuckets = []float64{
	0.001, 0.0025, 0.005, 0.0075,
	0.01, 0.015, 0.02, 0.03, 0.04, 0.05,
	0.075, 0.1, 0.15, 0.25, 0.5, 1, 2.5, 5,
}

// Metrics ist ein Interface, das alle Getter-Methoden für Metriken definiert.
type Metrics interface {
	// GetInstanceInfo provides metrics about the version information using a GaugeVec with a "version" label.
	GetInstanceInfo() *prometheus.GaugeVec

	// GetLdapCacheHitsTotal returns a counter vector tracking the total number of LDAP cache hits with specified labels.
	GetLdapCacheHitsTotal() *prometheus.CounterVec

	// GetLdapAuthRateLimitedTotal returns a CounterVec for rate-limited auth requests.
	GetLdapAuthRateLimitedTotal() *prometheus.CounterVec

	// GetLdapCacheMissesTotal returns a Prometheus CounterVec tracking the total number of LDAP cache misses.
	GetLdapCacheMissesTotal() *prometheus.CounterVec

	// GetLdapCacheEntries provides a metric gauge vector for tracking the current number of LDAP cache entries.
	GetLdapCacheEntries() *prometheus.GaugeVec

	// GetLdapCacheEvictionsTotal returns a CounterVec metric tracking the total number of LDAP cache evictions.
	GetLdapCacheEvictionsTotal() *prometheus.CounterVec

	// GetLdapErrorsTotal returns a CounterVec for LDAP errors with labels {pool, op, code}.
	GetLdapErrorsTotal() *prometheus.CounterVec

	// GetLdapRetriesTotal returns a CounterVec for LDAP retries with labels {pool, op}.
	GetLdapRetriesTotal() *prometheus.CounterVec

	// GetCurrentRequests is a Prometheus Gauge metric that tracks the number of current requests being processed by the server.
	GetCurrentRequests() prometheus.Gauge

	// GetHTTPRequestsTotal returns a Prometheus CounterVec that tracks the total HTTP requests processed, with a "path" label.
	GetHTTPRequestsTotal() *prometheus.CounterVec

	// GetHTTPResponseTimeSeconds provides a Prometheus HistogramVec that tracks HTTP response times, with a "path" label.
	GetHTTPResponseTimeSeconds() *prometheus.HistogramVec

	// GetGRPCRequestsTotal returns a counter vector tracking completed gRPC requests by bounded method and status code.
	GetGRPCRequestsTotal() *prometheus.CounterVec

	// GetGRPCResponseTimeSeconds returns a histogram vector tracking gRPC response-boundary durations by bounded method.
	GetGRPCResponseTimeSeconds() *prometheus.HistogramVec

	// GetAuthenticationResponseTimeSeconds tracks authentication response latency by bounded transport, outcome, and protocol.
	GetAuthenticationResponseTimeSeconds() *prometheus.HistogramVec

	// GetLoginsCounter tracks the total number of login attempts (failed and successful) as a Prometheus CounterVec.
	GetLoginsCounter() *prometheus.CounterVec

	// GetRedisReadCounter counts the total number of Redis read operations.
	GetRedisReadCounter() prometheus.Counter

	// GetRedisWriteCounter counts the total number of Redis write operations.
	GetRedisWriteCounter() prometheus.Counter

	// GetFunctionDuration tracks the time spent in functions as a Prometheus HistogramVec, with "service" and "task" labels.
	GetFunctionDuration() *prometheus.HistogramVec

	// GetRblDuration tracks the duration of DNS RBL lookups as a Prometheus HistogramVec.
	GetRblDuration() *prometheus.HistogramVec

	// GetCacheHits counts the total number of cache hits as a Prometheus Counter.
	GetCacheHits() prometheus.Counter

	// GetCacheMisses counts the total number of cache misses as a Prometheus Counter.
	GetCacheMisses() prometheus.Counter

	// GetRedisHits tracks the total number of times a free connection was found in the Redis pool as a Prometheus CounterVec.
	GetRedisHits() *prometheus.CounterVec

	// GetRedisMisses tracks the total number of times a free connection was NOT found in the Redis pool as a Prometheus CounterVec.
	GetRedisMisses() *prometheus.CounterVec

	// GetRedisTimeouts tracks the total number of wait timeouts for Redis connections as a Prometheus CounterVec.
	GetRedisTimeouts() *prometheus.CounterVec

	// GetRedisTotalConns tracks the total number of Redis connections in the pool as a Prometheus GaugeVec.
	GetRedisTotalConns() *prometheus.GaugeVec

	// GetRedisIdleConns tracks the total number of idle Redis connections in the pool as a Prometheus GaugeVec.
	GetRedisIdleConns() *prometheus.GaugeVec

	// GetRedisStaleConns tracks the total number of stale connections removed from the Redis pool as a Prometheus GaugeVec.
	GetRedisStaleConns() *prometheus.GaugeVec

	// GetBruteForceRejected tracks the total number of brute force attempts rejected, categorized by bucket, as a Prometheus CounterVec.
	GetBruteForceRejected() *prometheus.CounterVec

	// GetBackchannelCallerAuthTotal counts backchannel caller authentication outcomes by bounded transport and outcome.
	GetBackchannelCallerAuthTotal() *prometheus.CounterVec

	// GetRWPDecisionsTotal counts repeating-wrong-password verdicts by outcome:
	// repeated, counted, undecided, skipped_unverified or skipped_authenticated. Undecided means the store could not
	// answer, which is the one case that must never be read as an attack. The skipped verdicts are updates that never
	// reached the RWP window: an unverified password without learning, or a verified correct one.
	GetRWPDecisionsTotal() *prometheus.CounterVec

	// GetAffinityDecisionsTotal counts the account-affinity pass-through decisions for requests behind an active ban:
	// admitted, no_affinity, login_budget_exhausted, network_budget_exhausted or error; one verdict per request.
	GetAffinityDecisionsTotal() *prometheus.CounterVec

	// GetAffinityMatchesTotal counts what a pass-through check matched, by key (network or the configured fact name)
	// and IP family (ipv4, ipv6, or none for a fact).
	GetAffinityMatchesTotal() *prometheus.CounterVec

	// GetAffinityRecordsTotal counts the learning of known networks and fact values on verified successes, by outcome
	// (recorded, throttled, skipped, error) and key.
	GetAffinityRecordsTotal() *prometheus.CounterVec

	// GetAffinityBudgetTotal counts the pass-through budget lifecycle by kind (login, network, fact) and outcome
	// (reserved, exhausted, committed, refunded, released).
	GetAffinityBudgetTotal() *prometheus.CounterVec

	// GetVerificationLeaseTotal counts the verification leases of buckets over their limit without an active ban, by
	// outcome (acquired, busy, error, released, release_failed).
	GetVerificationLeaseTotal() *prometheus.CounterVec

	// GetBanActivationsTotal counts written brute-force bans by bucket and kind: counted (a failure crossed the limit)
	// or verified_reactivation (a verified failure on a bucket that stayed over its limit after its ban ended).
	GetBanActivationsTotal() *prometheus.CounterVec

	// GetBucketSealTotal counts the seals of buckets that triggered a ban, by outcome: sealed (the bucket ends with
	// its ban), expired (the ban had already ended on the bucket's Redis node), error (the seal could not be written)
	// or suppressed (an increment skipped a sealed bucket).
	GetBucketSealTotal() *prometheus.CounterVec

	// GetRWPWindowDuration observes how long one RWP sliding-window round-trip takes.
	GetRWPWindowDuration() prometheus.Histogram

	// GetTolerationDecisionsTotal counts toleration lookups by resulting mode.
	GetTolerationDecisionsTotal() *prometheus.CounterVec

	// GetTolerationPercent observes the tolerated percentage actually applied.
	GetTolerationPercent() prometheus.Histogram

	// GetBruteForceHits counts the total number of brute force hits before being rejected as a Prometheus CounterVec.
	GetBruteForceHits() *prometheus.CounterVec

	// GetRejectedProtocols tracks the total number of protocol rejection attempts as a Prometheus CounterVec, categorized by protocol.
	GetRejectedProtocols() *prometheus.CounterVec

	// GetAcceptedProtocols counts the total number of protocol acceptance attempts as a Prometheus CounterVec, categorized by protocol.
	GetAcceptedProtocols() *prometheus.CounterVec

	// GetBackendServerStatus tracks the status of monitored backend servers as a Prometheus GaugeVec, categorized by server status.
	GetBackendServerStatus() *prometheus.GaugeVec

	// GetLdapPoolStatus provides metrics about actively used connections in the LDAP connection pool as a Prometheus GaugeVec.
	GetLdapPoolStatus() *prometheus.GaugeVec

	// GetLdapOpenConnections tracks the number of currently open LDAP connections as a Prometheus GaugeVec.
	GetLdapOpenConnections() *prometheus.GaugeVec

	// GetLdapStaleConnections tracks the number of stale LDAP connections requiring closure as a Prometheus GaugeVec.
	GetLdapStaleConnections() *prometheus.GaugeVec

	// GetLdapPoolSize provides the size of the LDAP connection pool as a Prometheus GaugeVec.
	GetLdapPoolSize() *prometheus.GaugeVec

	// GetLdapIdlePoolSize tracks the number of idle LDAP pool connections as a Prometheus GaugeVec.
	GetLdapIdlePoolSize() *prometheus.GaugeVec

	// GetLdapQueueDepth tracks the current depth of LDAP queues (lookup/auth) per pool as a Prometheus GaugeVec.
	GetLdapQueueDepth() *prometheus.GaugeVec

	// GetLdapQueueWaitSeconds tracks the time spent waiting in LDAP queues (enqueue to dequeue) as a Prometheus HistogramVec.
	GetLdapQueueWaitSeconds() *prometheus.HistogramVec

	// GetLdapQueueDroppedTotal counts dropped LDAP requests due to queue overflow as a Prometheus CounterVec.
	GetLdapQueueDroppedTotal() *prometheus.CounterVec

	// GetLdapBreakerState exposes circuit breaker state per LDAP target: 0=closed, 1=open, 2=half-open.
	GetLdapBreakerState() *prometheus.GaugeVec

	// GetLdapTargetHealth exposes 0/1 health status per LDAP target.
	GetLdapTargetHealth() *prometheus.GaugeVec

	// GetLdapTargetInflight exposes current in-flight requests per LDAP target.
	GetLdapTargetInflight() *prometheus.GaugeVec

	// GetLuaQueueDepth returns a Prometheus GaugeVec metric tracking the depth of the Lua request queue per backend.
	GetLuaQueueDepth() *prometheus.GaugeVec

	// GetLuaQueueWaitSeconds returns a histogram vector tracking wait times for requests in the Lua script execution queue.
	GetLuaQueueWaitSeconds() *prometheus.HistogramVec

	// GetLuaQueueDroppedTotal returns a CounterVec metric that tracks the total number of Lua queue requests dropped.
	GetLuaQueueDroppedTotal() *prometheus.CounterVec

	// GetLuaVMInUse returns a prometheus.GaugeVec tracking the current number of Lua virtual machines in use.
	GetLuaVMInUse() *prometheus.GaugeVec

	// GetLuaVMReplacedTotal returns a prometheus.CounterVec that tracks the total count of replaced Lua virtual machines.
	GetLuaVMReplacedTotal() *prometheus.CounterVec

	// GetRblRejected tracks the total number of DNS RBL request rejections as a Prometheus CounterVec, categorized by RBL.
	GetRblRejected() *prometheus.CounterVec

	// GetGenericConnections tracks the current number of established generic connections as a Prometheus GaugeVec, categorized by description, target, and direction.
	GetGenericConnections() *prometheus.GaugeVec

	// GetBruteForceEvalSeconds measures end-to-end latency of the brute-force evaluation path.
	GetBruteForceEvalSeconds() prometheus.Histogram

	// GetBruteForceCacheHitsTotal counts in-process cache/burst gating hits within the brute-force path, labeled by kind.
	GetBruteForceCacheHitsTotal() *prometheus.CounterVec

	// GetPasswordChecksTotal counts finished password checks by password kind (main, app) and result.
	GetPasswordChecksTotal() *prometheus.CounterVec

	// GetBruteForceRulesMatchedTotal counts how often a brute-force rule matched (pre or final).
	GetBruteForceRulesMatchedTotal() prometheus.Counter

	// GetRedisRoundtripsTotal counts Redis roundtrips attributable to the brute-force path, labeled by kind.
	GetRedisRoundtripsTotal() *prometheus.CounterVec

	// GetIdpLoginsTotal tracks the total number of IDP logins.
	GetIdpLoginsTotal() *prometheus.CounterVec

	// GetIdpTokensIssuedTotal tracks the total number of IDP tokens issued.
	GetIdpTokensIssuedTotal() *prometheus.CounterVec

	// GetIdpConsentTotal tracks the total number of IDP consent operations.
	GetIdpConsentTotal() *prometheus.CounterVec

	// GetIdpTokenIntrospectionsTotal tracks the OIDC token introspections by calling client and outcome.
	GetIdpTokenIntrospectionsTotal() *prometheus.CounterVec

	// GetIdpMfaOperationsTotal tracks the total number of IDP MFA operations.
	GetIdpMfaOperationsTotal() *prometheus.CounterVec

	// GetPluginAuthEventsTotal tracks host step-event delivery outcomes (delivered, dropped, failed).
	GetPluginAuthEventsTotal() *prometheus.CounterVec

	// GetIdpDynamicClientRegistrationsTotal tracks bounded dynamic-registration outcomes.
	GetIdpDynamicClientRegistrationsTotal() *prometheus.CounterVec
	// GetIdpDynamicClientRegistrationDurationSeconds tracks DCR request latency without unbounded labels.
	GetIdpDynamicClientRegistrationDurationSeconds() prometheus.Histogram

	// GetWebAuthnCeremonyReferenceCookieBytes tracks the bounded dedicated cookie size.
	GetWebAuthnCeremonyReferenceCookieBytes() prometheus.Histogram

	// GetWebAuthnCeremonyReferenceOperationsTotal tracks bounded store, take, and delete outcomes.
	GetWebAuthnCeremonyReferenceOperationsTotal() *prometheus.CounterVec

	// GetAuthFSMTransitionsTotal tracks auth FSM transitions labeled by from/event/to.
	GetAuthFSMTransitionsTotal() *prometheus.CounterVec

	// GetAuthnFSMGuardViolationsTotal counts policy permits the host-evidence auth FSM rejected, by bounded
	// operation and checkpoint.
	GetAuthnFSMGuardViolationsTotal() *prometheus.CounterVec

	// GetPluginCallsTotal tracks host-invoked native plugin calls with bounded component labels.
	GetPluginCallsTotal() *prometheus.CounterVec

	// GetPluginCallDurationSeconds tracks native plugin call duration with bounded component labels.
	GetPluginCallDurationSeconds() *prometheus.HistogramVec

	// GetPluginReconfigureTotal tracks per-module outcomes of native plugin config reloads.
	GetPluginReconfigureTotal() *prometheus.CounterVec

	// GetPostActionPlanDurationSeconds tracks complete accepted post-action plan duration by result.
	GetPostActionPlanDurationSeconds() *prometheus.HistogramVec

	// GetPostActionEffectStatesTotal tracks bounded supervisor transitions without correlation labels.
	GetPostActionEffectStatesTotal() *prometheus.CounterVec

	// GetPostActionAcceptanceFailuresTotal counts rejected post-action ownership transfers by error class.
	GetPostActionAcceptanceFailuresTotal() *prometheus.CounterVec

	// GetPolicyAuthnAdmissionRejectionsTotal counts internal authn sessions rejected for capacity by bounded reason.
	GetPolicyAuthnAdmissionRejectionsTotal() *prometheus.CounterVec

	// GetAuthApplicationErrorsTotal counts unexpected auth application errors answered as tempfail by bounded transport.
	GetAuthApplicationErrorsTotal() *prometheus.CounterVec
}

type metricsImpl struct {
	instanceInfo                   *prometheus.GaugeVec
	currentRequests                prometheus.Gauge
	httpRequestsTotal              *prometheus.CounterVec
	httpResponseTimeSeconds        *prometheus.HistogramVec
	grpcRequestsTotal              *prometheus.CounterVec
	grpcResponseTimeSeconds        *prometheus.HistogramVec
	authenticationResponseTime     *prometheus.HistogramVec
	loginsCounter                  *prometheus.CounterVec
	redisReadCounter               prometheus.Counter
	redisWriteCounter              prometheus.Counter
	functionDuration               *prometheus.HistogramVec
	rblDuration                    *prometheus.HistogramVec
	cacheHits                      prometheus.Counter
	cacheMisses                    prometheus.Counter
	redisHits                      *prometheus.CounterVec
	redisMisses                    *prometheus.CounterVec
	redisTimeouts                  *prometheus.CounterVec
	redisTotalConns                *prometheus.GaugeVec
	redisIdleConns                 *prometheus.GaugeVec
	redisStaleConns                *prometheus.GaugeVec
	bruteForceRejected             *prometheus.CounterVec
	backchannelCallerAuthTotal     *prometheus.CounterVec
	rwpDecisionsTotal              *prometheus.CounterVec
	affinityDecisionsTotal         *prometheus.CounterVec
	affinityMatchesTotal           *prometheus.CounterVec
	affinityRecordsTotal           *prometheus.CounterVec
	affinityBudgetTotal            *prometheus.CounterVec
	verificationLeaseTotal         *prometheus.CounterVec
	banActivationsTotal            *prometheus.CounterVec
	bucketSealTotal                *prometheus.CounterVec
	rwpWindowDuration              prometheus.Histogram
	tolerationDecisionsTotal       *prometheus.CounterVec
	tolerationPercent              prometheus.Histogram
	bruteForceHits                 *prometheus.CounterVec
	rejectedProtocols              *prometheus.CounterVec
	acceptedProtocols              *prometheus.CounterVec
	backendServerStatus            *prometheus.GaugeVec
	ldapPoolStatus                 *prometheus.GaugeVec
	ldapOpenConnections            *prometheus.GaugeVec
	ldapStaleConnections           *prometheus.GaugeVec
	ldapPoolSize                   *prometheus.GaugeVec
	ldapIdlePoolSize               *prometheus.GaugeVec
	ldapQueueDepth                 *prometheus.GaugeVec
	ldapQueueWaitSeconds           *prometheus.HistogramVec
	ldapQueueDroppedTotal          *prometheus.CounterVec
	ldapBreakerState               *prometheus.GaugeVec
	ldapTargetHealth               *prometheus.GaugeVec
	ldapTargetInflight             *prometheus.GaugeVec
	ldapCacheHitsTotal             *prometheus.CounterVec
	ldapCacheMissesTotal           *prometheus.CounterVec
	ldapCacheEntries               *prometheus.GaugeVec
	ldapCacheEvictionsTotal        *prometheus.CounterVec
	ldapErrorsTotal                *prometheus.CounterVec
	ldapRetriesTotal               *prometheus.CounterVec
	ldapAuthRateLimitedTotal       *prometheus.CounterVec
	luaQueueDepth                  *prometheus.GaugeVec
	luaQueueWaitSeconds            *prometheus.HistogramVec
	luaQueueDroppedTotal           *prometheus.CounterVec
	luaVMInUse                     *prometheus.GaugeVec
	luaVMReplacedTotal             *prometheus.CounterVec
	rblRejected                    *prometheus.CounterVec
	genericConnections             *prometheus.GaugeVec
	bruteForceEvalSeconds          prometheus.Histogram
	bruteForcePhaseSeconds         *prometheus.HistogramVec
	bruteForceCacheHitsTotal       *prometheus.CounterVec
	bruteForceRulesMatchedTot      prometheus.Counter
	redisRoundtripsTotal           *prometheus.CounterVec
	idpLoginsTotal                 *prometheus.CounterVec
	idpTokensIssuedTotal           *prometheus.CounterVec
	idpConsentTotal                *prometheus.CounterVec
	idpTokenIntrospectionsTotal    *prometheus.CounterVec
	idpMfaOperationsTotal          *prometheus.CounterVec
	pluginAuthEventsTotal          *prometheus.CounterVec
	idpDynamicRegistrations        *prometheus.CounterVec
	idpDynamicRegistrationDuration prometheus.Histogram
	webAuthnCeremonyCookieSize     prometheus.Histogram
	webAuthnCeremonyOperations     *prometheus.CounterVec
	passwordChecksTotal            *prometheus.CounterVec
	authFSMTransitionsTotal        *prometheus.CounterVec
	authnFSMGuardViolationsTotal   *prometheus.CounterVec
	pluginCallsTotal               *prometheus.CounterVec
	pluginCallDurationSeconds      *prometheus.HistogramVec
	pluginReconfigureTotal         *prometheus.CounterVec
	postActionPlanDuration         *prometheus.HistogramVec
	postActionEffectStates         *prometheus.CounterVec
	postActionAcceptanceFailures   *prometheus.CounterVec
	policyAuthnAdmissionRejections *prometheus.CounterVec
	authApplicationErrors          *prometheus.CounterVec
}

// GetInstanceInfo returns the instanceInfo field.
func (m *metricsImpl) GetInstanceInfo() *prometheus.GaugeVec {
	return m.instanceInfo
}

// GetCurrentRequests returns the currentRequests field.
func (m *metricsImpl) GetCurrentRequests() prometheus.Gauge {
	return m.currentRequests
}

// GetHTTPRequestsTotal returns the httpRequestsTotal field.
func (m *metricsImpl) GetHTTPRequestsTotal() *prometheus.CounterVec {
	return m.httpRequestsTotal
}

// GetHTTPResponseTimeSeconds returns the httpResponseTimeSeconds field.
func (m *metricsImpl) GetHTTPResponseTimeSeconds() *prometheus.HistogramVec {
	return m.httpResponseTimeSeconds
}

// GetGRPCRequestsTotal returns the gRPC request counter.
func (m *metricsImpl) GetGRPCRequestsTotal() *prometheus.CounterVec {
	return m.grpcRequestsTotal
}

// GetGRPCResponseTimeSeconds returns the gRPC response-boundary histogram.
func (m *metricsImpl) GetGRPCResponseTimeSeconds() *prometheus.HistogramVec {
	return m.grpcResponseTimeSeconds
}

// GetAuthenticationResponseTimeSeconds returns the outcome-aware authentication response histogram.
func (m *metricsImpl) GetAuthenticationResponseTimeSeconds() *prometheus.HistogramVec {
	return m.authenticationResponseTime
}

// GetLoginsCounter returns the loginsCounter field.
func (m *metricsImpl) GetLoginsCounter() *prometheus.CounterVec {
	return m.loginsCounter
}

// GetRedisReadCounter returns the redisReadCounter field.
func (m *metricsImpl) GetRedisReadCounter() prometheus.Counter {
	return m.redisReadCounter
}

// GetRedisWriteCounter returns the redisWriteCounter field.
func (m *metricsImpl) GetRedisWriteCounter() prometheus.Counter {
	return m.redisWriteCounter
}

// GetFunctionDuration returns the functionDuration field.
func (m *metricsImpl) GetFunctionDuration() *prometheus.HistogramVec {
	return m.functionDuration
}

// GetRblDuration returns the rblDuration field.
func (m *metricsImpl) GetRblDuration() *prometheus.HistogramVec {
	return m.rblDuration
}

// GetCacheHits returns the cacheHits field.
func (m *metricsImpl) GetCacheHits() prometheus.Counter {
	return m.cacheHits
}

// GetCacheMisses returns the cacheMisses field.
func (m *metricsImpl) GetCacheMisses() prometheus.Counter {
	return m.cacheMisses
}

// GetRedisHits returns the redisHits field.
func (m *metricsImpl) GetRedisHits() *prometheus.CounterVec {
	return m.redisHits
}

// GetRedisMisses returns the redisMisses field.
func (m *metricsImpl) GetRedisMisses() *prometheus.CounterVec {
	return m.redisMisses
}

// GetRedisTimeouts returns the redisTimeouts field.
func (m *metricsImpl) GetRedisTimeouts() *prometheus.CounterVec {
	return m.redisTimeouts
}

// GetRedisTotalConns returns the redisTotalConns field.
func (m *metricsImpl) GetRedisTotalConns() *prometheus.GaugeVec {
	return m.redisTotalConns
}

// GetRedisIdleConns returns the redisIdleConns field.
func (m *metricsImpl) GetRedisIdleConns() *prometheus.GaugeVec {
	return m.redisIdleConns
}

// GetRedisStaleConns returns the redisStaleConns field.
func (m *metricsImpl) GetRedisStaleConns() *prometheus.GaugeVec {
	return m.redisStaleConns
}

// GetBruteForceRejected returns the bruteForceRejected field.
func (m *metricsImpl) GetBruteForceRejected() *prometheus.CounterVec {
	return m.bruteForceRejected
}

// GetBackchannelCallerAuthTotal returns the backchannel caller authentication outcome counter.
func (m *metricsImpl) GetBackchannelCallerAuthTotal() *prometheus.CounterVec {
	return m.backchannelCallerAuthTotal
}

// GetAffinityDecisionsTotal returns the affinityDecisionsTotal field.
func (m *metricsImpl) GetAffinityDecisionsTotal() *prometheus.CounterVec {
	return m.affinityDecisionsTotal
}

// GetAffinityMatchesTotal returns the affinityMatchesTotal field.
func (m *metricsImpl) GetAffinityMatchesTotal() *prometheus.CounterVec {
	return m.affinityMatchesTotal
}

// GetAffinityRecordsTotal returns the affinityRecordsTotal field.
func (m *metricsImpl) GetAffinityRecordsTotal() *prometheus.CounterVec {
	return m.affinityRecordsTotal
}

// GetAffinityBudgetTotal returns the affinityBudgetTotal field.
func (m *metricsImpl) GetAffinityBudgetTotal() *prometheus.CounterVec {
	return m.affinityBudgetTotal
}

// GetVerificationLeaseTotal returns the verificationLeaseTotal field.
func (m *metricsImpl) GetVerificationLeaseTotal() *prometheus.CounterVec {
	return m.verificationLeaseTotal
}

// GetBanActivationsTotal returns the banActivationsTotal field.
func (m *metricsImpl) GetBanActivationsTotal() *prometheus.CounterVec {
	return m.banActivationsTotal
}

// GetBucketSealTotal returns the bucketSealTotal field.
func (m *metricsImpl) GetBucketSealTotal() *prometheus.CounterVec {
	return m.bucketSealTotal
}

// GetRWPDecisionsTotal returns the rwpDecisionsTotal field.
func (m *metricsImpl) GetRWPDecisionsTotal() *prometheus.CounterVec {
	return m.rwpDecisionsTotal
}

// GetRWPWindowDuration returns the rwpWindowDuration field.
func (m *metricsImpl) GetRWPWindowDuration() prometheus.Histogram {
	return m.rwpWindowDuration
}

// GetTolerationDecisionsTotal returns the tolerationDecisionsTotal field.
func (m *metricsImpl) GetTolerationDecisionsTotal() *prometheus.CounterVec {
	return m.tolerationDecisionsTotal
}

// GetTolerationPercent returns the tolerationPercent field.
func (m *metricsImpl) GetTolerationPercent() prometheus.Histogram {
	return m.tolerationPercent
}

// GetBruteForceHits returns the bruteForceHits field.
func (m *metricsImpl) GetBruteForceHits() *prometheus.CounterVec {
	return m.bruteForceHits
}

// GetRejectedProtocols returns the rejectedProtocols field.
func (m *metricsImpl) GetRejectedProtocols() *prometheus.CounterVec {
	return m.rejectedProtocols
}

// GetAcceptedProtocols returns the acceptedProtocols field.
func (m *metricsImpl) GetAcceptedProtocols() *prometheus.CounterVec {
	return m.acceptedProtocols
}

// GetBackendServerStatus returns the backendServerStatus field.
func (m *metricsImpl) GetBackendServerStatus() *prometheus.GaugeVec {
	return m.backendServerStatus
}

// GetLdapPoolStatus returns the ldapPoolStatus field.
func (m *metricsImpl) GetLdapPoolStatus() *prometheus.GaugeVec {
	return m.ldapPoolStatus
}

// GetLdapOpenConnections returns the ldapOpenConnections field.
func (m *metricsImpl) GetLdapOpenConnections() *prometheus.GaugeVec {
	return m.ldapOpenConnections
}

// GetLdapStaleConnections returns the ldapStaleConnections field.
func (m *metricsImpl) GetLdapStaleConnections() *prometheus.GaugeVec {
	return m.ldapStaleConnections
}

// GetLdapPoolSize returns the ldapPoolSize field.
func (m *metricsImpl) GetLdapPoolSize() *prometheus.GaugeVec {
	return m.ldapPoolSize
}

// GetLdapIdlePoolSize returns the ldapIdlePoolSize field.
func (m *metricsImpl) GetLdapIdlePoolSize() *prometheus.GaugeVec {
	return m.ldapIdlePoolSize
}

// GetLdapQueueDepth returns the ldapQueueDepth field.
func (m *metricsImpl) GetLdapQueueDepth() *prometheus.GaugeVec {
	return m.ldapQueueDepth
}

// GetLdapQueueWaitSeconds returns the ldapQueueWaitSeconds field.
func (m *metricsImpl) GetLdapQueueWaitSeconds() *prometheus.HistogramVec {
	return m.ldapQueueWaitSeconds
}

// GetLdapQueueDroppedTotal returns the ldapQueueDroppedTotal field.
func (m *metricsImpl) GetLdapQueueDroppedTotal() *prometheus.CounterVec {
	return m.ldapQueueDroppedTotal
}

// GetRblRejected returns the rblRejected field.
func (m *metricsImpl) GetRblRejected() *prometheus.CounterVec {
	return m.rblRejected
}

// GetGenericConnections returns the genericConnections field.
func (m *metricsImpl) GetGenericConnections() *prometheus.GaugeVec {
	return m.genericConnections
}

// GetBruteForceEvalSeconds returns the bruteForceEvalSeconds field.
func (m *metricsImpl) GetBruteForceEvalSeconds() prometheus.Histogram {
	return m.bruteForceEvalSeconds
}

// GetPasswordChecksTotal returns the passwordChecksTotal field.
func (m *metricsImpl) GetPasswordChecksTotal() *prometheus.CounterVec {
	return m.passwordChecksTotal
}

// GetBruteForceCacheHitsTotal returns the bruteForceCacheHitsTotal field.
func (m *metricsImpl) GetBruteForceCacheHitsTotal() *prometheus.CounterVec {
	return m.bruteForceCacheHitsTotal
}

// GetBruteForceRulesMatchedTotal returns the bruteForceRulesMatchedTot field.
func (m *metricsImpl) GetBruteForceRulesMatchedTotal() prometheus.Counter {
	return m.bruteForceRulesMatchedTot
}

// GetRedisRoundtripsTotal returns the redisRoundtripsTotal field.
func (m *metricsImpl) GetRedisRoundtripsTotal() *prometheus.CounterVec {
	return m.redisRoundtripsTotal
}

// GetLuaQueueDepth returns a Prometheus GaugeVec representing the depth of the Lua job queue.
func (m *metricsImpl) GetLuaQueueDepth() *prometheus.GaugeVec {
	return m.luaQueueDepth
}

// GetLuaQueueWaitSeconds returns a prometheus.HistogramVec for monitoring Lua queue wait durations in seconds.
func (m *metricsImpl) GetLuaQueueWaitSeconds() *prometheus.HistogramVec {
	return m.luaQueueWaitSeconds
}

// GetLuaQueueDroppedTotal retrieves the prometheus CounterVec metric for tracking the total number of dropped Lua queue items.
func (m *metricsImpl) GetLuaQueueDroppedTotal() *prometheus.CounterVec {
	return m.luaQueueDroppedTotal
}

// GetLuaVMInUse returns a GaugeVec metric tracking the number of Lua virtual machines currently in use.
func (m *metricsImpl) GetLuaVMInUse() *prometheus.GaugeVec {
	return m.luaVMInUse
}

// GetLuaVMReplacedTotal returns the CounterVec metric tracking the total number of Lua VM replacements.
func (m *metricsImpl) GetLuaVMReplacedTotal() *prometheus.CounterVec {
	return m.luaVMReplacedTotal
}

// GetLdapBreakerState returns the ldapBreakerState field.
func (m *metricsImpl) GetLdapBreakerState() *prometheus.GaugeVec {
	return m.ldapBreakerState
}

// GetLdapTargetHealth returns the ldapTargetHealth field.
func (m *metricsImpl) GetLdapTargetHealth() *prometheus.GaugeVec {
	return m.ldapTargetHealth
}

// GetLdapTargetInflight returns the ldapTargetInflight field.
func (m *metricsImpl) GetLdapTargetInflight() *prometheus.GaugeVec {
	return m.ldapTargetInflight
}

// GetLdapCacheHitsTotal returns the ldapCacheHitsTotal field, which tracks the total number of LDAP cache hit events.
func (m *metricsImpl) GetLdapCacheHitsTotal() *prometheus.CounterVec {
	return m.ldapCacheHitsTotal
}

// GetLdapCacheMissesTotal returns the ldapCacheMissesTotal field, which tracks the total number of LDAP cache miss events.
func (m *metricsImpl) GetLdapCacheMissesTotal() *prometheus.CounterVec {
	return m.ldapCacheMissesTotal
}

// GetLdapCacheEntries returns the ldapCacheEntries field, which tracks the current number of entries in the LDAP cache.
func (m *metricsImpl) GetLdapCacheEntries() *prometheus.GaugeVec {
	return m.ldapCacheEntries
}

// GetLdapCacheEvictionsTotal returns a prometheus.CounterVec tracking the total number of LDAP cache evictions.
func (m *metricsImpl) GetLdapCacheEvictionsTotal() *prometheus.CounterVec {
	return m.ldapCacheEvictionsTotal
}

// GetLdapErrorsTotal returns the ldapErrorsTotal field.
func (m *metricsImpl) GetLdapErrorsTotal() *prometheus.CounterVec {
	return m.ldapErrorsTotal
}

// GetLdapRetriesTotal returns the ldapRetriesTotal field.
func (m *metricsImpl) GetLdapRetriesTotal() *prometheus.CounterVec {
	return m.ldapRetriesTotal
}

// GetLdapAuthRateLimitedTotal returns the ldapAuthRateLimitedTotal field.
func (m *metricsImpl) GetLdapAuthRateLimitedTotal() *prometheus.CounterVec {
	return m.ldapAuthRateLimitedTotal
}

// GetIdpLoginsTotal returns the idpLoginsTotal field.
func (m *metricsImpl) GetIdpLoginsTotal() *prometheus.CounterVec {
	return m.idpLoginsTotal
}

// GetIdpTokensIssuedTotal returns the idpTokensIssuedTotal field.
func (m *metricsImpl) GetIdpTokensIssuedTotal() *prometheus.CounterVec {
	return m.idpTokensIssuedTotal
}

// GetIdpConsentTotal returns the idpConsentTotal field.
func (m *metricsImpl) GetIdpConsentTotal() *prometheus.CounterVec {
	return m.idpConsentTotal
}

// GetIdpTokenIntrospectionsTotal returns the idpTokenIntrospectionsTotal field.
func (m *metricsImpl) GetIdpTokenIntrospectionsTotal() *prometheus.CounterVec {
	return m.idpTokenIntrospectionsTotal
}

// GetPluginAuthEventsTotal returns the pluginAuthEventsTotal field.
func (m *metricsImpl) GetPluginAuthEventsTotal() *prometheus.CounterVec {
	return m.pluginAuthEventsTotal
}

// GetIdpMfaOperationsTotal returns the idpMfaOperationsTotal field.
func (m *metricsImpl) GetIdpMfaOperationsTotal() *prometheus.CounterVec {
	return m.idpMfaOperationsTotal
}

// GetIdpDynamicClientRegistrationsTotal returns the bounded DCR outcome counter.
func (m *metricsImpl) GetIdpDynamicClientRegistrationsTotal() *prometheus.CounterVec {
	return m.idpDynamicRegistrations
}

// GetIdpDynamicClientRegistrationDurationSeconds returns the bounded DCR latency histogram.
func (m *metricsImpl) GetIdpDynamicClientRegistrationDurationSeconds() prometheus.Histogram {
	return m.idpDynamicRegistrationDuration
}

// GetWebAuthnCeremonyReferenceCookieBytes returns the dedicated cookie-size histogram.
func (m *metricsImpl) GetWebAuthnCeremonyReferenceCookieBytes() prometheus.Histogram {
	return m.webAuthnCeremonyCookieSize
}

// GetWebAuthnCeremonyReferenceOperationsTotal returns bounded ceremony-reference outcomes.
func (m *metricsImpl) GetWebAuthnCeremonyReferenceOperationsTotal() *prometheus.CounterVec {
	return m.webAuthnCeremonyOperations
}

// GetAuthFSMTransitionsTotal returns the authFSMTransitionsTotal field.
func (m *metricsImpl) GetAuthFSMTransitionsTotal() *prometheus.CounterVec {
	return m.authFSMTransitionsTotal
}

// GetAuthnFSMGuardViolationsTotal returns the counter of policy permits rejected by the auth FSM guard.
func (m *metricsImpl) GetAuthnFSMGuardViolationsTotal() *prometheus.CounterVec {
	return m.authnFSMGuardViolationsTotal
}

// GetPluginCallsTotal returns the native plugin call counter.
func (m *metricsImpl) GetPluginCallsTotal() *prometheus.CounterVec {
	return m.pluginCallsTotal
}

// GetPluginCallDurationSeconds returns the native plugin call duration histogram.
func (m *metricsImpl) GetPluginCallDurationSeconds() *prometheus.HistogramVec {
	return m.pluginCallDurationSeconds
}

// GetPluginReconfigureTotal returns the native plugin config reload outcome counter.
func (m *metricsImpl) GetPluginReconfigureTotal() *prometheus.CounterVec {
	return m.pluginReconfigureTotal
}

// GetPostActionPlanDurationSeconds returns the accepted post-action plan duration histogram.
func (m *metricsImpl) GetPostActionPlanDurationSeconds() *prometheus.HistogramVec {
	return m.postActionPlanDuration
}

// GetPostActionEffectStatesTotal returns the bounded supervisor state counter.
func (m *metricsImpl) GetPostActionEffectStatesTotal() *prometheus.CounterVec {
	return m.postActionEffectStates
}

// GetPostActionAcceptanceFailuresTotal returns the rejected post-action ownership transfer counter.
func (m *metricsImpl) GetPostActionAcceptanceFailuresTotal() *prometheus.CounterVec {
	return m.postActionAcceptanceFailures
}

// GetPolicyAuthnAdmissionRejectionsTotal returns the internal authn admission capacity rejection counter.
func (m *metricsImpl) GetPolicyAuthnAdmissionRejectionsTotal() *prometheus.CounterVec {
	return m.policyAuthnAdmissionRejections
}

// GetAuthApplicationErrorsTotal returns the unexpected auth application error counter.
func (m *metricsImpl) GetAuthApplicationErrorsTotal() *prometheus.CounterVec {
	return m.authApplicationErrors
}

// NewMetrics provides the exported NewMetrics function.
func NewMetrics() Metrics {
	m := &metricsImpl{}
	m.initCoreMetrics()
	m.initRedisMetrics()
	m.initAuthMetrics()
	m.initLDAPMetrics()
	m.initLuaMetrics()
	m.initBruteForceMetrics()
	m.initIDPMetrics()
	m.initPluginMetrics()

	return m
}

// newGaugeMetric registers a gauge metric.
func newGaugeMetric(name string, help string) prometheus.Gauge {
	return promauto.NewGauge(prometheus.GaugeOpts{Name: name, Help: help})
}

// newGaugeVecMetric registers a gauge vector metric.
func newGaugeVecMetric(name string, help string, labels ...string) *prometheus.GaugeVec {
	return promauto.NewGaugeVec(prometheus.GaugeOpts{Name: name, Help: help}, labels)
}

// newCounterMetric registers a counter metric.
func newCounterMetric(name string, help string) prometheus.Counter {
	return promauto.NewCounter(prometheus.CounterOpts{Name: name, Help: help})
}

// newCounterVecMetric registers a counter vector metric.
func newCounterVecMetric(name string, help string, labels ...string) *prometheus.CounterVec {
	return promauto.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, labels)
}

// newHistogramMetric registers a histogram metric.
func newHistogramMetric(name string, help string, buckets []float64) prometheus.Histogram {
	return promauto.NewHistogram(prometheus.HistogramOpts{Name: name, Help: help, Buckets: buckets})
}

// newHistogramVecMetric registers a histogram vector metric.
func newHistogramVecMetric(name string, help string, buckets []float64, labels ...string) *prometheus.HistogramVec {
	opts := prometheus.HistogramOpts{Name: name, Help: help}
	if buckets != nil {
		opts.Buckets = buckets
	}

	return promauto.NewHistogramVec(opts, labels)
}

// initCoreMetrics registers process, HTTP, cache, and generic monitoring metrics.
func (m *metricsImpl) initCoreMetrics() {
	m.instanceInfo = newGaugeVecMetric("nauthilus_version_info", "Information about the version.", metricInstanceNameLabel, metricVersionLabel)
	m.currentRequests = newGaugeMetric("server_concurrent_requests", "Number of current requests.")
	m.httpRequestsTotal = newCounterVecMetric("http_requests_total", "Number of HTTP requests.", metricPathLabel)
	m.httpResponseTimeSeconds = newHistogramVecMetric("http_response_time_seconds", "Duration of HTTP requests.", nil, metricPathLabel)
	m.grpcRequestsTotal = newCounterVecMetric("grpc_requests_total", "Number of completed gRPC requests.", metricMethodLabel, metricCodeLabel)
	m.grpcResponseTimeSeconds = newHistogramVecMetric("grpc_response_time_seconds", "Duration of gRPC requests at the server response boundary.", nil, metricMethodLabel)
	m.authenticationResponseTime = newHistogramVecMetric(
		"authentication_response_time_seconds",
		"Duration of authentication requests at the transport response boundary.",
		authenticationResponseTimeBuckets,
		metricTransportLabel,
		metricOutcomeLabel,
		metricProtocolLabel,
	)
	m.loginsCounter = newCounterVecMetric("logins_total", "Number of failed and successful login attempts.", metricLoginsLabel)
	m.functionDuration = newHistogramVecMetric("function_duration_seconds", "Time spent in function", prometheus.ExponentialBuckets(0.001, 1.75, 15), metricServiceLabel, metricTaskLabel, metricResourceLabel)
	m.rblDuration = newHistogramVecMetric("rbl_duration_seconds", "Time spent for RBL lookups", prometheus.ExponentialBuckets(0.001, 1.75, 15), metricRBLLabel)
	m.cacheHits = newCounterMetric("cache_hits_total", "The total number of cache hits")
	m.cacheMisses = newCounterMetric("cache_misses_total", "The total number of cache misses")
	m.backendServerStatus = newGaugeVecMetric("backend_servers_status", "Status of monitored backend servers", metricServerStatusLabel)
	m.rblRejected = newCounterVecMetric("rbl_rejected_total", "The total number of rejected RBL requests", metricRBLLabel)
	m.genericConnections = newGaugeVecMetric("generic_connections", "Current number of established connections to a target", metricDescriptionLabel, metricTargetLabel, metricDirectionLabel)
}

// initRedisMetrics registers Redis operation and pool metrics.
func (m *metricsImpl) initRedisMetrics() {
	m.redisReadCounter = newCounterMetric("redis_read_total", "Total number of Redis read operations")
	m.redisWriteCounter = newCounterMetric("redis_write_total", "Total number of Redis write operations")
	m.redisHits = newCounterVecMetric("redis_connection_hits_total", "The total number of times a free connection was found in the pool", metricPoolNameLabel)
	m.redisMisses = newCounterVecMetric("redis_connection_misses_total", "The total number of times a free connection was NOT found in the pool", metricPoolNameLabel)
	m.redisTimeouts = newCounterVecMetric("redis_connection_timeouts_total", "The total number of times a wait timeout occurred", metricPoolNameLabel)
	m.redisTotalConns = newGaugeVecMetric("redis_pool_total_connections", "The total number of connections in the pool", metricPoolNameLabel)
	m.redisIdleConns = newGaugeVecMetric("redis_pool_idle_connections", "The total number of idle connections in the pool", metricPoolNameLabel)
	m.redisStaleConns = newGaugeVecMetric("redis_pool_stale_connections", "The total number of stale connections removed from the pool", metricPoolNameLabel)
}

// initBruteForceAffinityMetrics registers the account-affinity, verification-lease and ban-activation counters.
func (m *metricsImpl) initBruteForceAffinityMetrics() {
	m.affinityDecisionsTotal = newCounterVecMetric("bruteforce_affinity_decisions_total",
		"Account-affinity pass-through decisions for requests behind an active ban", metricVerdictLabel)
	m.affinityMatchesTotal = newCounterVecMetric("bruteforce_affinity_matches_total",
		"Account-affinity pass-through matches by key and IP family", metricKeyLabel, metricFamilyLabel)
	m.affinityRecordsTotal = newCounterVecMetric("bruteforce_affinity_records_total",
		"Account-affinity learning on verified successes by outcome and key", metricOutcomeLabel, metricKeyLabel)
	m.affinityBudgetTotal = newCounterVecMetric("bruteforce_affinity_budget_total",
		"Account-affinity failure budget lifecycle by budget kind and outcome", metricKindLabel, metricOutcomeLabel)
	m.verificationLeaseTotal = newCounterVecMetric("bruteforce_verification_lease_total",
		"Verification leases of buckets over their limit without an active ban, by outcome", metricOutcomeLabel)
	m.banActivationsTotal = newCounterVecMetric("bruteforce_ban_activations_total",
		"Written brute-force bans by bucket and activation kind", metricBucketLabel, metricKindLabel)
	m.bucketSealTotal = newCounterVecMetric("bruteforce_bucket_seal_total",
		"Seals of buckets that triggered a ban, by outcome: sealed, expired, error or suppressed", metricOutcomeLabel)
}

// initAuthMetrics registers protocol and legacy brute-force counters.
func (m *metricsImpl) initAuthMetrics() {
	m.bruteForceRejected = newCounterVecMetric("bruteforce_rejected_total", "The total number of brute force rejected attempts", metricBucketLabel)
	m.bruteForceHits = newCounterVecMetric("bruteforce_hits_total", "The total number of brute force hits before rejection", metricBucketLabel)
	m.backchannelCallerAuthTotal = newCounterVecMetric("backchannel_caller_auth_total",
		"Backchannel caller authentication outcomes: accepted, rejected, or unavailable",
		metricTransportLabel, metricOutcomeLabel)
	m.rwpDecisionsTotal = newCounterVecMetric("bruteforce_rwp_decisions_total",
		"Repeating-wrong-password verdicts by outcome: repeated, counted, undecided, skipped_unverified or "+
			"skipped_authenticated", metricVerdictLabel)
	m.initBruteForceAffinityMetrics()
	m.rwpWindowDuration = newHistogramMetric("bruteforce_rwp_window_duration_seconds",
		"Duration of one repeating-wrong-password sliding-window round-trip",
		prometheus.ExponentialBuckets(0.001, 1.7, 15))
	m.tolerationDecisionsTotal = newCounterVecMetric("bruteforce_toleration_decisions_total",
		"Toleration lookups by resulting mode", metricTolerationModeLabel)
	m.tolerationPercent = newHistogramMetric("bruteforce_toleration_percent",
		"Tolerated percentage applied to a brute-force bucket",
		prometheus.LinearBuckets(0, 10, 11))
	m.rejectedProtocols = newCounterVecMetric("rejected_protocols_total", "The total number of rejects per protocol", metricProtocolLabel)
	m.acceptedProtocols = newCounterVecMetric("accepted_protocols_total", "The total number of acceptances per protocol", metricProtocolLabel)
	m.authApplicationErrors = newCounterVecMetric("auth_application_errors_total",
		"Unexpected authentication application errors answered as temporary failures, by transport", metricTransportLabel)
}

// initLDAPMetrics registers LDAP pool, queue, cache, and error metrics.
func (m *metricsImpl) initLDAPMetrics() {
	m.ldapPoolStatus = newGaugeVecMetric("ldap_pool_connections_total", "Number of actively used connections in the LDAP pool", metricPoolLabel)
	m.ldapOpenConnections = newGaugeVecMetric("ldap_pool_open_connections_total", "Number of currently opened connections", metricPoolLabel)
	m.ldapStaleConnections = newGaugeVecMetric("ldap_pool_stale_connections_total", "Number of currently staled connections", metricPoolLabel)
	m.ldapPoolSize = newGaugeVecMetric("ldap_pool_size", "Size of LDAP pool", metricPoolLabel)
	m.ldapIdlePoolSize = newGaugeVecMetric("ldap_idle_pool_size", "Size of idle LDAP pool", metricPoolLabel)
	m.ldapQueueDepth = newGaugeVecMetric("ldap_queue_depth", "Current LDAP queue depth", metricPoolLabel, metricTypeLabel)
	m.ldapQueueWaitSeconds = newHistogramVecMetric("ldap_queue_wait_seconds", "Time spent waiting in LDAP queues", prometheus.ExponentialBuckets(0.001, 1.75, 15), metricPoolLabel, metricTypeLabel)
	m.ldapQueueDroppedTotal = newCounterVecMetric("ldap_queue_dropped_total", "Total LDAP requests dropped due to queue overflow", metricPoolLabel, metricTypeLabel)
	m.ldapBreakerState = newGaugeVecMetric("ldap_breaker_state", "Circuit breaker state per LDAP target (0=closed,1=open,2=half-open)", metricPoolLabel, metricTargetLabel)
	m.ldapTargetHealth = newGaugeVecMetric("ldap_target_health", "LDAP target health status (1=healthy,0=unhealthy)", metricPoolLabel, metricTargetLabel)
	m.ldapTargetInflight = newGaugeVecMetric("ldap_target_inflight", "Current in-flight requests per LDAP target", metricPoolLabel, metricTargetLabel)
	m.initLDAPCacheMetrics()
}

// initLDAPCacheMetrics registers LDAP cache and error counters.
func (m *metricsImpl) initLDAPCacheMetrics() {
	m.ldapCacheHitsTotal = newCounterVecMetric("ldap_cache_hits_total", "Total LDAP cache hits", metricPoolLabel, metricTypeLabel)
	m.ldapCacheMissesTotal = newCounterVecMetric("ldap_cache_misses_total", "Total LDAP cache misses", metricPoolLabel, metricTypeLabel)
	m.ldapCacheEntries = newGaugeVecMetric("ldap_cache_entries", "Number of entries in LDAP caches", metricPoolLabel, metricTypeLabel)
	m.ldapCacheEvictionsTotal = newCounterVecMetric("ldap_cache_evictions_total", "Total LDAP cache evictions", metricPoolLabel, metricTypeLabel)
	m.ldapErrorsTotal = newCounterVecMetric("ldap_errors_total", "Total LDAP errors by operation and LDAP result code", metricPoolLabel, metricOpLabel, metricCodeLabel)
	m.ldapRetriesTotal = newCounterVecMetric("ldap_retries_total", "Total LDAP retries by operation", metricPoolLabel, metricOpLabel)
	m.ldapAuthRateLimitedTotal = newCounterVecMetric("ldap_auth_rate_limited_total", "Total LDAP auth requests rate-limited", metricPoolLabel, metricDimensionLabel)
}

// initLuaMetrics registers Lua queue and VM metrics.
func (m *metricsImpl) initLuaMetrics() {
	m.luaQueueDepth = newGaugeVecMetric("lua_queue_depth", "Current Lua queue depth", metricBackendLabel)
	m.luaQueueWaitSeconds = newHistogramVecMetric("lua_queue_wait_seconds", "Time spent waiting in Lua queues", prometheus.ExponentialBuckets(0.001, 1.75, 15), metricBackendLabel)
	m.luaQueueDroppedTotal = newCounterVecMetric("lua_queue_dropped_total", "Total Lua requests dropped due to queue overflow", metricBackendLabel)
	m.luaVMInUse = newGaugeVecMetric("lua_vm_in_use", "Number of Lua VMs currently in use", metricKeyLabel)
	m.luaVMReplacedTotal = newCounterVecMetric("lua_vm_replaced_total", "Total Lua VMs replaced due to errors or timeouts", metricKeyLabel)
}

// initBruteForceMetrics registers centralized brute-force path metrics.
func (m *metricsImpl) initBruteForceMetrics() {
	m.bruteForceEvalSeconds = newHistogramMetric("bruteforce_eval_seconds", "End-to-end duration of brute-force evaluation", prometheus.ExponentialBuckets(0.001, 1.7, 15))
	m.bruteForcePhaseSeconds = newHistogramVecMetric("bruteforce_phase_seconds", "Duration by phase in brute-force evaluation", prometheus.ExponentialBuckets(0.0005, 1.7, 16), metricPhaseLabel)
	m.bruteForceCacheHitsTotal = newCounterVecMetric("bruteforce_cache_hits_total", "Total cache hits in brute-force path", metricKindLabel)
	m.bruteForceRulesMatchedTot = newCounterMetric("bruteforce_rules_matched_total", "Total number of matched brute-force rules")
	m.redisRoundtripsTotal = newCounterVecMetric("bruteforce_redis_roundtrips_total", "Total Redis roundtrips by kind in brute-force path", metricKindLabel)
}

// initIDPMetrics registers identity-provider metrics.
func (m *metricsImpl) initIDPMetrics() {
	m.idpLoginsTotal = newCounterVecMetric("idp_logins_total", "The total number of IDP logins", metricProtocolLabel, metricStatusLabel)
	m.idpTokensIssuedTotal = newCounterVecMetric("idp_tokens_issued_total", "The total number of IDP tokens issued", metricProtocolLabel, metricClientIDLabel, metricGrantTypeLabel)
	m.idpConsentTotal = newCounterVecMetric("idp_consent_total", "The total number of IDP consent operations", metricClientIDLabel, metricStatusLabel)
	m.idpTokenIntrospectionsTotal = newCounterVecMetric("idp_token_introspections_total", "The total number of OIDC token introspections by calling client and outcome", metricClientIDLabel, metricOutcomeLabel)
	m.idpMfaOperationsTotal = newCounterVecMetric("idp_mfa_operations_total", "The total number of IDP MFA operations", metricTypeLabel, metricMethodLabel, metricStatusLabel)
	m.pluginAuthEventsTotal = newCounterVecMetric("plugin_auth_events_total", "The total number of host diagnostic events by delivery outcome and lane", metricOutcomeLabel, "lane")
	m.idpDynamicRegistrations = newCounterVecMetric("idp_dynamic_client_registrations_total", "The total number of dynamic OIDC client registration outcomes", metricOutcomeLabel, metricCodeLabel)
	m.idpDynamicRegistrationDuration = newHistogramMetric("idp_dynamic_client_registration_duration_seconds", "Duration of dynamic OIDC client registration requests", prometheus.ExponentialBuckets(0.001, 1.7, 15))
	m.webAuthnCeremonyCookieSize = newHistogramMetric(
		"webauthn_ceremony_reference_cookie_bytes",
		"Serialized size of the dedicated WebAuthn ceremony reference cookie.",
		[]float64{128, 192, 256, 384, 512},
	)
	m.webAuthnCeremonyOperations = newCounterVecMetric(
		"webauthn_ceremony_reference_operations_total",
		"WebAuthn ceremony reference operations by bounded outcome.",
		metricOpLabel,
		metricOutcomeLabel,
	)
	m.authFSMTransitionsTotal = newCounterVecMetric("auth_fsm_transitions_total", "Total number of auth FSM transitions", metricFromLabel, metricEventLabel, metricToLabel)
	m.passwordChecksTotal = newCounterVecMetric("auth_password_checks_total", "Finished password checks by password kind and result", metricKindLabel, metricOutcomeLabel)
	m.authnFSMGuardViolationsTotal = newCounterVecMetric(
		"authn_fsm_guard_violations_total",
		"Total policy permits without host evidence that the auth FSM answered as temporary failures",
		metricOperationLabel,
		metricCheckpointLabel,
	)
}

// initPluginMetrics registers native plugin runtime metrics.
func (m *metricsImpl) initPluginMetrics() {
	m.pluginCallsTotal = newCounterVecMetric("plugin_calls_total", "Total number of host-invoked native plugin calls", pluginCallMetricLabels...)
	m.pluginCallDurationSeconds = newHistogramVecMetric("plugin_call_duration_seconds", "Duration of host-invoked native plugin calls", prometheus.ExponentialBuckets(0.001, 1.75, 15), pluginCallMetricLabels...)
	m.pluginReconfigureTotal = newCounterVecMetric("plugin_reconfigure_total", "Total per-module outcomes of native plugin config reloads", pluginMetricModuleLabel, pluginCallMetricResultLabel)
	m.postActionPlanDuration = newHistogramVecMetric("post_action_plan_duration_seconds", "Duration of complete accepted post-action plans", prometheus.ExponentialBuckets(0.001, 1.75, 15), pluginCallMetricResultLabel)
	m.postActionEffectStates = newCounterVecMetric("post_action_effect_states_total", "Total host-internal post-action supervisor transitions", metricStateLabel, metricPhaseLabel, metricBoundaryLabel)
	m.postActionAcceptanceFailures = newCounterVecMetric("post_action_acceptance_failures_total", "Total post-action ownership transfers rejected by the supervisor, for example because its queue is saturated", metricErrorClassLabel)
	m.policyAuthnAdmissionRejections = newCounterVecMetric("policy_authn_admission_rejections_total", "Total internal authentication sessions rejected by Policy admission capacity and answered as temporary failures", metricReasonLabel)
}

// GetMetrics initializes and returns a singleton instance of the Metrics interface.
func GetMetrics() Metrics {
	initMetrics.Do(func() {
		if metrics == nil {
			metrics = NewMetrics()
		}
	})

	return metrics
}

var oldCPU cpu.Stats

var (
	// cpuUserUsage variable declaration that creates a new Prometheus Gauge with the specified name and help message, to measure CPU user usage in percent.
	cpuUserUsage = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "cpu_user_usage_percent",
		Help: "CPU user usage in percent",
	})

	// cpuSystemUsage variable declaration that creates a new Prometheus Gauge with the specified name and help message, representing the CPU system usage in percent.
	cpuSystemUsage = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "cpu_system_usage_percent",
		Help: "CPU system usage in percent",
	})

	// cpuIdleUsage variable declaration that creates a new Prometheus Gauge with the specified name and help message, representing the CPU idle usage in percent.
	cpuIdleUsage = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "cpu_idle_usage_percent",
		Help: "CPU idle usage in percent",
	})
)

// MeasureCPU monitors and calculates CPU usage statistics at periodic intervals until the provided context is canceled.
func MeasureCPU(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
			time.Sleep(2 * time.Second)

			newCPU, err := cpu.Get()
			if err != nil {
				level.Error(log.Logger).Log(
					definitions.LogKeyMsg, "Failed to get CPU usage statistics",
					definitions.LogKeyError, err,
				)

				return
			}

			total := float64(newCPU.Total - oldCPU.Total)

			setNewStats(&oldCPU, newCPU, total)

			oldCPU = *newCPU
		}
	}
}

// PrintStats prints various memory statistics using the default logger.
// It retrieves the memory statistics using the runtime.ReadMemStats function
// and then logs the statistics using level.Info from the logging package.
// The statistics logged include:
//   - alloc: The number of kilobytes (KB) allocated.
//   - heap_alloc: The number of kilobytes (KB) allocated on the heap.
//   - heap_in_use: The number of kilobytes (KB) in use on the heap.
//   - heap_idle: The number of kilobytes (KB) idle on the heap.
//   - stack_in_use: The number of kilobytes (KB) in use on the stack.
//   - stack_sys: The stack size of the program.
//   - sys: The total memory allocated by the program.
//   - total_alloc: The total number of kilobytes (KB) allocated.
//   - num_gc: The number of garbage collections performed.
//
// It uses the util.ByteSize function to convert the memory values in bytes to kilobytes (KB)
// by dividing them by 1024.
// The logging is performed using the Logger from the logging package.
// Note: The declarations of log.Logger, definitions.LogKeyStatsAlloc, util.ByteSize,
// and other related declarations are not shown here.
func PrintStats(logger *slog.Logger) {
	var memStats runtime.MemStats

	runtime.ReadMemStats(&memStats)

	level.Info(logger).Log(
		// Heap Stats
		definitions.LogKeyStatsHeapAlloc, util.ByteSize(memStats.HeapAlloc),
		definitions.LogKeyStatsHeapInUse, util.ByteSize(memStats.HeapInuse),
		definitions.LogKeyStatsHeapIdle, util.ByteSize(memStats.HeapIdle),
		definitions.LogKeyStatsHeapSys, util.ByteSize(memStats.HeapSys),
		definitions.LogKeyStatsHeapReleased, util.ByteSize(memStats.HeapReleased),
		definitions.LogKeyStatsMallocs, memStats.Mallocs,
		definitions.LogKeyStatsFrees, memStats.Frees,

		// Stack Stats
		definitions.LogKeyStatsStackInUse, util.ByteSize(memStats.StackInuse),
		definitions.LogKeyStatsStackSys, util.ByteSize(memStats.StackSys),

		// GC Stats
		definitions.LogKeyStatsGCSys, util.ByteSize(memStats.GCSys),
		definitions.LogKeyStatsNumGC, memStats.NumGC,

		// General Stats
		definitions.LogKeyStatsAlloc, util.ByteSize(memStats.Alloc),
		definitions.LogKeyStatsSys, util.ByteSize(memStats.Sys),
		definitions.LogKeyStatsTotalAlloc, util.ByteSize(memStats.TotalAlloc),
	)
}

// HavePrometheusLabelEnabled provides the exported HavePrometheusLabelEnabled function.
func HavePrometheusLabelEnabled(cfg config.File, prometheusLabel string) bool {
	if cfg == nil || !cfg.GetServer().GetPrometheusTimer().IsEnabled() {
		return false
	}

	for _, label := range cfg.GetServer().GetPrometheusTimer().GetLabels() {
		if label != prometheusLabel {
			continue
		}

		return true
	}

	return false
}

// PrometheusTimer returns a closure that, when executed, stops a Prometheus timer for a given service and task.
// If the Prometheus Timer is disabled or the specified task is not enabled in the configuration, it returns nil.
func PrometheusTimer(cfg config.File, serviceName string, taskName string, resource string) func() {
	if HavePrometheusLabelEnabled(cfg, serviceName) {
		timer := prometheus.NewTimer(GetMetrics().GetFunctionDuration().WithLabelValues(serviceName, taskName, resource))

		return func() {
			timer.ObserveDuration()
		}
	}

	return nil
}

// UpdateGenericConnections reads from GenericConnectionChan and updates the GenericConnections metric.
// It exits when ctx is canceled.
func UpdateGenericConnections(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case conn, openConn := <-connmgr.GenericConnectionChan:
			if !openConn {
				return
			}

			GetMetrics().GetGenericConnections().WithLabelValues(conn.Description, conn.Target, conn.Direction).Set(float64(conn.Count))
		}
	}
}
