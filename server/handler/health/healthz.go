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

package health

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/priorityqueue"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/gin-gonic/gin"
	"github.com/go-ldap/ldap/v3"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"
)

const (
	healthzStatusUp       = "up"
	healthzStatusDown     = "down"
	healthzStatusDegraded = "degraded"
	healthzStatusSkipped  = "skipped"
	healthzMetaLatencyMS  = "latency_ms"
	healthzMetaTarget     = "target"

	healthzMetaAppliedRevision = "applied_revision"
	healthzMetaSkippedRecords  = "skipped_records"
	healthzMetaAgeSeconds      = "age_seconds"
	healthzManagedStoreAway    = "the managed resource store does not answer; serving the last known state"
	healthzLDAPConfigNone      = "ldap config not available"
	healthzRedisClientNil      = "redis client not configured"
)

// ldapQueueStallThreshold is the minimum time queued LDAP requests may wait without any worker taking one before the
// pod reports not ready.
const ldapQueueStallThreshold = 30 * time.Second

// ldapQueueStallLimit returns how long an LDAP pool may hold requests without worker progress. A worker can
// legitimately wait for a free connection up to connect_abort_timeout and then connect for up to the connect
// deadline, so the limit never drops below that sum.
var ldapQueueStallLimit = func(cfg config.File) time.Duration {
	abort := cfg.GetLDAPConfigConnectAbortTimeout()
	if abort == 0 {
		abort = 10 * time.Second // the pool's default when connect_abort_timeout is unset
	}

	busyWorker := abort + definitions.LDAPConnectTimeout*time.Second

	return max(ldapQueueStallThreshold, busyWorker)
}

// HealthzDeps describes the exported HealthzDeps type.
type HealthzDeps struct {
	Cfg          config.File
	Logger       *slog.Logger
	ManagedStore managedstore.StatusSource
	BackendName  string
	Redis        rediscli.Client
}

// HealthzCheck describes the exported HealthzCheck type.
type HealthzCheck struct {
	Status string         `json:"status"`
	Error  string         `json:"error,omitempty"`
	Meta   map[string]any `json:"meta,omitzero"`
}

// HealthzResult describes the exported HealthzResult type.
type HealthzResult struct {
	Status string                   `json:"status"`
	Checks map[string]*HealthzCheck `json:"checks"`
}

// ReadinessCheck provides the exported ReadinessCheck function.
func ReadinessCheck(ctx *gin.Context, deps HealthzDeps) {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}

	if deps.Cfg == nil {
		if config.IsFileLoaded() {
			deps.Cfg = config.GetFile()
		} else {
			deps.Cfg = &config.FileSettings{Server: &config.ServerSection{}}
		}
	}

	deps.BackendName = definitions.EffectiveBackendName(deps.BackendName)

	result := &HealthzResult{
		Status: healthzStatusUp,
		Checks: map[string]*HealthzCheck{},
	}

	checkTestBackend(deps, result)
	checkRedis(deps, result)
	checkLDAP(deps, result)
	checkLDAPQueueProgress(deps, result)
	checkManagedStore(deps, time.Now(), result)

	statusCode := http.StatusOK
	if result.Status == healthzStatusDown {
		statusCode = http.StatusServiceUnavailable
	}

	ctx.JSON(statusCode, result)
}

func checkTestBackend(deps HealthzDeps, result *HealthzResult) {
	start := time.Now()

	authState, backend, ok := newHealthzTestBackend(deps, result)
	if !ok {
		return
	}

	if !checkHealthzPassDB(backend, authState, result) {
		return
	}

	if !checkHealthzAccountDB(backend, authState, result) {
		return
	}

	if !checkHealthzTOTP(backend, authState, result) {
		return
	}

	if !checkHealthzWebAuthn(backend, authState, result) {
		return
	}

	result.Checks["test_backend"] = &HealthzCheck{
		Status: healthzStatusUp,
		Meta: map[string]any{
			healthzMetaLatencyMS: time.Since(start).Milliseconds(),
		},
	}
}

// newHealthzTestBackend initializes the test backend auth state and manager.
func newHealthzTestBackend(deps HealthzDeps, result *HealthzResult) (*core.AuthState, core.BackendManager, bool) {
	auth := core.NewAuthStateFromContextWithDeps(nil, core.AuthDeps{
		Cfg:    deps.Cfg,
		Logger: deps.Logger,
	})
	authState, ok := auth.(*core.AuthState)

	if !ok || authState == nil {
		setTestBackendHealthzStatus(result, healthzStatusDown, "auth state not initialized")

		return nil, nil, false
	}

	authState.SetUsername("healthz-test")
	authState.SetPassword(secret.New("healthz-secret"))
	authState.Request.NoAuth = false
	backend := core.NewTestBackendManager(deps.BackendName, core.AuthDeps{
		Cfg:    deps.Cfg,
		Logger: deps.Logger,
	})

	return authState, backend, true
}

// checkHealthzPassDB verifies test backend password authentication.
func checkHealthzPassDB(backend core.BackendManager, authState *core.AuthState, result *HealthzResult) bool {
	passResult, err := backend.PassDB(authState)
	if err != nil {
		setTestBackendHealthzStatus(result, healthzStatusDown, fmt.Sprintf("passdb failed: %v", err))

		return false
	}

	if passResult == nil || !passResult.Authenticated {
		setTestBackendHealthzStatus(result, healthzStatusDown, "passdb authentication failed")

		return false
	}

	return true
}

// checkHealthzAccountDB verifies that the authenticated test account is listed.
func checkHealthzAccountDB(backend core.BackendManager, authState *core.AuthState, result *HealthzResult) bool {
	accounts, err := backend.AccountDB(authState)
	if err != nil {
		setTestBackendHealthzStatus(result, healthzStatusDown, fmt.Sprintf("accountdb failed: %v", err))

		return false
	}

	if !containsAccount(accounts, authState.Request.Username) {
		setTestBackendHealthzStatus(result, healthzStatusDown, "account missing after passdb")

		return false
	}

	return true
}

// checkHealthzTOTP verifies TOTP secret and recovery-code persistence.
func checkHealthzTOTP(backend core.BackendManager, authState *core.AuthState, result *HealthzResult) bool {
	if err := backend.AddTOTPSecret(authState, mfa.NewTOTPSecret("healthz-secret")); err != nil {
		setTestBackendHealthzStatus(result, healthzStatusDegraded, fmt.Sprintf("totp secret failed: %v", err))

		return false
	}

	if err := backend.AddTOTPRecoveryCodes(authState, mfa.NewTOTPRecovery([]string{"healthz-recovery"})); err != nil {
		setTestBackendHealthzStatus(result, healthzStatusDegraded, fmt.Sprintf("totp recovery failed: %v", err))

		return false
	}

	return true
}

// checkHealthzWebAuthn verifies WebAuthn credential write and read paths.
func checkHealthzWebAuthn(backend core.BackendManager, authState *core.AuthState, result *HealthzResult) bool {
	credential := &mfa.PersistentCredential{
		Credential: webauthn.Credential{
			ID: []byte("healthz-credential"),
		},
		Name:     "healthz",
		LastUsed: time.Now().UTC(),
	}

	if err := backend.SaveWebAuthnCredential(authState, credential); err != nil {
		setTestBackendHealthzStatus(result, healthzStatusDegraded, fmt.Sprintf("webauthn save failed: %v", err))

		return false
	}

	creds, err := backend.GetWebAuthnCredentials(authState)
	if err != nil {
		setTestBackendHealthzStatus(result, healthzStatusDegraded, fmt.Sprintf("webauthn read failed: %v", err))

		return false
	}

	if len(creds) == 0 {
		setTestBackendHealthzStatus(result, healthzStatusDegraded, "webauthn credential not persisted")

		return false
	}

	return true
}

// setTestBackendHealthzStatus records the test backend status and aggregate status.
func setTestBackendHealthzStatus(result *HealthzResult, status string, message string) {
	result.Checks["test_backend"] = &HealthzCheck{
		Status: status,
		Error:  message,
	}
	result.Status = status
}

// checkManagedStore reports the managed resource store. A store that does not answer degrades the result and
// never fails it: the process keeps serving from its last index, and taking it out of rotation would turn a
// disturbance of the store into an outage.
func checkManagedStore(deps HealthzDeps, now time.Time, result *HealthzResult) {
	if deps.ManagedStore == nil {
		return
	}

	status, enabled := deps.ManagedStore()
	if !enabled {
		return
	}

	check := &HealthzCheck{Status: healthzStatusUp, Meta: map[string]any{
		healthzMetaAppliedRevision: status.AppliedRevision,
		healthzMetaSkippedRecords:  status.SkippedRecords,
	}}

	if !status.LastContact.IsZero() {
		check.Meta[healthzMetaAgeSeconds] = int64(max(now.Sub(status.LastContact).Seconds(), 0))
	}

	if !status.Connected {
		check.Status = healthzStatusDegraded
		check.Error = healthzManagedStoreAway

		if result.Status == healthzStatusUp {
			result.Status = healthzStatusDegraded
		}
	}

	result.Checks["managed_store"] = check
}

func checkRedis(deps HealthzDeps, result *HealthzResult) {
	if deps.Redis == nil {
		result.Checks["redis_write"] = &HealthzCheck{
			Status: healthzStatusSkipped,
			Error:  healthzRedisClientNil,
		}
		result.Checks["redis_read"] = &HealthzCheck{
			Status: healthzStatusSkipped,
			Error:  healthzRedisClientNil,
		}

		return
	}

	writeTimeout := deps.Cfg.GetServer().GetTimeouts().GetRedisWrite()
	readTimeout := deps.Cfg.GetServer().GetTimeouts().GetRedisRead()

	checkRedisHandle("redis_write", deps.Redis.GetWriteHandle(), writeTimeout, result)
	checkRedisHandle("redis_read", deps.Redis.GetReadHandle(), readTimeout, result)
}

func checkRedisHandle(name string, handle redis.UniversalClient, timeout time.Duration, result *HealthzResult) {
	if handle == nil {
		result.Checks[name] = &HealthzCheck{
			Status: healthzStatusDown,
			Error:  "redis handle not available",
		}

		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	start := time.Now()
	err := handle.Ping(ctx).Err()
	latency := time.Since(start).Milliseconds()

	if err != nil {
		result.Checks[name] = &HealthzCheck{
			Status: healthzStatusDown,
			Error:  err.Error(),
			Meta: map[string]any{
				healthzMetaLatencyMS: latency,
			},
		}

		return
	}

	result.Checks[name] = &HealthzCheck{
		Status: healthzStatusUp,
		Meta: map[string]any{
			healthzMetaLatencyMS: latency,
		},
	}
}

func checkLDAP(deps HealthzDeps, result *HealthzResult) {
	ldapConf, ok := healthzLDAPConfig(deps, result)
	if !ok {
		return
	}

	targets := ldapConf.GetServerURIs()
	if len(targets) == 0 {
		result.Checks["ldap"] = &HealthzCheck{
			Status: healthzStatusDown,
			Error:  "ldap server uris not configured",
		}

		return
	}

	checkLDAPTarget(ldapConf, targets[0], result)
}

// checkLDAPQueueProgress marks the pod not ready while an LDAP pool holds queued requests that no worker takes.
// Unlike the informational LDAP probe this check decides readiness: a pod whose LDAP workers stopped cannot answer
// any authentication, even when its cached test login still succeeds.
func checkLDAPQueueProgress(deps HealthzDeps, result *HealthzResult) {
	if deps.Cfg == nil || !deps.Cfg.HaveLDAPBackend() {
		return
	}

	var stalled []string

	limit := ldapQueueStallLimit(deps.Cfg)

	for _, pool := range priorityqueue.LDAPQueue.StalledPools(limit) {
		stalled = append(stalled, "lookup:"+pool)
	}

	for _, pool := range priorityqueue.LDAPAuthQueue.StalledPools(limit) {
		stalled = append(stalled, "auth:"+pool)
	}

	if len(stalled) == 0 {
		result.Checks["ldap_queue"] = &HealthzCheck{Status: healthzStatusUp}

		return
	}

	result.Checks["ldap_queue"] = &HealthzCheck{
		Status: healthzStatusDown,
		Error:  "LDAP workers stopped taking queued requests",
		Meta:   map[string]any{"pools": stalled},
	}
	result.Status = healthzStatusDown
}

// healthzLDAPConfig returns the active LDAP config when LDAP health checks apply.
func healthzLDAPConfig(deps HealthzDeps, result *HealthzResult) (*config.LDAPConf, bool) {
	if deps.Cfg == nil || !deps.Cfg.HaveLDAPBackend() {
		return nil, false
	}

	ldapSection := deps.Cfg.GetLDAP()

	if ldapSection == nil {
		result.Checks["ldap"] = &HealthzCheck{
			Status: healthzStatusDown,
			Error:  healthzLDAPConfigNone,
		}

		return nil, false
	}

	ldapCfgAny := ldapSection.GetConfig()
	ldapConf, ok := ldapCfgAny.(*config.LDAPConf)

	if !ok || ldapConf == nil {
		result.Checks["ldap"] = &HealthzCheck{
			Status: healthzStatusDown,
			Error:  healthzLDAPConfigNone,
		}

		return nil, false
	}

	return ldapConf, true
}

// checkLDAPTarget probes a single configured LDAP target.
func checkLDAPTarget(ldapConf *config.LDAPConf, target string, result *HealthzResult) {
	timeout := ldapConf.GetHealthCheckTimeout()
	start := time.Now()

	options := []ldap.DialOpt{
		ldap.DialWithDialer(&net.Dialer{Timeout: timeout}),
	}

	if strings.HasPrefix(strings.ToLower(target), "ldaps://") || ldapConf.IsStartTLS() {
		options = append(options, ldap.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: ldapConf.IsTLSSkipVerify()}))
	}

	conn, err := ldap.DialURL(target, options...)
	if err != nil {
		result.Checks["ldap"] = &HealthzCheck{
			Status: healthzStatusDown,
			Error:  err.Error(),
			Meta: map[string]any{
				healthzMetaTarget: target,
			},
		}

		return
	}

	if conn != nil {
		_ = conn.Close()
	}

	result.Checks["ldap"] = &HealthzCheck{
		Status: healthzStatusUp,
		Meta: map[string]any{
			healthzMetaLatencyMS: time.Since(start).Milliseconds(),
			healthzMetaTarget:    target,
		},
	}
}

func containsAccount(accounts core.AccountList, username string) bool {
	return slices.Contains(accounts, username)
}
