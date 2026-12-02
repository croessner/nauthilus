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

package policyfx

import (
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/bruteforce/l1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

const (
	affinityPipelineUser     = "office@example.test"
	affinityPipelineClientIP = "192.0.2.34"
	affinityPipelineNetwork  = "192.0.2.0/24"
	affinityPipelineRule     = "b_1h_ipv4_24"
	affinityPipelineHomeASN  = int64(3320)
	affinityPipelineASNFact  = "plugin.geoip.asn"
	affinityPipelinePrefix   = "affinity-pipeline:"
)

// countingPasswordVerifier counts the credential checks a request reaches and denies every password.
type countingPasswordVerifier struct {
	calls atomic.Int32
}

// Verify records one credential check and reports a found user with a wrong password.
func (v *countingPasswordVerifier) Verify(_ *gin.Context, auth *core.AuthState, _ []*core.PassDBMap) (*core.PassDBResult, error) {
	v.calls.Add(1)

	result := core.GetPassDBResultFromPool()
	result.UserFound = true
	result.AccountField = "uid"
	result.Account = auth.Request.Username
	result.Backend = definitions.BackendLDAP
	result.Attributes = map[string][]any{"uid": {auth.Request.Username}}

	return result, nil
}

// TestAffinityPipelineNeverVerifiesBehindAnUndecidedBan drives real requests through the production scheduler: with no
// gate and the backend in auth_backend, with the gate declared after the backend, and with the gate before it. A login
// with a known ASN behind an active ban must reach its credential check only with that ASN.
func TestAffinityPipelineNeverVerifiesBehindAnUndecidedBan(t *testing.T) {
	core.InitPassDBResultPool()
	core.SetDefaultLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	backendCheckpoint := strings.Replace(affinityValidatorFixture, affinityDecisionHeader+affinityGateLine+affinityBackendLine,
		"            auth_backend:\n              providers:\n"+affinityBackendLine+"            auth_decision: {providers: []}\n", 1)
	for name, fixture := range map[string]string{
		"no gate, backend in auth_backend": backendCheckpoint,
		"gate declared after the backend":  affinityGateAfterBackendFixture(),
		"gate declared before the backend": affinityValidatorFixture,
	} {
		t.Run(name, func(t *testing.T) {
			world := newAffinityPipelineWorld(t, fixture)

			if decision := world.authenticate(t, 64512); decision != core.AuthDecisionFail || world.verifier.calls.Load() != 0 {
				t.Fatalf("foreign ASN: decision = %v, credential checks = %d; want a deny without a check",
					decision, world.verifier.calls.Load())
			}

			_ = world.authenticate(t, affinityPipelineHomeASN)

			if calls := world.verifier.calls.Load(); calls != 1 {
				t.Fatalf("home ASN: credential checks = %d, want 1", calls)
			}
		})
	}
}

// affinityPipelineWorld is one production application with a banned network and a login that knows one ASN.
type affinityPipelineWorld struct {
	application core.AuthApplicationService
	provider    *grpcPeerGeoIPProvider
	verifier    *countingPasswordVerifier
}

// newAffinityPipelineWorld activates fixture with the ASN affinity, bans the client network, and teaches the login
// its home ASN.
func newAffinityPipelineWorld(t *testing.T, fixture string) *affinityPipelineWorld {
	t.Helper()

	provider := &grpcPeerGeoIPProvider{
		inputFact: policy.AuthnFactRequestClientIP,
		extraOutputs: []pluginapi.DecisionFactOutputDescriptor{
			{
				Name: "asn", Category: pluginapi.DecisionFactCategoryEnvironment,
				Kind: pluginapi.DecisionValueKindInteger, Provenance: pluginapi.FactProvenanceServerObserved,
			},
			{
				Name: "is_eu", Category: pluginapi.DecisionFactCategoryEnvironment,
				Kind: pluginapi.DecisionValueKindBoolean, Provenance: pluginapi.FactProvenanceServerObserved,
			},
		},
	}

	configured, state := nativeGenerationCandidateFromFixture(t, fixture, "geoip", grpcPeerGeoIPOpener{provider: provider})
	configureAffinityPipelineBruteForce(t, configured)

	runtime := newNativeAuthGenerationRuntime(t, configured, state)
	redisClient := newAffinityPipelineRedis(t)

	seedAffinityPipelineState(t, configured, redisClient)

	verifier := &countingPasswordVerifier{}
	application := newNativeAuthApplicationWithDeps(t, configured, runtime.service, verifier,
		slog.New(slog.NewTextHandler(io.Discard, nil)), func(deps *core.AuthDeps) { deps.Redis = redisClient })

	return &affinityPipelineWorld{application: application, provider: provider, verifier: verifier}
}

// configureAffinityPipelineBruteForce enables the brute-force control for POP3 with one /24 rule and the ASN affinity
// and installs the configuration as the process file that Redis scripts read.
func configureAffinityPipelineBruteForce(t *testing.T, configured *config.FileSettings) {
	t.Helper()

	module := &config.RuntimeModule{}
	if err := module.Set(definitions.ControlBruteForce); err != nil {
		t.Fatalf("RuntimeModule.Set() error = %v", err)
	}

	configured.Server.RuntimeModules = []*config.RuntimeModule{module}
	configured.Server.BruteForceProtocols = []*config.Protocol{config.NewProtocol(definitions.ProtoPOP3)}
	configured.Server.Redis.Prefix = affinityPipelinePrefix
	configured.BruteForce = &config.BruteForceSection{
		Buckets: []config.BruteForceRule{{
			Name: affinityPipelineRule, Period: time.Hour, BanTime: time.Hour, CIDR: 24, IPv4: true, FailedRequests: 3,
		}},
		Affinity: config.BruteForceAffinity{
			Enabled: true, Facts: []config.BruteForceAffinityFact{{Fact: affinityPipelineASNFact}},
		},
	}

	config.SetTestEnvironmentConfig(config.NewTestEnvironmentConfig())
	config.SetTestFile(configured)
}

// newAffinityPipelineRedis returns a miniredis-backed client with the brute-force scripts loaded and a clean L1 cache.
func newAffinityPipelineRedis(t *testing.T) rediscli.Client {
	t.Helper()

	storage := miniredis.RunT(t)
	db := redis.NewClient(&redis.Options{Addr: storage.Addr()})

	t.Cleanup(func() { _ = db.Close() })

	client := rediscli.NewTestClient(db)

	l1.GetEngine().Clear()
	rediscli.ClearScriptCache()

	if err := rediscli.UploadAllScripts(t.Context(), nil, client); err != nil {
		t.Fatalf("upload scripts: %v", err)
	}

	return client
}

// seedAffinityPipelineState bans the client network and records the home ASN of the login.
func seedAffinityPipelineState(t *testing.T, configured *config.FileSettings, client rediscli.Client) {
	t.Helper()

	banKey := rediscli.GetBruteForceBanKey(affinityPipelinePrefix, affinityPipelineNetwork)
	if err := client.GetWriteHandle().Set(t.Context(), banKey, affinityPipelineRule, time.Hour).Err(); err != nil {
		t.Fatalf("seed ban: %v", err)
	}

	bruteforce.ResetAffinityRecordThrottle()
	bruteforce.NewAffinity(configured, slog.New(slog.NewTextHandler(io.Discard, nil)), client).RecordFacts(
		t.Context(),
		bruteforce.AffinityLogin{Username: affinityPipelineUser, Protocol: definitions.ProtoPOP3},
		[]bruteforce.AffinityFactValue{{Fact: affinityPipelineASNFact, Value: "3320"}},
	)
}

// authenticate runs one POP3 login from the banned network while GeoIP reports asn and returns its decision.
func (w *affinityPipelineWorld) authenticate(t *testing.T, asn int64) core.AuthDecision {
	t.Helper()

	w.provider.asn.Store(&asn)

	requestContext, finalization := core.ContextWithPostActionExecutionGate(t.Context())
	defer finalization.Complete()

	outcome, err := w.application.Authenticate(requestContext, core.AuthInput{
		Credentials: core.NewCredentials(
			core.WithUsername(affinityPipelineUser),
			core.WithPassword(secret.FromBytes([]byte("guess"))),
		),
		Context: core.NewAuthContext(
			core.WithProtocol(definitions.ProtoPOP3),
			core.WithClientIP(affinityPipelineClientIP),
		),
		CorrelationID: "affinity-pipeline",
		EntryPoint:    core.AuthnEntryBackchannel,
		Service:       definitions.ServGRPC,
	})
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}

	if outcome == nil {
		t.Fatal("Authenticate() returned no outcome")
	}

	return outcome.Decision
}
