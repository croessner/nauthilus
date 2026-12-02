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

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/bruteforce/l1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/gin-gonic/gin"
)

// seedExpiredBanOnFullBucket counts enough failures to fill the bucket and then removes the ban they wrote, the state
// after a ban expired while the counting window still holds the failures.
func seedExpiredBanOnFullBucket(
	t *testing.T,
	configured *config.FileSettings,
	redisClient rediscli.Client,
	storage *miniredis.Miniredis,
) {
	t.Helper()

	seed := bruteforce.NewBucketManagerWithDeps(t.Context(), "seed", terminalCompletionClientIP, bruteforce.BucketManagerDeps{
		Cfg: configured, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Redis: redisClient,
	})
	rules := configured.GetBruteForceRules()

	for range rules[0].FailedRequests {
		seed.SaveBruteForceBucketCountersToRedis(rules)
	}

	for _, key := range storage.Keys() {
		if strings.Contains(key, "bf:ban") {
			storage.Del(key)
		}
	}

	l1.GetEngine().Clear()
}

// leaseObservingVerifier records whether the verification lease was held while the credentials were checked.
type leaseObservingVerifier struct {
	storage  *miniredis.Miniredis
	lease    string
	delegate nativeAuthOutcomeVerifier
	held     atomic.Bool
	calls    atomic.Int32
}

// Verify notes the lease state and answers with the delegate.
func (v *leaseObservingVerifier) Verify(ctx *gin.Context, auth *core.AuthState, passDBs []*core.PassDBMap) (*core.PassDBResult, error) {
	v.calls.Add(1)
	v.held.Store(v.storage.Exists(v.lease))

	return v.delegate.Verify(ctx, auth, passDBs)
}

// TestBruteForceSettlementReleasesVerificationLeaseWhenRequestEnds drives the real authenticate run: a request
// admitted through a full bucket without a ban holds the verification lease while its credentials are checked, and
// the deferred settlement must release it however the request ends, also on a backend failure.
func TestBruteForceSettlementReleasesVerificationLeaseWhenRequestEnds(t *testing.T) {
	core.InitPassDBResultPool()
	core.SetDefaultLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))

	for _, testCase := range []struct {
		verifier     nativeAuthOutcomeVerifier
		name         string
		wantDecision core.AuthDecision
	}{
		{name: "verified success", verifier: nativeAuthOutcomeVerifier{authenticated: true},
			wantDecision: core.AuthDecisionOK},
		// The fixture declares no backend tempfail rule, so the Policy default denies; the host verdict stays a
		// temporary failure, which must release the lease all the same.
		{name: "backend failure", verifier: nativeAuthOutcomeVerifier{err: errors.ErrBackendTemporaryFailure},
			wantDecision: core.AuthDecisionFail},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			completion := terminalCompletionCase{name: "settlement " + testCase.name}
			configured, state := nativeAuthGenerationCandidateFromFixture(t, terminalCompletionFixture(false, false), nil)
			enableTerminalCompletionBruteForce(t, configured)

			redisClient, storage := newTerminalCompletionRedis(t, configured, completion)
			seedExpiredBanOnFullBucket(t, configured, redisClient, storage)

			lease := bruteforce.VerificationLeaseRedisKey(terminalCompletionRedisRoot, terminalCompletionClientIP+"/32")
			verifier := &leaseObservingVerifier{storage: storage, lease: lease, delegate: testCase.verifier}
			application := newTerminalCompletionApplication(t, configured, state, verifier, redisClient)

			outcome := answerTerminalCompletion(t, completion, application)
			if outcome.Decision != testCase.wantDecision {
				t.Fatalf("answered decision = %q, want %q", outcome.Decision, testCase.wantDecision)
			}

			if verifier.calls.Load() == 0 || !verifier.held.Load() {
				t.Fatalf("verified %d times with lease held %t; want a check under the lease",
					verifier.calls.Load(), verifier.held.Load())
			}

			if storage.Exists(lease) {
				t.Fatalf("verification lease %q survived the end of the request", lease)
			}
		})
	}
}
