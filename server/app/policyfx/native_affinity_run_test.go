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
	"testing"

	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/bruteforce/l1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/rediscli"
)

// TestAffinityPassThroughThroughAuthenticateRun drives the real authenticate run for the account-affinity
// pass-through: a verified success records the known network, a later ban admits the login to its credential check,
// a success gives the reserved budget back, and a verified wrong password consumes it.
func TestAffinityPassThroughThroughAuthenticateRun(t *testing.T) {
	core.InitPassDBResultPool()
	core.SetDefaultLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))
	bruteforce.ResetAffinityRecordThrottle()

	completion := terminalCompletionCase{name: "affinity pass-through"}
	configured, state := nativeAuthGenerationCandidateFromFixture(t, terminalCompletionFixture(false, false), nil)
	enableTerminalCompletionBruteForce(t, configured)
	configured.BruteForce.Affinity = config.BruteForceAffinity{Enabled: true}

	redisClient, storage := newTerminalCompletionRedis(t, configured, completion)
	verifier := &countingAuthVerifier{delegate: nativeAuthOutcomeVerifier{authenticated: true}}
	application := newTerminalCompletionApplication(t, configured, state, verifier, redisClient)
	budget := bruteforce.AffinityLoginBudgetRedisKey(terminalCompletionRedisRoot, terminalCompletionUsername)

	if outcome := answerTerminalCompletion(t, completion, application); outcome.Decision != core.AuthDecisionOK {
		t.Fatalf("first login decision = %q, want ok", outcome.Decision)
	}

	if err := storage.Set(rediscli.GetBruteForceBanKey(terminalCompletionRedisRoot, terminalCompletionClientIP+"/32"),
		terminalCompletionBucket); err != nil {
		t.Fatalf("seed ban key: %v", err)
	}

	l1.GetEngine().Clear()
	verifier.calls.Store(0)

	if outcome := answerTerminalCompletion(t, completion, application); outcome.Decision != core.AuthDecisionOK ||
		verifier.calls.Load() == 0 {
		t.Fatalf("known login behind the ban: decision %q, verified %d times; want an admitted success",
			outcome.Decision, verifier.calls.Load())
	}

	if members, _ := storage.ZMembers(budget); len(members) != 0 {
		t.Fatalf("a success consumed the pass-through budget: %v", members)
	}

	verifier.delegate = nativeAuthOutcomeVerifier{authenticated: false}

	if outcome := answerTerminalCompletion(t, completion, application); outcome.Decision != core.AuthDecisionFail {
		t.Fatalf("wrong password behind the ban decision = %q, want fail", outcome.Decision)
	}

	if members, _ := storage.ZMembers(budget); len(members) != 1 {
		t.Fatalf("a verified wrong password left budget members %v, want exactly one", members)
	}
}
