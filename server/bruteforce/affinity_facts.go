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
	"crypto/sha256"
	"encoding/hex"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/redis/go-redis/v9"
)

// affinityFactHashLength is the length of the hex value hash that stands for a fact value in keys and members.
const affinityFactHashLength = 32

// AffinityFactValue is the canonical text of one configured fact value of a request, for example "3320" for the ASN
// fact plugin.geoip.asn. The caller resolves it only when the fact's condition holds.
type AffinityFactValue struct {
	Fact  string
	Value string
}

// affinityFactHash returns the hash that stands for value in keys and members, so no fact value is stored in clear.
func affinityFactHash(value string) string {
	sum := sha256.Sum256([]byte(value))

	return hex.EncodeToString(sum[:affinityFactHashLength/2])
}

// configuredFacts returns the configured affinity facts by name.
func (a *Affinity) configuredFacts() map[string]config.BruteForceAffinityFact {
	facts := a.cfg.GetBruteForce().GetAffinityFacts()
	result := make(map[string]config.BruteForceAffinityFact, len(facts))

	for _, fact := range facts {
		result[fact.Fact] = fact
	}

	return result
}

// RecordFacts remembers the configured fact values of a verified password success, each in its own known set per
// login and fact, so fact values never take slots of known networks. Write errors are logged only.
func (a *Affinity) RecordFacts(ctx context.Context, login AffinityLogin, values []AffinityFactValue) {
	if !a.Enabled() {
		return
	}

	identity := login.identity()
	configured := a.configuredFacts()

	for _, value := range values {
		fact, ok := configured[value.Fact]
		if !ok || value.Value == "" {
			continue
		}

		a.recordFact(ctx, identity, fact, affinityFactHash(value.Value))
	}
}

// recordFact writes one known fact value of identity unless this instance wrote it within the record interval.
func (a *Affinity) recordFact(ctx context.Context, identity string, fact config.BruteForceAffinityFact, hash string) {
	if identity == "" {
		observeAffinityRecord(AffinityRecordSkipped, fact.Fact)

		return
	}

	throttleKey := identity + "|" + fact.Fact + "|" + hash
	if a.recentlyRecorded(throttleKey) {
		observeAffinityRecord(AffinityRecordThrottled, fact.Fact)

		return
	}

	if err := a.writeMember(ctx, a.factsKey(identity, fact.Fact), hash, fact.GetMaxKnownValues()); err != nil {
		observeAffinityRecord(AffinityRecordError, fact.Fact)
		level.Warn(a.logger).Log(definitions.LogKeyMsg, "Failed to record account-affinity fact", definitions.LogKeyError, err)

		return
	}

	observeAffinityRecord(AffinityRecordRecorded, fact.Fact)
	a.markRecorded(throttleKey)
}

// HasKnownFacts reports whether the login has any known value of a configured fact. It decides whether a banned
// request without a known network waits for its facts instead of being rejected at once.
func (a *Affinity) HasKnownFacts(ctx context.Context, login AffinityLogin) (bool, error) {
	identity := login.identity()
	facts := a.cfg.GetBruteForce().GetAffinityFacts()

	if !a.Enabled() || identity == "" || len(facts) == 0 {
		return false, nil
	}

	keys := make([]string, 0, len(facts))
	for _, fact := range facts {
		keys = append(keys, a.factsKey(identity, fact.Fact))
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, a.cfg)
	defer cancel()

	stats.GetMetrics().GetRedisReadCounter().Inc()

	// One EXISTS per key in a single pipeline: a login name with a brace can break the shared hash tag, and a multi-key
	// EXISTS would then fail with CROSSSLOT in Redis Cluster.
	pipe := a.redis.GetReadHandle().Pipeline()
	results := make([]*redis.IntCmd, 0, len(keys))

	for _, key := range keys {
		results = append(results, pipe.Exists(dCtx, key))
	}

	if _, err := pipe.Exec(dCtx); err != nil {
		return false, err
	}

	for _, result := range results {
		if result.Val() > 0 {
			return true, nil
		}
	}

	return false, nil
}

// AdmitFacts decides the pass-through of a banned request without a known network by its fact values: a configured
// value the login authenticated with reserves the login budget and the budget of that fact value. A value whose budget
// is exhausted yields to the next known value; an exhausted login budget or a store error keeps the request blocked.
func (a *Affinity) AdmitFacts(ctx context.Context, login AffinityLogin, password secret.Value, values []AffinityFactValue) AffinityAdmission {
	identity := login.identity()
	passwordHash := util.PreparedPasswordHashWithConfig(password, a.cfg)

	if !a.Enabled() || identity == "" || passwordHash == "" {
		return AffinityAdmission{Verdict: AffinityVerdictNoAffinity}
	}

	configured := a.configuredFacts()
	result := AffinityAdmission{Verdict: AffinityVerdictNoAffinity}

	for _, value := range values {
		fact, ok := configured[value.Fact]
		if !ok || value.Value == "" {
			continue
		}

		hash := affinityFactHash(value.Value)

		known, err := a.knownMember(ctx, a.factsKey(identity, fact.Fact), hash)
		if err != nil {
			return a.admissionError(err)
		}

		if !known {
			continue
		}

		observeAffinityMatch(fact.Fact, affinityFamilyNone)

		result = a.reserveBudgets(ctx, login.budgetIdentity(), passwordHash, affinityBudget{
			kind: AffinityBudgetFact, key: a.factBudgetKey(fact.Fact, hash), limit: fact.GetFailureBudget(),
			exhausted: AffinityVerdictFactBudgetExhausted,
		})
		if result.Verdict != AffinityVerdictFactBudgetExhausted {
			return result
		}
	}

	return result
}

// factsKey returns the key of the known values of one fact of a login identity.
func (a *Affinity) factsKey(identity string, fact string) string {
	return AffinityFactsRedisKey(a.prefix(), identity, fact)
}

// factBudgetKey returns the key of the failure budget of one fact value.
func (a *Affinity) factBudgetKey(fact string, hash string) string {
	return AffinityFactBudgetRedisKey(a.prefix(), fact, hash)
}
