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

package core

import (
	"strconv"

	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	decisionservice "github.com/croessner/nauthilus/v4/server/policy/decision/service"
)

// prepareBruteForceAffinityProvider is the affinity gate. For a ban hit that waits for its facts it resolves the
// configured fact values and either lets the login through to its credential check or enforces the ban and ends the
// checkpoint. Every other request passes it unchanged.
func (e *authnCandidateExecution) prepareBruteForceAffinityProvider() bool {
	pending := e.auth.takeBruteForcePending()
	if pending == nil {
		return false
	}

	ctx := contextFromGin(e.ginCtx)

	if e.auth.admitBruteForceFacts(ctx, pending.eval, e.bruteForceAffinityFactValues()) {
		e.auth.recordPolicyBruteForce(e.ginCtx, false)

		return false
	}

	triggered, _ := e.auth.enforceBruteForceMatch(e.ginCtx, pending.bm, pending.eval)
	e.auth.recordPolicyBruteForce(e.ginCtx, triggered && !e.auth.Runtime.BruteForceError)

	if !triggered {
		return false
	}

	e.bruteForceEnforced = true

	e.preAuthResult = definitions.AuthResultFail
	if e.auth.Runtime.BruteForceError {
		e.preAuthResult = definitions.AuthResultTempFail
	}

	return true
}

// bruteForceBlocksCredentialCheck is the backstop in front of every backend: a ban hit that still waits for its facts
// is decided now, and a ban the gate enforced blocks every later backend. A plan may omit the gate, declare it after
// the backend, or skip it through plan guards, so the gate's own slot alone cannot guarantee that it runs before the
// credential check.
func (e *authnCandidateExecution) bruteForceBlocksCredentialCheck() bool {
	return e.prepareBruteForceAffinityProvider() || e.bruteForceEnforced
}

// bruteForceAffinityFactValues resolves the configured affinity facts of this request: a fact counts only when it is
// present with an integer or string value and its named condition holds definitely. Facts come from host sources and
// from evaluator providers of earlier checkpoints alike.
func (e *authnCandidateExecution) bruteForceAffinityFactValues() []bruteforce.AffinityFactValue {
	configured := e.auth.Cfg().GetBruteForce().GetAffinityFacts()
	if len(configured) == 0 || !e.auth.bruteForceAffinityApplies() {
		return nil
	}

	facts := e.bruteForceAffinityFacts()
	values := make([]bruteforce.AffinityFactValue, 0, len(configured))

	for _, fact := range configured {
		if fact.When != "" && !e.matchAuthnCondition(fact.When, facts) {
			continue
		}

		if value := affinityFactText(facts, fact.Fact); value != "" {
			values = append(values, bruteforce.AffinityFactValue{Fact: fact.Fact, Value: value})
		}
	}

	return values
}

// bruteForceAffinityFacts merges the standard auth facts of the current checkpoint with the evaluator facts of earlier
// checkpoints. A fact both sets hold keeps its standard value.
func (e *authnCandidateExecution) bruteForceAffinityFacts() decision.FactSet {
	standard, err := e.authnHostScheduleFacts(e.hostCheckpoint)
	if err != nil {
		level.Warn(e.auth.Logger()).Log(
			definitions.LogKeyGUID, e.auth.Runtime.GUID,
			definitions.LogKeyMsg, "Account-affinity facts are incomplete",
			definitions.LogKeyError, err,
		)

		return e.providerFacts
	}

	extra := make([]decision.Fact, 0, e.providerFacts.Len())
	for fact := range e.providerFacts.All() {
		if _, exists := standard.Get(fact.ID()); !exists {
			extra = append(extra, fact)
		}
	}

	merged, err := standard.With(extra...)
	if err != nil {
		return standard
	}

	return merged
}

// matchAuthnCondition evaluates one named authn condition of the captured generation; any error means no match.
func (e *authnCandidateExecution) matchAuthnCondition(name string, facts decision.FactSet) bool {
	session, ok := e.hostSession.(decisionservice.AuthnConditionSession)
	if !ok {
		return false
	}

	matched, err := session.MatchAuthnCondition(name, facts)

	return err == nil && matched
}

// affinityFactText returns the canonical text of an integer or string fact, or an empty string.
func affinityFactText(facts decision.FactSet, id string) string {
	fact, ok := facts.Get(id)
	if !ok {
		return ""
	}

	value := fact.Value()

	if integer, isInteger := value.Integer(); isInteger {
		return strconv.FormatInt(integer, 10)
	}

	if text, isString := value.StringValue(); isString {
		return text
	}

	return ""
}

// recordBruteForceAffinity remembers the affinity of a verified password success with the usable fact values.
func (e *authnCandidateExecution) recordBruteForceAffinity() {
	e.auth.recordBruteForceAffinity(contextFromGin(e.ginCtx), e.bruteForceAffinityFactValues())
}
