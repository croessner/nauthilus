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

package service

import (
	"fmt"

	policy "github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/policy/decision"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// AuthnConditionSession evaluates named authn namespace conditions against host-supplied facts.
//
// MatchAuthnCondition reports true only when the condition captured by the session generation holds definitely.
// A missing fact stays unknown through not, all, and any, and unknown never matches. An unknown name returns false
// without an error. An error means the session cannot evaluate at all; callers must treat it as no match.
type AuthnConditionSession interface {
	DecisionSession
	MatchAuthnCondition(name string, facts decision.FactSet) (bool, error)
}

var _ AuthnConditionSession = (*decisionSession)(nil)

// namedConditionMatcher is the evaluator capability that resolves generation-owned named conditions.
type namedConditionMatcher interface {
	matchNamedCondition(namespace string, name string, facts decision.FactSet) bool
}

// MatchAuthnCondition evaluates one named authn condition of the captured generation.
func (s *decisionSession) MatchAuthnCondition(name string, facts decision.FactSet) (bool, error) {
	matcher, err := s.capturedNamedConditionMatcher()
	if err != nil {
		return false, err
	}

	return matcher.matchNamedCondition(policy.AuthnNamespace, name, facts), nil
}

// capturedNamedConditionMatcher returns the matcher of an open authn session generation.
func (s *decisionSession) capturedNamedConditionMatcher() (namedConditionMatcher, error) {
	if s == nil || s.generation == nil {
		return nil, fmt.Errorf("%w: invalid condition session", ErrDecisionEvaluation)
	}

	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()

	if closed || s.request.Target().Namespace() != policy.AuthnNamespace {
		return nil, fmt.Errorf("%w: authn condition session is unavailable", ErrDecisionEvaluation)
	}

	matcher, ok := s.generation.evaluator.(namedConditionMatcher)
	if !ok {
		return nil, fmt.Errorf("%w: named condition matcher is unavailable", ErrDecisionEvaluation)
	}

	return matcher, nil
}

// matchNamedCondition applies the tri-state guard evaluator to one named condition; only a definite true matches.
func (r *checkpointRuntime) matchNamedCondition(namespace string, name string, facts decision.FactSet) bool {
	if r == nil {
		return false
	}

	condition, found := r.namedConditions[policyruntime.NamedConditionKey(namespace, name)]
	if !found {
		return false
	}

	return r.forDecision().guardTreeMatch(namespace, condition.Expression(), facts) == guardTrue
}
