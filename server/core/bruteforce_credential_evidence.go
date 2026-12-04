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
	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/stats"
)

// bruteForceCredentialEvidence states what one request proves about its password when a brute-force update runs.
type bruteForceCredentialEvidence uint8

const (
	// bruteForceCredentialUnverified marks a request whose password the host never checked, for example a pre-auth
	// rejection behind an active ban or an environment control.
	bruteForceCredentialUnverified bruteForceCredentialEvidence = iota

	// bruteForceCredentialWrong marks a password the backend rejected.
	bruteForceCredentialWrong

	// bruteForceCredentialCorrect marks a password the backend accepted.
	bruteForceCredentialCorrect
)

// Values of the bruteforce_rwp_decisions_total verdict label for updates that never reach the RWP commit.
const (
	rwpVerdictSkippedUnverified    = "skipped_unverified"
	rwpVerdictSkippedAuthenticated = "skipped_authenticated"
)

// bruteForceCredentialEvidence classifies the request for one brute-force update. A backend-failure update runs while
// the backend result is applied, before the host freezes its verdict, and is a rejected password by definition; every
// other update reads the frozen host verdict.
func (a *AuthState) bruteForceCredentialEvidence(countSource string) bruteForceCredentialEvidence {
	if countSource == bruteforce.CountSourceBackendFailure {
		return bruteForceCredentialWrong
	}

	switch a.Runtime.credentialVerdict {
	case definitions.AuthResultFail:
		return bruteForceCredentialWrong
	case definitions.AuthResultOK:
		return bruteForceCredentialCorrect
	default:
		return bruteForceCredentialUnverified
	}
}

// bruteForceEvidenceCounts decides whether a brute-force update may touch the RWP window and the buckets. Only a
// rejected password is evidence. A correct password never is. An unverified password counts only when the operator
// opted in through brute_force.learning for the feature or environment that rejected it; the RWP window then damps a
// client that keeps retrying the same password. A request rejected because of an active ban never counts, whatever
// learning says: its password may be correct, and counting it would refill the buckets the ban is meant to drain. A
// request rejected only because another request held the verification lease never counts either: it met no ban, and
// counting it would re-ban the network the lease keeps open. Skipped updates clear the request's RWP allowance,
// because no allowance was used.
func (a *AuthState) bruteForceEvidenceCounts(learningSource string, countSource string) bool {
	switch a.bruteForceCredentialEvidence(countSource) {
	case bruteForceCredentialWrong:
		return true
	case bruteForceCredentialCorrect:
		a.skipBruteForceEvidence(rwpVerdictSkippedAuthenticated)

		return false
	default:
		if !a.Runtime.bruteForceVerificationBusy && !a.rejectedByActiveBan() &&
			bruteForceLearningEnabled(a.cfg().GetBruteForce(), learningSource, a.Runtime.EnvironmentName) {
			return true
		}

		a.skipBruteForceEvidence(rwpVerdictSkippedUnverified)

		return false
	}
}

// skipBruteForceEvidence records an update that leaves the RWP window and the buckets untouched.
func (a *AuthState) skipBruteForceEvidence(verdict string) {
	a.Runtime.BFRWP = false

	stats.GetMetrics().GetRWPDecisionsTotal().WithLabelValues(verdict).Inc()
}

// rejectedByActiveBan reports whether the pre-auth check found an active ban that this request did not pass through by
// account affinity, so the ban rejected it before any credential check. A ban hit still waiting for the affinity gate
// counts as rejected by the ban as well: it was not admitted, and not counting only ever undercounts.
func (a *AuthState) rejectedByActiveBan() bool {
	banActive := a.Runtime.BruteForceBanActive

	return banActive != nil && *banActive && !a.Runtime.BruteForcePassThrough
}
