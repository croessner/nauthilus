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
	"context"

	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
)

// settleBruteForceRequest runs once when the request ends, whatever stopped it. It releases the verification lease and
// consumes the reserved pass-through budget only for a verified wrong password; a success, a temporary failure, or a
// request that never reached the backend, for example one a later pre-auth rule denied, gets it back. Both writes run
// on a context that outlives a cancelled request, bounded by the Redis write deadline.
func (a *AuthState) settleBruteForceRequest(ctx context.Context, verdict definitions.AuthResult) {
	ctx = context.WithoutCancel(ctx)

	if lease := a.Runtime.bruteForceVerificationLease; lease != "" {
		a.Runtime.bruteForceVerificationLease = ""

		if err := bruteforce.ReleaseVerificationLease(ctx, a.Cfg(), a.Redis(), lease, a.Runtime.GUID); err != nil {
			level.Warn(a.Logger()).Log(
				definitions.LogKeyGUID, a.Runtime.GUID,
				definitions.LogKeyMsg, "Failed to release the brute-force verification lease",
				definitions.LogKeyError, err,
			)
		}
	}

	admission := a.Runtime.bruteForceAffinityAdmission
	if !admission.Admitted {
		return
	}

	a.Runtime.bruteForceAffinityAdmission = bruteforce.AffinityAdmission{}

	if verdict == definitions.AuthResultFail {
		a.bruteForceAffinity().Commit(ctx, admission)

		return
	}

	a.bruteForceAffinity().Refund(ctx, admission)
}

// settleBruteForceRequest settles the request's brute-force reservations with the frozen host credential verdict.
func (e *authnCandidateExecution) settleBruteForceRequest(ctx context.Context) {
	if e == nil || e.auth == nil {
		return
	}

	e.enforceDroppedBruteForcePending()
	e.auth.settleBruteForceRequest(ctx, e.hostEvidenceSnapshot().credential)
}

// enforceDroppedBruteForcePending runs the ban-hit side effects of a deferred ban hit that no gate decided because
// another control ended the request first, so the request is reported as having met the ban like before deferral.
func (e *authnCandidateExecution) enforceDroppedBruteForcePending() {
	pending := e.auth.takeBruteForcePending()
	if pending == nil || e.ginCtx == nil {
		return
	}

	_, _ = e.auth.enforceBruteForceMatch(e.ginCtx, pending.bm, pending.eval)
}
