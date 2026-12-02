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

// settleBruteForceRequest runs once when the request ends, whatever stopped it, with the frozen host credential
// verdict. It releases the verification lease on a context that outlives a cancelled request, bounded by the Redis
// write deadline.
func (a *AuthState) settleBruteForceRequest(ctx context.Context, _ definitions.AuthResult) {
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
}

// settleBruteForceRequest settles the request's brute-force reservations with the frozen host credential verdict.
func (e *authnCandidateExecution) settleBruteForceRequest(ctx context.Context) {
	if e == nil || e.auth == nil {
		return
	}

	e.auth.settleBruteForceRequest(ctx, e.hostEvidenceSnapshot().credential)
}
