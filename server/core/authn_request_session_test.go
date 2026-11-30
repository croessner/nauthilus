// Copyright (C) 2026 Christian Roessner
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
	"testing"

	"github.com/croessner/nauthilus/v4/server/policy"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// TestAuthnCandidateEvaluationContextNamesRequestSession reproduces the production diagnosis gap: a failed native
// policy fact call during authentication logged no session, because the evaluation context carried none. The
// context of the candidate evaluation must carry the final request GUID.
func TestAuthnCandidateEvaluationContextNamesRequestSession(t *testing.T) {
	harness := newAuthnFSMGuardHarness(t, policy.OperationAuthenticate,
		authnFSMGuardVerifier{authenticated: true, userFound: true}, authnFSMGuardFlippingSubject{})

	guid := harness.execution.auth.Runtime.GUID
	if guid == "" {
		t.Fatal("candidate request has no GUID")
	}

	if got := policyruntime.RequestSessionFromContext(harness.hostCtx); got != guid {
		t.Fatalf("evaluation context session = %q, want request GUID %q", got, guid)
	}
}
