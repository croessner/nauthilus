// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package supporthistory

import (
	"slices"
	"testing"
)

// TestRejectedSecurityKeyAssertionsCarryTheHelperUncertainty pins that a rejected security-key assertion names the
// WebAuthn helper limit whether the step-up earned webauthn or, with user verification, passwordless.
func TestRejectedSecurityKeyAssertionsCarryTheHelperUncertainty(t *testing.T) {
	for _, method := range []string{"webauthn", "passwordless"} {
		got := factorUncertainty(AuthEventRecord{Result: eventResultInvalid, Method: method, Reason: reasonAssertion})
		if !slices.Equal(got, []string{uncertainWebAuthnHelper}) {
			t.Errorf("%s rejected assertion uncertainty = %v, want [%s]", method, got, uncertainWebAuthnHelper)
		}
	}
}
