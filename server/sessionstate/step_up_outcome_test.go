// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package sessionstate

import "testing"

// TestStepUpOutcomeBindsPendingIdentity pins which step-up outcomes authenticate a pending identity.
func TestStepUpOutcomeBindsPendingIdentity(t *testing.T) {
	cases := map[string]bool{
		StepUpOutcomeFailLatched:             true,
		" " + StepUpOutcomeFailLatched + " ": false,
		"":                                   false,
		"ok":                                 false,
		"unknown":                            false,
	}

	for outcome, want := range cases {
		if got := StepUpOutcomeBindsPendingIdentity(outcome); got != want {
			t.Errorf("StepUpOutcomeBindsPendingIdentity(%q) = %v, want %v", outcome, got, want)
		}
	}
}
