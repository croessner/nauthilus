// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package sessionstate

// StepUpOutcomeFailLatched marks a step-up that verifies a pending identity after a failed first factor.
// The flow domain derives its fail-latched auth outcome from this value.
const StepUpOutcomeFailLatched = "fail_latched"

// StepUpOutcomePasskeyPending marks a step-up that verifies a pending identity with a security key instead of a
// password. Completing it authenticates the session; the flow domain derives its pending auth outcome from this value.
const StepUpOutcomePasskeyPending = "passkey_pending"

// StepUpOutcomeBindsPendingIdentity reports whether a step-up with this auth outcome verifies a pending identity
// instead of the identity of an authenticated session. The comparison is exact, like every other outcome check, so a
// padded value never reaches a pending-identity branch. It covers validation and selection only: consuming such a
// step-up and its event semantics stay specific to each outcome.
func StepUpOutcomeBindsPendingIdentity(outcome string) bool {
	switch outcome {
	case StepUpOutcomeFailLatched, StepUpOutcomePasskeyPending:
		return true
	default:
		return false
	}
}
