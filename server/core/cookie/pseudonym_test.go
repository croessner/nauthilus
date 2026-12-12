// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package cookie

import "testing"

// TestPseudonymIsStableKeyedAndSeparated pins that pseudonyms survive a new session of the same runtime and differ by
// purpose, value and key.
func TestPseudonymIsStableKeyedAndSeparated(t *testing.T) {
	t.Parallel()

	first := newLoginCompletionFixture(t)
	second := newLoginCompletionFixture(t)
	first.refreshSession(t)

	value := first.session.Pseudonym("decoy", "alice")
	if value == "" || value != first.session.Pseudonym("decoy", "alice") ||
		value != second.session.Pseudonym("decoy", "alice") {
		t.Fatalf("pseudonym is not stable: %q", value)
	}

	if value == first.session.Pseudonym("other", "alice") || value == first.session.Pseudonym("decoy", "bob") ||
		value == first.session.Pseudonym("deco", "yalice") {
		t.Fatal("pseudonym does not separate purpose and value")
	}

	codec, err := NewEnvelopeCodec([]byte("another-pseudonym-test-secret-32-bytes"), 1)
	if err != nil {
		t.Fatalf("create codec: %v", err)
	}

	if (&CanonicalSession{runtime: &CanonicalRuntime{codec: codec}}).Pseudonym("decoy", "alice") == value {
		t.Fatal("pseudonym does not depend on the key")
	}

	if length := len(first.session.PseudonymBytes("decoy", "alice", 64)); length != 64 {
		t.Fatalf("pseudonym bytes length = %d, want 64", length)
	}

	if (*CanonicalSession)(nil).Pseudonym("decoy", "alice") != "" {
		t.Fatal("nil session returned a pseudonym")
	}
}
