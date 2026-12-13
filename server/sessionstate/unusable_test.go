// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package sessionstate

import (
	"errors"
	"fmt"
	"testing"
)

// TestIsUnusableClassifiesCorruptRecords pins that a record that can never be used again counts as unusable, so its
// browser session restarts instead of answering every request as a store failure until the record expires. A
// malformed handle stored in an anchor is such a record.
func TestIsUnusableClassifiesCorruptRecords(t *testing.T) {
	t.Parallel()

	_, handleErr := ParseHandle("truncated")

	for _, unusable := range []error{
		handleErr, fmt.Errorf("touch children: %w", ErrInvalidHandle), ErrBindingMismatch,
		unreadableAsNotFound(fmt.Errorf("%w: cipher", ErrPayloadUnreadable)),
	} {
		if !IsUnusable(unusable) {
			t.Errorf("IsUnusable(%v) = false, want true", unusable)
		}
	}

	if IsUnusable(errors.New("redis: i/o timeout")) {
		t.Error("a store failure must not classify as unusable")
	}
}
