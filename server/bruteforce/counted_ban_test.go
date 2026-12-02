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

package bruteforce

import (
	"strings"
	"testing"
)

// banKeysOf returns the ban keys currently stored in the fixture.
func (f *preAuthFixture) banKeysOf() []string {
	keys := make([]string, 0)

	for _, key := range f.storage.Keys() {
		if strings.Contains(key, "bf:ban:") {
			keys = append(keys, key)
		}
	}

	return keys
}

// TestCountedBanNeedsAnIncrement pins that only a counted increment writes a ban: a write of a rule this request is
// already attributed to adds nothing, so it must leave a full bucket without a ban.
func TestCountedBanNeedsAnIncrement(t *testing.T) {
	tests := []struct {
		name        string
		attributed  bool
		wantBanKeys int
	}{
		{name: "counted increment", attributed: false, wantBanKeys: 1},
		{name: "write without increment", attributed: true, wantBanKeys: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newPreAuthFixture(t, "192.0.2.60")
			fixture.seedFailures(t, 6)

			rules := fixture.rules()
			manager := fixture.manager("")

			if tt.attributed {
				manager.bruteForceName = rules[0].Name
			}

			manager.SaveBruteForceBucketCountersToRedis(rules)

			if got := len(fixture.banKeysOf()); got != tt.wantBanKeys {
				t.Fatalf("ban keys = %d, want %d", got, tt.wantBanKeys)
			}
		})
	}
}
