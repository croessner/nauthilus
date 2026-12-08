// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package definitions

import "testing"

// TestEffectiveBackendName proves that an empty name and the internal default name denote one backend, and that
// every other name stays as given.
func TestEffectiveBackendName(t *testing.T) {
	for _, testCase := range []struct {
		name          string
		wantEffective string
		wantDefault   bool
	}{
		{name: "", wantEffective: DefaultBackendName, wantDefault: true},
		{name: DefaultBackendName, wantEffective: DefaultBackendName, wantDefault: true},
		{name: "ldap2", wantEffective: "ldap2", wantDefault: false},
		{name: "default", wantEffective: "default", wantDefault: false},
		{name: " ", wantEffective: " ", wantDefault: false},
	} {
		if got := EffectiveBackendName(testCase.name); got != testCase.wantEffective {
			t.Errorf("EffectiveBackendName(%q) = %q, want %q", testCase.name, got, testCase.wantEffective)
		}

		if got := IsDefaultBackendName(testCase.name); got != testCase.wantDefault {
			t.Errorf("IsDefaultBackendName(%q) = %v, want %v", testCase.name, got, testCase.wantDefault)
		}
	}
}
