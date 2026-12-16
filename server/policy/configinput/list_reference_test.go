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

package configinput

import (
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
)

// TestListReferencesCompileWithoutTheirContent proves that an @list reference compiles for in, not_in and
// cidr_contains on a string fact while no list exists: the content lives in the managed resource store and is
// read at evaluation time. A reference of another fact kind or with a name no list can have fails the load.
func TestListReferencesCompileWithoutTheirContent(t *testing.T) {
	tests := []struct {
		name      string
		condition string
		want      string
	}{
		{name: "in on a string fact", condition: `{attribute: input.country, in: "@list.vip_countries"}`},
		{name: "not_in on a string fact", condition: `{attribute: input.country, not_in: "@list.vip_countries"}`},
		{name: "cidr_contains on a string fact", condition: `{attribute: input.country, cidr_contains: "@list.office_networks"}`},
		{name: "under not", condition: `{not: {attribute: input.country, in: "@list.vip_countries"}}`},
		{
			name:      "in on an integer fact",
			condition: `{attribute: input.asn, in: "@list.vip_countries"}`,
			want:      "rule typed_reference fact input.asn",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requireCompileOutcome(t, compilePolicyFixture(t, typedConditionSetFixture(test.condition)), test.want)
		})
	}
}

// TestListReferencesNameOnlyWhatAListCanBeCalled proves that a reference whose name no managed list can have
// fails the normalization, so that a reference never waits for a list that cannot be created.
func TestListReferencesNameOnlyWhatAListCanBeCalled(t *testing.T) {
	for _, condition := range []string{
		`{attribute: input.country, in: "@list.Vip-Countries"}`,
		`{attribute: input.country, not_in: "@list.vip_"}`,
		`{attribute: input.country, cidr_contains: "@list.office__networks"}`,
	} {
		t.Run(condition, func(t *testing.T) {
			document, err := policyconfig.Decode("yaml", strings.NewReader(typedConditionSetFixture(condition)))
			if err != nil {
				t.Fatalf("policyconfig.Decode() error = %v", err)
			}

			if _, err = Normalize(t.Context(), document); err == nil || !strings.Contains(err.Error(), "incompatible condition-set reference") {
				t.Fatalf("Normalize() error = %v, want an incompatible reference", err)
			}
		})
	}
}
