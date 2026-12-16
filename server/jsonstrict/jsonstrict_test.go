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

package jsonstrict

import (
	"strings"
	"testing"
)

// TestHasDuplicateNames pins duplicate detection at every depth, in arrays, and the depth bound.
func TestHasDuplicateNames(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"flat unique":           {`{"a":1,"b":2}`, false},
		"flat duplicate":        {`{"a":1,"a":2}`, true},
		"nested duplicate":      {`{"params":{"name":"x","name":"y"}}`, true},
		"duplicate in array":    {`[{"id":1},{"id":2,"id":3}]`, true},
		"same name in siblings": {`{"a":{"id":1},"b":{"id":2}}`, false},
		"malformed":             {`{"a":`, false},
		"scalar":                {`7`, false},
		"too deep":              {strings.Repeat("[", 70) + strings.Repeat("]", 70), true},
	} {
		t.Run(name, func(t *testing.T) {
			if got := HasDuplicateNames([]byte(tc.body)); got != tc.want {
				t.Fatalf("HasDuplicateNames(%s) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

// TestHasDuplicateNamesFold pins the check for bodies that are decoded into Go structs: the decoder matches a
// member name without regard to case, so two spellings of one name are one name to it, also in the letters
// that only fold to an ASCII letter.
func TestHasDuplicateNamesFold(t *testing.T) {
	for name, tc := range map[string]struct {
		body       string
		exact, any bool
	}{
		"unique":                {`{"name":1,"names":2}`, false, false},
		"same spelling":         {`{"name":1,"name":2}`, true, true},
		"two spellings":         {`{"name":1,"Name":2}`, false, true},
		"nested two spellings":  {`{"a":[{"clients":[],"CLIENTS":[]}]}`, false, true},
		"kelvin sign":           {"{\"k\":1,\"\u212a\":2}", false, true},
		"long s":                {"{\"s\":1,\"\u017f\":2}", false, true},
		"iota in two spellings": {"{\"\u0390\":1,\"\u1fd3\":2}", false, true},
		"st in two ligatures":   {"{\"\ufb05\":1,\"\ufb06\":2}", false, true},
		"same name in siblings": {`{"a":{"Id":1},"b":{"id":2}}`, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := HasDuplicateNames([]byte(tc.body)); got != tc.exact {
				t.Errorf("HasDuplicateNames(%s) = %v, want %v", tc.body, got, tc.exact)
			}

			if got := HasDuplicateNamesFold([]byte(tc.body)); got != tc.any {
				t.Errorf("HasDuplicateNamesFold(%s) = %v, want %v", tc.body, got, tc.any)
			}
		})
	}
}
