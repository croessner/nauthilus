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

package backend

import (
	"testing"

	lua "github.com/croessner/gopher-lua-jit"
)

// TestLuaStringTableToSliceRefusesNonArrays pins that a WebAuthn credential table that is not an array is reported
// to the caller instead of panicking on the type assertion, and that empty or missing tables stay empty results.
func TestLuaStringTableToSliceRefusesNonArrays(t *testing.T) {
	tests := []struct {
		name   string
		source string
		want   []string
		wantOK bool
	}{
		{name: "missing", wantOK: true},
		{name: "empty", source: "{}", wantOK: true},
		{name: "strings", source: `{ "a", 1, "b" }`, want: []string{"a", "b"}, wantOK: true},
		{name: "key value", source: `{ id = "a" }`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			L := lua.NewState()
			defer L.Close()

			var table *lua.LTable

			if test.source != "" {
				if err := L.DoString("t = " + test.source); err != nil {
					t.Fatal(err)
				}

				table = L.GetGlobal("t").(*lua.LTable)
			}

			got, ok := luaStringTableToSlice(table)
			if ok != test.wantOK || len(got) != len(test.want) {
				t.Fatalf("luaStringTableToSlice = %v, %v; want %v, %v", got, ok, test.want, test.wantOK)
			}

			for i := range test.want {
				if got[i] != test.want[i] {
					t.Fatalf("luaStringTableToSlice = %v, want %v", got, test.want)
				}
			}
		})
	}
}
