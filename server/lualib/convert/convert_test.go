// Copyright (C) 2024 Christian Rößner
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

package convert

import (
	"testing"

	lua "github.com/croessner/gopher-lua-jit"
)

// TestLuaTableShapes pins how LuaTableToMap and LuaTableToSlice treat empty tables, which LuaValueToGo cannot tell
// apart, and that each refuses the other's shape instead of panicking in the caller.
func TestLuaTableShapes(t *testing.T) {
	tests := []struct {
		name      string
		source    string
		mapLen    int
		sliceLen  int
		wantMap   bool
		wantSlice bool
	}{
		{name: "empty", source: "{}", wantMap: true, wantSlice: true},
		{name: "array", source: `{ "a", "b" }`, sliceLen: 2, wantSlice: true},
		{name: "key value", source: `{ a = 1 }`, mapLen: 1, wantMap: true},
		{name: "array with hole", source: `{ [1] = "a", [3] = "c" }`, mapLen: 2, wantMap: true},
		{name: "array filled in reverse", source: `(function() local r = {}; for i = 40, 1, -1 do r[i] = i end; return r end)()`, sliceLen: 40, wantSlice: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			L := lua.NewState()
			defer L.Close()

			if err := L.DoString("t = " + test.source); err != nil {
				t.Fatal(err)
			}

			table := L.GetGlobal("t").(*lua.LTable)

			m, okMap := LuaTableToMap(table)
			if okMap != test.wantMap || len(m) != test.mapLen || (okMap && m == nil) {
				t.Errorf("LuaTableToMap = %v, %v; want ok %v with %d entries", m, okMap, test.wantMap, test.mapLen)
			}

			s, okSlice := LuaTableToSlice(table)
			if okSlice != test.wantSlice || len(s) != test.sliceLen || (okSlice && s == nil) {
				t.Errorf("LuaTableToSlice = %v, %v; want ok %v with %d entries", s, okSlice, test.wantSlice, test.sliceLen)
			}
		})
	}
}

// TestLuaValueToGoKeepsTableKeys pins that a table used as a key does not panic as an unhashable Go map key; the
// key is kept under its Lua string form, which is unique per table.
func TestLuaValueToGoKeepsTableKeys(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	if err := L.DoString(`t = { [{}] = "empty", [{ "a" }] = "array", name = "x" }`); err != nil {
		t.Fatal(err)
	}

	got, ok := LuaValueToGo(L.GetGlobal("t")).(map[any]any)
	if !ok || len(got) != 3 || got["name"] != "x" {
		t.Fatalf("LuaValueToGo = %#v, want three entries with name x", got)
	}
}
