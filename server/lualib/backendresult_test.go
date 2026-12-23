// Copyright (C) 2024 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package lualib

import (
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"

	lua "github.com/croessner/gopher-lua-jit"
)

// TestBackendResultAttributesAcceptEveryKeyValueTable pins that attributes() takes an empty table as no attributes
// and refuses an array with a Lua error instead of a Go panic, which turned "user not found" into a temporary failure.
func TestBackendResultAttributesAcceptEveryKeyValueTable(t *testing.T) {
	tests := []struct {
		want    map[any]any
		name    string
		table   string
		wantErr string
	}{
		{name: "empty table", table: "{}", want: map[any]any{}},
		{name: "key value table", table: `{ mail = "alice@example.org" }`, want: map[any]any{"mail": "alice@example.org"}},
		{name: "array", table: `{ "alice" }`, wantErr: ErrMsgBackendResultAttributes},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			L := lua.NewState()
			defer L.Close()

			L.PreloadModule(definitions.LuaBackendResultTypeName, LoaderModBackendResult(t.Context(), nil, slog.Default()))

			err := L.DoString(`local backend_result = require("` + definitions.LuaBackendResultTypeName + `")
result = backend_result.new()
result:attributes(` + test.table + `)`)

			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("error = %v, want %q", err, test.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("attributes(%s) failed: %v", test.table, err)
			}

			got := L.GetGlobal("result").(*lua.LUserData).Value.(*LuaBackendResult).Attributes
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("attributes = %v, want %v", got, test.want)
			}
		})
	}
}
