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

package lualib

import (
	"testing"

	lua "github.com/croessner/gopher-lua-jit"
)

// TestRequestTenantIsVisibleToLua reproduces the missing tenant field: a Lua callback must see the request tenant
// next to the global redis_prefix, which stays unqualified.
func TestRequestTenantIsVisibleToLua(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	request := (&CommonRequest{Tenant: "acme", RedisPrefix: "nt:"}).SetupRequest(L, nil, NewRequestTable(L))
	L.SetGlobal("request", request)

	script := `
		assert(request.tenant == "acme", "tenant = " .. tostring(request.tenant))
		assert(request.redis_prefix == "nt:", "redis_prefix = " .. tostring(request.redis_prefix))
	`

	if err := L.DoString(script); err != nil {
		t.Fatal(err)
	}
}
