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

package backend

import (
	"bytes"
	stderrors "errors"
	"log/slog"
	"slices"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/lualib/vmpool"
)

// runAppPasswordCommand runs one app password command against a script.
func runAppPasswordCommand(t *testing.T, source string, command definitions.LuaCommand, common *lualib.CommonRequest) *lualib.LuaBackendResult {
	t.Helper()

	cfg, program := prepareLuaBackendProgram(t, source)
	pool := vmpool.NewManager().GetOrCreate(vmpool.PoolKey("backend:"+t.Name()), vmpool.PoolOptions{MaxVMs: 1, Config: cfg})
	request := &bktype.LuaRequest{
		Command:       command,
		Protocol:      config.NewProtocol(definitions.ProtoIMAP),
		Context:       lualib.NewContext(),
		CommonRequest: common,
		LuaReplyChan:  make(chan *lualib.LuaBackendResult),
	}

	return runLuaBackendRequest(t, func() {
		handleLuaRequest(t.Context(), cfg, slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)), nil, request, program, pool)
	}, request.LuaReplyChan)
}

// TestLuaAppPasswordFunctions pins the contract between Nauthilus and a script that stores app passwords.
func TestLuaAppPasswordFunctions(t *testing.T) {
	const script = `
function nauthilus_backend_get_app_passwords(request)
    if request.app_password_login then
        return 0, {}
    end
    return 0, { "first of " .. request.username, "second" }
end

function nauthilus_backend_add_app_password(request)
    if request.app_password == "record" then
        return 0
    end
    return 1
end
`

	managed := runAppPasswordCommand(t, script, definitions.LuaCommandGetAppPasswords, &lualib.CommonRequest{Username: "owner"})
	if managed.Err != nil || !slices.Equal(managed.AppPasswords, []string{"first of owner", "second"}) {
		t.Fatalf("list = %v, %v", managed.AppPasswords, managed.Err)
	}

	login := runAppPasswordCommand(t, script, definitions.LuaCommandGetAppPasswords, &lualib.CommonRequest{AppPasswordLogin: true})
	if login.Err != nil || len(login.AppPasswords) != 0 {
		t.Fatalf("list for a login = %v, %v", login.AppPasswords, login.Err)
	}

	if added := runAppPasswordCommand(t, script, definitions.LuaCommandAddAppPassword, &lualib.CommonRequest{AppPassword: "record"}); added.Err != nil {
		t.Fatalf("add = %v", added.Err)
	}

	if failed := runAppPasswordCommand(t, script, definitions.LuaCommandAddAppPassword, &lualib.CommonRequest{}); !stderrors.Is(failed.Err, errors.ErrBackendLua) {
		t.Fatalf("a script error = %v", failed.Err)
	}

	missing := runAppPasswordCommand(t, script, definitions.LuaCommandDeleteAppPassword, &lualib.CommonRequest{AppPassword: "record"})
	if !stderrors.Is(missing.Err, errors.ErrBackendLuaFunctionMissing) {
		t.Fatalf("a missing function = %v, must not look like success", missing.Err)
	}
}
