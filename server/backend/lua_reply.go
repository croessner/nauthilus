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
	"log/slog"

	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/lualib"
)

// luaBackendNoResultDetail describes the error sent for a request that ended without any result.
const luaBackendNoResultDetail = "Lua backend request ended without a result"

// luaBackendReply delivers the one result a Lua backend caller waits for on its unbuffered reply channel. It
// remembers whether that result was sent, so every worker path answers exactly once and never twice.
type luaBackendReply struct {
	request *bktype.LuaRequest
	sent    bool
}

// newLuaBackendReply binds a reply to the request whose caller waits for it.
func newLuaBackendReply(request *bktype.LuaRequest) *luaBackendReply {
	return &luaBackendReply{request: request}
}

// session returns the request session for log correlation.
func (r *luaBackendReply) session() string {
	return r.request.Session
}

// command returns the Lua command the waiting caller requested.
func (r *luaBackendReply) command() definitions.LuaCommand {
	return r.request.Command
}

// send hands result to the waiting caller; a second result is dropped because nobody reads it.
func (r *luaBackendReply) send(result *lualib.LuaBackendResult) {
	if r.sent {
		return
	}

	r.sent = true
	r.request.LuaReplyChan <- result
}

// sendError answers the caller with err and the request logs.
func (r *luaBackendReply) sendError(err error, logs *lualib.CustomLogKeyValue) {
	r.send(&lualib.LuaBackendResult{Err: err, Logs: logs})
}

// answerUnfinished answers a request that ended without a result, for example after a panic that the VM lease
// recovers. It runs deferred and does not recover the panic itself, so the lease still marks the VM corrupt.
func (r *luaBackendReply) answerUnfinished(logger *slog.Logger, logs *lualib.CustomLogKeyValue) {
	if r.sent {
		return
	}

	level.Error(logger).Log(
		definitions.LogKeyGUID, r.session(),
		definitions.LogKeyMsg, "lua_backend_no_result",
	)

	r.sendError(errors.ErrBackendLua.WithDetail(luaBackendNoResultDetail), logs)
}
