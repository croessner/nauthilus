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

// Package lua provides lua functionality.
package lua

import (
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/gin-gonic/gin"
)

// ContextMiddleware sets up a Lua context and adds it to the Gin context for use throughout the request lifecycle.
func ContextMiddleware() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		SetContext(ctx)

		ctx.Next()
	}
}

// SetContext attaches a fresh Lua data exchange context to the request.
func SetContext(ctx *gin.Context) {
	ctx.Set(definitions.CtxDataExchangeKey, lualib.NewContext())
}
