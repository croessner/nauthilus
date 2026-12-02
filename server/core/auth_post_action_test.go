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

package core

import (
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/gin-gonic/gin"
)

func TestMarkEnvironmentRejected_SetsGinContext(t *testing.T) {
	gin.SetMode(gin.TestMode)

	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())

	markEnvironmentRejected(ctx, false)

	if ctx.GetBool(definitions.CtxEnvironmentRejectedKey) {
		t.Fatal("a non-rejecting outcome set the environment_rejected context flag")
	}

	markEnvironmentRejected(ctx, true)

	if !ctx.GetBool(definitions.CtxEnvironmentRejectedKey) {
		t.Fatal("expected environment_rejected context flag to be set")
	}

	markEnvironmentRejected(nil, true)
}
