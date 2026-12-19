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

package i18n

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestUnsupportedURLLanguageIsNotAHandlerError reproduces ERROR access-log records for scanner paths such as
// /mfa/register/home/robots.txt: an unsupported URL language segment is a client's 404, like any unknown path, so
// it must not attach a handler error that raises the access log to ERROR.
func TestUnsupportedURLLanguageIsNotAHandlerError(t *testing.T) {
	gin.SetMode(gin.TestMode)

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/mfa/register/home/robots.txt", nil)

	if validateResolvedLanguage(ctx, languageSources{lang: "home", baseName: "en"}) {
		t.Fatal("unsupported language segment was accepted")
	}

	if ctx.Writer.Status() != http.StatusNotFound || !ctx.IsAborted() {
		t.Fatalf("status = %d, aborted = %v; want an aborted 404", ctx.Writer.Status(), ctx.IsAborted())
	}

	if len(ctx.Errors) != 0 {
		t.Fatalf("handler errors = %v, want none", ctx.Errors)
	}
}
