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

package idp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"

	"github.com/gin-gonic/gin"
)

// serveWebAuthnRelatedOrigins registers the document for webAuthn and requests it once.
func serveWebAuthnRelatedOrigins(t *testing.T, webAuthn *config.WebAuthn) *httptest.ResponseRecorder {
	t.Helper()

	gin.SetMode(gin.TestMode)

	engine := gin.New()
	registerWebAuthnRelatedOrigins(engine, webAuthn)

	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, webAuthnRelatedOriginsPath, nil))

	return recorder
}

func TestWebAuthnRelatedOriginsDocumentListsAcceptedOrigins(t *testing.T) {
	recorder := serveWebAuthnRelatedOrigins(t, &config.WebAuthn{
		RPID:           "acme.test",
		RPOrigins:      []string{"https://login.acme.test"},
		RelatedOrigins: []string{"https://acme.example", "https://login.acme.test"},
	})

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}

	if contentType := recorder.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", contentType)
	}

	var document webAuthnRelatedOriginsDocument
	if err := json.Unmarshal(recorder.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode document: %v", err)
	}

	if want := []string{"https://login.acme.test", "https://acme.example"}; !slices.Equal(document.Origins, want) {
		t.Fatalf("origins = %q, want %q", document.Origins, want)
	}
}

func TestWebAuthnRelatedOriginsDocumentNeedsRelatedOrigins(t *testing.T) {
	recorder := serveWebAuthnRelatedOrigins(t, &config.WebAuthn{RPID: "acme.test", RPOrigins: []string{"https://login.acme.test"}})

	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 without related origins", recorder.Code)
	}
}
