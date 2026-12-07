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
	"net/http"

	"github.com/croessner/nauthilus/v4/server/config"

	"github.com/gin-gonic/gin"
)

const (
	// webAuthnRelatedOriginsPath is the well-known path of the WebAuthn Related Origin Requests document. Browsers
	// fetch it from https://<rp_id> when a ceremony runs on an origin outside the relying-party domain.
	webAuthnRelatedOriginsPath = "/.well-known/webauthn"

	// webAuthnRelatedOriginsCacheControl lets browsers reuse the document; it changes only with a restart.
	webAuthnRelatedOriginsCacheControl = "public, max-age=3600"
)

// webAuthnRelatedOriginsDocument is the JSON body of the Related Origin Requests document.
type webAuthnRelatedOriginsDocument struct {
	Origins []string `json:"origins"`
}

// registerWebAuthnRelatedOrigins serves the Related Origin Requests document of the engine's tenant. The route
// exists only when the tenant lists related origins; it announces every origin its relying party accepts.
func registerWebAuthnRelatedOrigins(router gin.IRouter, webAuthn *config.WebAuthn) {
	if router == nil || webAuthn == nil || len(webAuthn.RelatedOrigins) == 0 {
		return
	}

	document := webAuthnRelatedOriginsDocument{Origins: webAuthn.AcceptedOrigins()}

	router.GET(webAuthnRelatedOriginsPath, func(ctx *gin.Context) {
		ctx.Header("Cache-Control", webAuthnRelatedOriginsCacheControl)
		ctx.Header("X-Content-Type-Options", "nosniff")
		ctx.JSON(http.StatusOK, document)
	})
}
