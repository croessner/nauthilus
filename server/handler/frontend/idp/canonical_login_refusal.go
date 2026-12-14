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
	"github.com/croessner/nauthilus/v4/server/config"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/gin-gonic/gin"
)

// canonicalRefusalAnswerer tells the client of a login flow that the user refused to finish the login. It reports
// whether it wrote the response; when it did not, the caller shows its own page.
type canonicalRefusalAnswerer func(*gin.Context, *flowdomain.State) bool

// SetCanonicalRefusalAnswerer composes how the client of one flow type learns of a refused login, without a
// package-global protocol handler.
func (h *FrontendHandler) SetCanonicalRefusalAnswerer(flowType flowdomain.Type, answerer canonicalRefusalAnswerer) {
	if h == nil || answerer == nil {
		return
	}

	if h.canonicalRefusalAnswerers == nil {
		h.canonicalRefusalAnswerers = map[flowdomain.Type]canonicalRefusalAnswerer{}
	}

	h.canonicalRefusalAnswerers[flowType] = answerer
}

// answerRefusedLogin tells the client of parent that the user refused to finish the login. An OIDC authorization
// flow redirects to the client with access_denied (RFC 6749 section 4.1.2.1); other flow types use the answerer
// their protocol handler composed. It reports whether it wrote the response.
func (h *FrontendHandler) answerRefusedLogin(ctx *gin.Context, parent *flowdomain.State) bool {
	if parent.Type == flowdomain.FlowTypeOIDCAuthorization {
		newOIDCAuthorizationResponse(h.config()).redirectFlowError(ctx, parent, oidcErrorAccessDenied)

		return true
	}

	answerer, ok := h.canonicalRefusalAnswerers[parent.Type]

	return ok && answerer(ctx, parent)
}

// config returns the handler's configuration, or nil when the handler was composed without dependencies.
func (h *FrontendHandler) config() config.File {
	if h == nil || h.deps == nil {
		return nil
	}

	return h.deps.Cfg
}
