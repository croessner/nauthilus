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
	"github.com/croessner/nauthilus/v4/server/frontend"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/middleware/securityheaders"
	"github.com/gin-gonic/gin"
)

// unverifiedClientNote is what a consent page says about a program that registered itself.
const unverifiedClientNote = "Nobody has verified this program. Its name and the addresses below are its own statements. " +
	"Allow access only if you started this sign-in in the program yourself."

// allowFlowRedirect lets the page of a login flow end in the private scheme of its program. Browsers apply form-action
// to the redirects after a form too, and no configuration knows the scheme of a program that registered itself.
func allowFlowRedirect(ctx *gin.Context, state *flowdomain.State) {
	if state == nil || state.Protocol != flowdomain.FlowProtocolOIDC {
		return
	}

	if scheme, private := dcr.PrivateRedirectScheme(state.Metadata[flowdomain.FlowMetadataRedirectURI]); private {
		securityheaders.AllowFormAction(ctx, scheme+":")
	}
}

// addUnverifiedClientData adds what a program of the open profile says about itself, marked as its own statement.
func (h *OIDCHandler) addUnverifiedClientData(ctx *gin.Context, data gin.H, client *config.OIDCClient) {
	if !client.IsOpenClient() {
		return
	}

	localize := func(text string) string {
		return frontend.GetLocalized(ctx, h.deps.Cfg, h.deps.Logger, text)
	}

	links := make([]gin.H, 0, 3)

	for _, link := range []struct{ label, address string }{
		{"Website of the program", client.Information.Homepage},
		{"Terms of service of the program", client.Information.Terms},
		{"Privacy policy of the program", client.Information.Privacy},
	} {
		if link.address != "" {
			links = append(links, gin.H{"Label": localize(link.label), "URL": link.address})
		}
	}

	data["UnverifiedClientName"] = client.Name
	data["UnverifiedClientNote"] = localize(unverifiedClientNote)
	data["UnverifiedClientLinks"] = links
}
