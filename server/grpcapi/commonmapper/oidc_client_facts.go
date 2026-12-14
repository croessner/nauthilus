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

package commonmapper

import (
	"slices"

	commonv1 "github.com/croessner/nauthilus/v4/api/common/v1"
	"github.com/croessner/nauthilus/v4/server/model/authdto"
)

// OIDCClientFactsToProto maps the facts of a request's OIDC client to their message. The client ID travels in
// the oidc_cid field of the request that carries the message; no facts make no message.
func OIDCClientFactsToProto(facts *authdto.OIDCClientFacts) *commonv1.OIDCClientFacts {
	if facts == nil {
		return nil
	}

	return &commonv1.OIDCClientFacts{
		Name:              facts.Name,
		AllowedScopes:     slices.Clone(facts.AllowedScopes),
		AllowedGrantTypes: slices.Clone(facts.AllowedGrantTypes),
		Source:            facts.Source,
	}
}

// OIDCClientFactsFromProto maps a facts message to the model and binds it to the client ID of the request that
// carried it. A request without a client ID or without a message has no facts, and neither has a message without
// an owner: every client has one, so such a message describes no client and must not stand in for one.
func OIDCClientFactsFromProto(clientID string, message *commonv1.OIDCClientFacts) *authdto.OIDCClientFacts {
	if clientID == "" || message.GetSource() == "" {
		return nil
	}

	return &authdto.OIDCClientFacts{
		AllowedScopes:     slices.Clone(message.GetAllowedScopes()),
		AllowedGrantTypes: slices.Clone(message.GetAllowedGrantTypes()),
		ClientID:          clientID,
		Name:              message.GetName(),
		Source:            message.GetSource(),
	}
}
