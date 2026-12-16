// Copyright (C) 2025 Christian Rößner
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

package v1

import (
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/gin-gonic/gin"
)

// oidcClientHistoryResponse lists the versions of a client, oldest first. No version carries a secret or its
// digest; secret says what a write did to it.
type oidcClientHistoryResponse struct {
	ClientID string                               `json:"client_id"`
	Versions []managedVersion[oidcClientSettings] `json:"versions"`
}

// newOIDCClientHistoryResponse returns the response form of the history of a client.
func newOIDCClientHistoryResponse(clientID string, entries []managedclient.HistoryEntry) oidcClientHistoryResponse {
	return oidcClientHistoryResponse{ClientID: clientID, Versions: newManagedVersions(entries, newOIDCClientSettings)}
}

// History returns the versions the store keeps of a managed client.
func (a *OIDCClientsAPI) History(ctx *gin.Context) {
	clientID := ctx.Param(oidcClientParamID)

	a.history(ctx, clientID, func(entries []managedclient.HistoryEntry) any {
		return newOIDCClientHistoryResponse(clientID, entries)
	})
}

// Rollback stores the settings of an earlier version of a managed client as its newest version. It needs the
// revision the caller read, as a replace does.
func (a *OIDCClientsAPI) Rollback(ctx *gin.Context) {
	a.rollback(ctx, ctx.Param(oidcClientParamID), newOIDCClientWriteBody)
}
