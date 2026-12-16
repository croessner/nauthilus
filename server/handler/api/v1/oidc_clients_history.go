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

package v1

import (
	"net/http"
	"time"

	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/gin-gonic/gin"
)

const (
	// oidcClientHistorySuffix follows the path of a client for the versions the store keeps of it.
	oidcClientHistorySuffix = "/history"

	// oidcClientRollbackSuffix follows the path of a client for a rollback to one of its versions.
	oidcClientRollbackSuffix = "/rollback"

	oidcClientFieldRevision = "revision"
)

// oidcClientHistoryResponse lists the versions of a client, oldest first.
type oidcClientHistoryResponse struct {
	ClientID string                      `json:"client_id"`
	Versions []oidcClientVersionResponse `json:"versions"`
}

// oidcClientVersionResponse is one version of a client: who stored it when and how, what the write did to the
// secret, and the settings it stored. A deletion has no settings. No version carries a secret or its digest.
type oidcClientVersionResponse struct {
	Time      time.Time           `json:"time"`
	Settings  *oidcClientSettings `json:"settings,omitempty"`
	Actor     string              `json:"actor,omitempty"`
	Operation string              `json:"operation"`
	Secret    string              `json:"secret,omitempty"`
	Revision  int64               `json:"revision"`
	Deleted   bool                `json:"deleted,omitempty"`
}

// oidcClientRollbackRequest names the version a rollback restores by its revision.
type oidcClientRollbackRequest struct {
	Revision *int64 `json:"revision"`
}

// newOIDCClientHistoryResponse returns the response form of the history of a client.
func newOIDCClientHistoryResponse(clientID string, entries []managedclient.HistoryEntry) oidcClientHistoryResponse {
	response := oidcClientHistoryResponse{ClientID: clientID, Versions: make([]oidcClientVersionResponse, 0, len(entries))}

	for index := range entries {
		entry := &entries[index]
		version := oidcClientVersionResponse{
			Time: entry.Time, Actor: entry.Actor, Operation: entry.Operation, Secret: string(entry.Credential),
			Revision: entry.Revision, Deleted: entry.IsDeletion(),
		}

		if !entry.IsDeletion() {
			settings := newOIDCClientSettings(entry.Resource)
			version.Settings = &settings
		}

		response.Versions = append(response.Versions, version)
	}

	return response
}

// History returns the versions the store keeps of a managed client.
func (a *OIDCClientsAPI) History(ctx *gin.Context) {
	clientID := ctx.Param(oidcClientParamID)

	entries, err := a.service.History(ctx.Request.Context(), a.tenantOf(ctx), clientID)
	if err != nil {
		respondOIDCClientProblem(ctx, a.logger, err)

		return
	}

	ctx.JSON(http.StatusOK, newOIDCClientHistoryResponse(clientID, entries))
}

// Rollback stores the settings of an earlier version of a managed client as its newest version. It needs the
// revision the caller read, as a replace does.
func (a *OIDCClientsAPI) Rollback(ctx *gin.Context) {
	var request oidcClientRollbackRequest
	if !readOIDCClientBody(ctx, &request, false) {
		return
	}

	if request.Revision == nil || *request.Revision <= 0 {
		respondOIDCClientProblem(ctx, a.logger, &managedclient.Problem{
			Kind:   managedclient.ProblemInvalid,
			Fields: []managedclient.FieldError{{Field: oidcClientFieldRevision, Detail: "must name the revision of a version"}},
		})

		return
	}

	write, ok := a.writeOf(ctx, ctx.Param(oidcClientParamID), true)
	if !ok {
		return
	}

	result, err := a.service.Rollback(ctx.Request.Context(), write, *request.Revision)
	a.respondWrite(ctx, write, result, err)
}
