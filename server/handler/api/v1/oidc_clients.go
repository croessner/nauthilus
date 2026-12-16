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
	"net/http"
	"net/url"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/gin-gonic/gin"
)

const (
	// OIDCClientsPath is the path of the client collection below the management API prefix.
	OIDCClientsPath = "/identity/oidc/clients"

	oidcClientParamID = "client_id"

	// oidcClientWord names one client in the answers and in the problem types of the API.
	oidcClientWord = "client"
)

// oidcClientKind names managed clients in the answers of the API.
var oidcClientKind = managedKind{
	item:           oidcClientWord,
	slug:           oidcClientWord,
	disabled:       "managed-clients-disabled",
	disabledTitle:  "Managed clients are not enabled",
	disabledDetail: "Managed OIDC clients are not enabled for this tenant.",
	logNoun:        "Managed OIDC client",
}

// OIDCClientsAPI serves the managed OIDC clients of the management API. It reads from the copy of the managed
// resource store this instance holds and writes through the store, so a write on one instance reaches the
// others by the store's own notification.
type OIDCClientsAPI struct {
	managedAPI[managedclient.Resource]

	service *managedclient.Service
}

// NewOIDCClientsAPI returns the API over the service of the dependencies. Without a service, or with managed
// clients off for every tenant, the routes exist and answer that managed clients are not enabled.
func NewOIDCClientsAPI(d *deps.Deps) *OIDCClientsAPI {
	return &OIDCClientsAPI{
		managedAPI: newManagedAPI[managedclient.Resource](d, d.ManagedClients, oidcClientKind),
		service:    d.ManagedClients,
	}
}

// Register registers the routes. Reading needs a configuration read scope, every change the configuration
// write scope: a client is configuration. The scope is checked before anything else, so that a caller without
// it does not learn whether the instance has managed clients.
func (a *OIDCClientsAPI) Register(router gin.IRouter) {
	group := router.Group(OIDCClientsPath)
	read := oidcbearer.RequireAnyScope(definitions.ConfigReadScopes()...)
	write := oidcbearer.RequireAnyScope(definitions.ConfigWriteScopes()...)
	one := "/:" + oidcClientParamID

	group.GET("", read, a.guard, a.List)
	group.POST("", write, a.guard, a.Create)
	group.GET(one, read, a.guard, a.Get)
	group.PUT(one, write, a.guard, a.Replace)
	group.DELETE(one, write, a.guard, a.Delete)
	group.POST(one+"/secret", write, a.guard, a.SetSecret)
	group.GET(one+managedHistorySuffix, read, a.guard, a.History)
	group.POST(one+managedRollbackSuffix, write, a.guard, a.Rollback)

	// A document carries the digests of the client secrets, so reading one needs the write scope as well.
	router.GET(OIDCClientsExportPath, write, a.guard, a.Export)
	router.POST(OIDCClientsImportPath, write, a.guard, a.Import)
}

// List returns one page of the clients of a tenant: those of the configuration file by identifier and owner,
// the managed ones with their settings.
func (a *OIDCClientsAPI) List(ctx *gin.Context) {
	a.list(ctx, func(views []managedclient.View, next string) any {
		response := oidcClientListResponse{Next: next, Clients: make([]oidcClientResponse, 0, len(views))}
		for _, view := range views {
			response.Clients = append(response.Clients, newOIDCClientResponse(view))
		}

		return response
	})
}

// Get returns one client.
func (a *OIDCClientsAPI) Get(ctx *gin.Context) {
	a.get(ctx, ctx.Param(oidcClientParamID), func(view managedclient.View) any { return newOIDCClientResponse(view) })
}

// Create stores a new managed client. The answer carries the secret when the server generated it.
func (a *OIDCClientsAPI) Create(ctx *gin.Context) {
	var request oidcClientRequest
	if !readManagedBody(ctx, &request, false) {
		return
	}

	write, ok := a.writeOf(ctx, request.ClientID, false)
	if !ok {
		return
	}

	result, err := a.service.Create(ctx.Request.Context(), write, request.input())
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	respondCreated(ctx, write, OIDCClientsPath+"/"+url.PathEscape(write.ID), url.Values{})
	setRevisionTag(ctx, result.View.Revision)
	ctx.JSON(createdStatus(write), newOIDCClientWriteResponse(result, write.DryRun))
}

// createdStatus returns the status of a create: 201, or 200 for a dry run, which stores nothing.
func createdStatus(write managedresource.Write) int {
	if write.DryRun {
		return http.StatusOK
	}

	return http.StatusCreated
}

// respondCreated sends the Location of a resource a create stored: its path below the management API prefix
// with its query, which names the tenant unless it is the default one. A dry run stores nothing and sends none.
func respondCreated(ctx *gin.Context, write managedresource.Write, path string, query url.Values) {
	if write.DryRun {
		return
	}

	if write.Tenant != config.DefaultTenantName {
		query.Set(apiQueryTenant, write.Tenant)
	}

	location := definitions.APIV1PathPrefix + path
	if len(query) > 0 {
		location += "?" + query.Encode()
	}

	ctx.Header(headerLocate, location)
}

// Replace stores new settings for a managed client. It needs the revision the caller read.
func (a *OIDCClientsAPI) Replace(ctx *gin.Context) {
	var request oidcClientRequest
	if !readManagedBody(ctx, &request, false) {
		return
	}

	clientID := ctx.Param(oidcClientParamID)
	if request.ClientID != "" && request.ClientID != clientID {
		a.respondProblem(ctx, managedresource.Invalid(managedresource.FieldError{
			Field: oidcClientParamID, Detail: "names another client than the path",
		}))

		return
	}

	write, ok := a.writeOf(ctx, clientID, true)
	if !ok {
		return
	}

	result, err := a.service.Replace(ctx.Request.Context(), write, request.input())
	a.respondWrite(ctx, write, result, err, newOIDCClientWriteBody)
}

// SetSecret gives a client that signs in with a secret a new one: the one of the body, or a generated one.
func (a *OIDCClientsAPI) SetSecret(ctx *gin.Context) {
	var request oidcClientSecretRequest
	if !readManagedBody(ctx, &request, true) {
		return
	}

	write, ok := a.writeOf(ctx, ctx.Param(oidcClientParamID), false)
	if !ok {
		return
	}

	if write.DryRun {
		badRequest("the secret operation has no dry run").respond(ctx)

		return
	}

	result, err := a.service.SetSecret(ctx.Request.Context(), write, request.ClientSecret)
	a.respondWrite(ctx, write, result, err, newOIDCClientWriteBody)
}

// Delete removes a managed client. It needs the revision the caller read.
func (a *OIDCClientsAPI) Delete(ctx *gin.Context) {
	a.remove(ctx, ctx.Param(oidcClientParamID))
}
