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
	"net/url"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/gin-gonic/gin"
)

const (
	// SAMLServiceProvidersPath is the path of the collection of service providers below the management API
	// prefix.
	SAMLServiceProvidersPath = "/identity/saml/service-providers"

	// SAMLServiceProviderPath is the path of one service provider, named by the entity_id query parameter. An
	// entity ID is a URL or a URN, which a path segment would carry only escaped.
	SAMLServiceProviderPath = "/identity/saml/service-provider"

	// SAMLServiceProvidersExportPath is the path of the document of the managed service providers.
	SAMLServiceProvidersExportPath = "/identity/saml/service-providers-export"

	// SAMLServiceProvidersImportPath is the path that takes a document of managed service providers.
	SAMLServiceProvidersImportPath = "/identity/saml/service-providers-import"
)

// samlServiceProviderKind names managed service providers in the answers of the API.
var samlServiceProviderKind = managedKind{
	item:           "service provider",
	slug:           "service-provider",
	disabled:       "managed-service-providers-disabled",
	disabledTitle:  "Managed service providers are not enabled",
	disabledDetail: "Managed SAML service providers are not enabled for this tenant.",
	logNoun:        "Managed SAML service provider",
}

// SAMLServiceProvidersAPI serves the managed SAML service providers of the management API. A service provider is
// named by its entity ID; the service keeps it under the digest of its canonical form.
type SAMLServiceProvidersAPI struct {
	managedAPI[managedsp.Resource]

	service *managedsp.Service
}

// NewSAMLServiceProvidersAPI returns the API over the service of the dependencies. Without a service, or with
// managed service providers off for every tenant, the routes exist and answer that they are not enabled.
func NewSAMLServiceProvidersAPI(d *deps.Deps) *SAMLServiceProvidersAPI {
	return &SAMLServiceProvidersAPI{
		managedAPI: newManagedAPI[managedsp.Resource](d, d.ManagedServiceProviders, samlServiceProviderKind),
		service:    d.ManagedServiceProviders,
	}
}

// Register registers the routes. Reading needs a configuration read scope, every change and the document the
// configuration write scope, as for managed clients.
func (a *SAMLServiceProvidersAPI) Register(router gin.IRouter) {
	read := oidcbearer.RequireAnyScope(definitions.ConfigReadScopes()...)
	write := oidcbearer.RequireAnyScope(definitions.ConfigWriteScopes()...)

	router.GET(SAMLServiceProvidersPath, read, a.guard, a.List)
	router.POST(SAMLServiceProvidersPath, write, a.guard, a.Create)
	router.GET(SAMLServiceProviderPath, read, a.guard, a.Get)
	router.PUT(SAMLServiceProviderPath, write, a.guard, a.Replace)
	router.DELETE(SAMLServiceProviderPath, write, a.guard, a.Delete)
	router.GET(SAMLServiceProviderPath+managedHistorySuffix, read, a.guard, a.History)
	router.POST(SAMLServiceProviderPath+managedRollbackSuffix, write, a.guard, a.Rollback)
	router.GET(SAMLServiceProvidersExportPath, write, a.guard, a.Export)
	router.POST(SAMLServiceProvidersImportPath, write, a.guard, a.Import)
}

// samlServiceProviderResponse is a service provider as the API shows it. A service provider of the
// configuration file carries its entity ID and its owner alone: no endpoint of the management API returns
// configuration content.
type samlServiceProviderResponse struct {
	CreatedAt *time.Time `json:"created_at,omitempty"`
	Revision  *int64     `json:"revision,omitempty"`
	EntityID  string     `json:"entity_id"`
	Source    string     `json:"source"`
	managedsp.Settings
	// DryRun says that the write was checked and not stored.
	DryRun bool `json:"dry_run,omitempty"`
}

// samlServiceProviderListResponse is one page of service providers. Next continues the list when it is not
// empty.
type samlServiceProviderListResponse struct {
	Next             string                        `json:"next,omitempty"`
	ServiceProviders []samlServiceProviderResponse `json:"service_providers"`
}

// samlServiceProviderHistoryResponse lists the versions of a service provider, oldest first.
type samlServiceProviderHistoryResponse struct {
	EntityID string                               `json:"entity_id"`
	Versions []managedVersion[managedsp.Settings] `json:"versions"`
}

// response returns the response form of a service provider of a tenant.
func (a *SAMLServiceProvidersAPI) response(tenant string, view managedresource.View[managedsp.Resource]) samlServiceProviderResponse {
	if view.Owner != managedresource.OwnerManaged {
		return samlServiceProviderResponse{EntityID: a.service.EntityID(tenant, view.ID), Source: string(view.Owner)}
	}

	resource := view.Resource
	response := samlServiceProviderResponse{EntityID: resource.EntityID, Source: string(view.Owner), Settings: resource.Settings}

	if !resource.CreatedAt.IsZero() {
		response.CreatedAt = &resource.CreatedAt
	}

	if view.Revision > 0 {
		response.Revision = &view.Revision
	}

	return response
}

// writeBody returns the body of a write on a service provider of a tenant.
func (a *SAMLServiceProvidersAPI) writeBody(tenant string) func(managedresource.Result[managedsp.Resource], bool) any {
	return func(result managedresource.Result[managedsp.Resource], dryRun bool) any {
		response := a.response(tenant, result.View)
		response.DryRun = dryRun

		return response
	}
}

// entityID reads the entity ID a request names in its query and returns it with the record identifier it
// stands for.
func entityID(ctx *gin.Context) (string, string, bool) {
	named := ctx.Query(managedsp.FieldEntityID)
	if id := managedsp.ID(named); id != "" {
		return named, id, true
	}

	badRequest("entity_id must name a service provider").respond(ctx)

	return "", "", false
}

// List returns one page of the service providers of a tenant.
func (a *SAMLServiceProvidersAPI) List(ctx *gin.Context) {
	tenant := a.tenantOf(ctx)

	a.list(ctx, func(views []managedresource.View[managedsp.Resource], next string) any {
		response := samlServiceProviderListResponse{Next: next, ServiceProviders: make([]samlServiceProviderResponse, 0, len(views))}
		for _, view := range views {
			response.ServiceProviders = append(response.ServiceProviders, a.response(tenant, view))
		}

		return response
	})
}

// Get returns one service provider.
func (a *SAMLServiceProvidersAPI) Get(ctx *gin.Context) {
	if _, id, ok := entityID(ctx); ok {
		tenant := a.tenantOf(ctx)
		a.get(ctx, id, func(view managedresource.View[managedsp.Resource]) any { return a.response(tenant, view) })
	}
}

// Create stores a new managed service provider under the entity ID of its body.
func (a *SAMLServiceProvidersAPI) Create(ctx *gin.Context) {
	var settings managedsp.Settings
	if !readManagedBody(ctx, &settings, false) {
		return
	}

	write, ok := a.writeOf(ctx, managedsp.ID(settings.EntityID), false)
	if !ok {
		return
	}

	result, err := a.service.Create(ctx.Request.Context(), write, managedsp.NewResource(settings))
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	respondCreated(ctx, write, SAMLServiceProviderPath, url.Values{managedsp.FieldEntityID: {settings.EntityID}})
	setRevisionTag(ctx, result.View.Revision)
	ctx.JSON(createdStatus(write), a.writeBody(write.Tenant)(result, write.DryRun))
}

// Replace stores new settings for a managed service provider. It needs the revision the caller read. A body
// without an entity ID takes the one of the query; one with another entity ID is refused.
func (a *SAMLServiceProvidersAPI) Replace(ctx *gin.Context) {
	named, id, ok := entityID(ctx)
	if !ok {
		return
	}

	var settings managedsp.Settings
	if !readManagedBody(ctx, &settings, false) {
		return
	}

	if settings.EntityID == "" {
		settings.EntityID = named
	}

	if managedsp.ID(settings.EntityID) != id {
		a.respondProblem(ctx, managedresource.Invalid(managedresource.FieldError{
			Field: managedsp.FieldEntityID, Detail: "names another service provider than the query",
		}))

		return
	}

	write, ok := a.writeOf(ctx, id, true)
	if !ok {
		return
	}

	result, err := a.service.Replace(ctx.Request.Context(), write, managedsp.NewResource(settings))
	a.respondWrite(ctx, write, result, err, a.writeBody(write.Tenant))
}

// Delete removes a managed service provider. It needs the revision the caller read.
func (a *SAMLServiceProvidersAPI) Delete(ctx *gin.Context) {
	if _, id, ok := entityID(ctx); ok {
		a.remove(ctx, id)
	}
}

// History returns the versions the store keeps of a managed service provider.
func (a *SAMLServiceProvidersAPI) History(ctx *gin.Context) {
	named, id, ok := entityID(ctx)
	if !ok {
		return
	}

	a.history(ctx, id, func(entries []managedresource.HistoryEntry[managedsp.Resource]) any {
		return samlServiceProviderHistoryResponse{EntityID: named, Versions: newManagedVersions(entries, settingsOf)}
	})
}

// settingsOf returns the settings of a service provider record.
func settingsOf(resource *managedsp.Resource) managedsp.Settings {
	return resource.Settings
}

// Rollback stores the settings of an earlier version of a managed service provider as its newest version.
func (a *SAMLServiceProvidersAPI) Rollback(ctx *gin.Context) {
	if _, id, ok := entityID(ctx); ok {
		a.rollback(ctx, id, a.writeBody(a.tenantOf(ctx)))
	}
}
