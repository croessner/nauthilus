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
	"github.com/croessner/nauthilus/v4/server/managedlist"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/gin-gonic/gin"
)

const (
	// ListsPath is the path of the collection of managed lists below the management API prefix.
	ListsPath = "/lists"

	// ListsExportPath is the path of the document of the managed lists.
	ListsExportPath = "/lists-export"

	// ListsImportPath is the path that takes a document of managed lists.
	ListsImportPath = "/lists-import"

	listParamName = "name"

	// listWord names one list in the answers and in the problem types of the API.
	listWord = "list"

	// listMaxBodyBytes bounds the body of a write on one list: a list is larger than other managed resources,
	// and the store bounds its record anyway.
	listMaxBodyBytes = managedstore.MaxValueBytes
)

// listKind names managed lists in the answers of the API.
var listKind = managedKind{
	item:           listWord,
	slug:           listWord,
	disabled:       "managed-lists-disabled",
	disabledTitle:  "Managed lists are not enabled",
	disabledDetail: "Managed lists are not enabled; they are global and belong to the default tenant.",
	logNoun:        "Managed list",
}

// ListsAPI serves the managed lists of the management API. Lists are global, so a request that names another
// tenant than the default one, or arrives on a listener pinned to one, is answered as one without the kind.
type ListsAPI struct {
	managedAPI[managedlist.Resource]

	service *managedlist.Service
}

// NewListsAPI returns the API over the service of the dependencies. Without a service, or with managed lists
// off, the routes exist and answer that they are not enabled.
func NewListsAPI(d *deps.Deps) *ListsAPI {
	return &ListsAPI{
		managedAPI: newManagedAPI[managedlist.Resource](d, d.ManagedLists, listKind),
		service:    d.ManagedLists,
	}
}

// Register registers the routes. Reading needs a configuration read scope, every change and the document the
// configuration write scope, as for the other managed resources.
func (a *ListsAPI) Register(router gin.IRouter) {
	group := router.Group(ListsPath)
	read := oidcbearer.RequireAnyScope(definitions.ConfigReadScopes()...)
	write := oidcbearer.RequireAnyScope(definitions.ConfigWriteScopes()...)
	one := "/:" + listParamName

	group.GET("", read, a.guard, a.List)
	group.POST("", write, a.guard, a.Create)
	group.GET(one, read, a.guard, a.Get)
	group.PUT(one, write, a.guard, a.Replace)
	group.DELETE(one, write, a.guard, a.Delete)
	group.GET(one+managedHistorySuffix, read, a.guard, a.History)
	group.POST(one+managedRollbackSuffix, write, a.guard, a.Rollback)

	router.GET(ListsExportPath, write, a.guard, a.Export)
	router.POST(ListsImportPath, write, a.guard, a.Import)
}

// listResponse is a list as the API shows it: its settings with every element.
type listResponse struct {
	CreatedAt *time.Time `json:"created_at,omitempty"`
	Revision  *int64     `json:"revision,omitempty"`
	Source    string     `json:"source"`
	managedlist.Settings
	// DryRun says that the write was checked and not stored.
	DryRun bool `json:"dry_run,omitempty"`
}

// listSummary is a list as a page of lists shows it: without its elements, which can be many, but with their
// number.
type listSummary struct {
	CreatedAt   *time.Time       `json:"created_at,omitempty"`
	Revision    *int64           `json:"revision,omitempty"`
	Name        string           `json:"name"`
	Type        managedlist.Type `json:"type"`
	Description string           `json:"description,omitempty"`
	Elements    int              `json:"element_count"`
}

// listPageResponse is one page of lists. Next continues the list when it is not empty.
type listPageResponse struct {
	Next  string        `json:"next,omitempty"`
	Lists []listSummary `json:"lists"`
}

// listHistoryResponse lists the versions of a list, oldest first.
type listHistoryResponse struct {
	Name     string                                 `json:"name"`
	Versions []managedVersion[managedlist.Settings] `json:"versions"`
}

// newListResponse returns the response form of a list.
func newListResponse(view managedresource.View[managedlist.Resource]) listResponse {
	resource := view.Resource
	response := listResponse{Source: string(view.Owner), Settings: resource.Settings}
	response.CreatedAt, response.Revision = listTimes(view)

	return response
}

// newListSummary returns the form of a list in a page of lists.
func newListSummary(view managedresource.View[managedlist.Resource]) listSummary {
	resource := view.Resource
	summary := listSummary{
		Name: resource.Name, Type: resource.Type, Description: resource.Description, Elements: len(resource.Elements),
	}
	summary.CreatedAt, summary.Revision = listTimes(view)

	return summary
}

// listTimes returns the creation time and the revision of a list as the API shows them: left out while unknown.
func listTimes(view managedresource.View[managedlist.Resource]) (*time.Time, *int64) {
	var (
		created  *time.Time
		revision *int64
	)

	if !view.Resource.CreatedAt.IsZero() {
		created = &view.Resource.CreatedAt
	}

	if view.Revision > 0 {
		revision = &view.Revision
	}

	return created, revision
}

// newListWriteBody returns the body of a write on a list.
func newListWriteBody(result managedresource.Result[managedlist.Resource], dryRun bool) any {
	response := newListResponse(result.View)
	response.DryRun = dryRun

	return response
}

// listSettingsOf returns the settings of a list record.
func listSettingsOf(resource *managedlist.Resource) managedlist.Settings {
	return resource.Settings
}

// List returns one page of the lists.
func (a *ListsAPI) List(ctx *gin.Context) {
	a.list(ctx, func(views []managedresource.View[managedlist.Resource], next string) any {
		response := listPageResponse{Next: next, Lists: make([]listSummary, 0, len(views))}
		for _, view := range views {
			response.Lists = append(response.Lists, newListSummary(view))
		}

		return response
	})
}

// Get returns one list with every element.
func (a *ListsAPI) Get(ctx *gin.Context) {
	a.get(ctx, ctx.Param(listParamName), func(view managedresource.View[managedlist.Resource]) any {
		return newListResponse(view)
	})
}

// Create stores a new list under the name of its body.
func (a *ListsAPI) Create(ctx *gin.Context) {
	var settings managedlist.Settings
	if !a.readListBody(ctx, &settings) {
		return
	}

	write, ok := a.writeOf(ctx, settings.Name, false)
	if !ok {
		return
	}

	result, err := a.service.Create(ctx.Request.Context(), write, managedlist.NewResource(settings))
	if err != nil {
		a.respondProblem(ctx, err)

		return
	}

	respondCreated(ctx, write, ListsPath+"/"+url.PathEscape(settings.Name), url.Values{})
	setRevisionTag(ctx, result.View.Revision)
	ctx.JSON(createdStatus(write), newListWriteBody(result, write.DryRun))
}

// Replace stores new elements for a list. It needs the revision the caller read. A body without a name takes
// the one of the path; one with another name is refused. The type of a list cannot change; a body without a
// type keeps the stored one.
func (a *ListsAPI) Replace(ctx *gin.Context) {
	var settings managedlist.Settings
	if !a.readListBody(ctx, &settings) {
		return
	}

	name := ctx.Param(listParamName)
	if settings.Name == "" {
		settings.Name = name
	}

	if settings.Name != name {
		a.respondProblem(ctx, managedresource.Invalid(managedresource.FieldError{
			Field: managedlist.FieldName, Detail: "names another list than the path",
		}))

		return
	}

	write, ok := a.writeOf(ctx, name, true)
	if !ok {
		return
	}

	result, err := a.service.Replace(ctx.Request.Context(), write, managedlist.NewResource(settings))
	a.respondWrite(ctx, write, result, err, newListWriteBody)
}

// readListBody reads the settings of a create or a replace and refuses settings without elements, so that a
// forgotten field never empties a list. It reports false when it answered the request.
func (a *ListsAPI) readListBody(ctx *gin.Context, settings *managedlist.Settings) bool {
	if !readBoundedManagedBody(ctx, settings, listMaxBodyBytes, false) {
		return false
	}

	if settings.Elements == nil {
		a.respondProblem(ctx, managedresource.Invalid(listElementsRequired(managedlist.FieldElements)))

		return false
	}

	return true
}

// listElementsRequired returns the finding of a list sent without elements or with elements that are null.
func listElementsRequired(field string) managedresource.FieldError {
	return managedresource.FieldError{Field: field, Detail: "is required; an empty list is []"}
}

// Delete removes a list. It needs the revision the caller read.
func (a *ListsAPI) Delete(ctx *gin.Context) {
	a.remove(ctx, ctx.Param(listParamName))
}

// History returns the versions the store keeps of a list.
func (a *ListsAPI) History(ctx *gin.Context) {
	name := ctx.Param(listParamName)

	a.history(ctx, name, func(entries []managedresource.HistoryEntry[managedlist.Resource]) any {
		return listHistoryResponse{Name: name, Versions: newManagedVersions(entries, listSettingsOf)}
	})
}

// Rollback stores the elements of an earlier version of a list as its newest version.
func (a *ListsAPI) Rollback(ctx *gin.Context) {
	a.rollback(ctx, ctx.Param(listParamName), newListWriteBody)
}
