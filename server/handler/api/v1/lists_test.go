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
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/managedlist/managedlisttest"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/gin-gonic/gin"
)

// listsFixture is the list API over the real service and a store in memory.
type listsFixture struct {
	router *gin.Engine
	store  *managedresourcetest.Store
}

// newListsFixture builds the protected route shape of the list API for a caller with the given scopes. Without
// managed lists the dependencies carry no service.
func newListsFixture(t *testing.T, managed bool, scopes ...string) *listsFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)

	configured := managedlisttest.Config(20000)
	service, store := managedlisttest.Start(t, configured)

	d := newOIDCSessionsTestDeps(nil)
	d.Cfg = configured

	if managed {
		d.ManagedLists = service
	}

	router := gin.New()
	group := router.Group(definitions.APIV1PathPrefix)
	group.Use(oidcbearer.Middleware(newOIDCSessionsTokenValidator(scopes...), d.Cfg, d.Logger))
	NewListsAPI(d).Register(group)

	return &listsFixture{router: router, store: store}
}

// listAnswer is what a request of a test of the list API returned.
type listAnswer struct {
	managedAnswer
	list     listResponse
	page     listPageResponse
	history  listHistoryResponse
	report   listImportResponse
	document listDocument
}

// revision returns the revision of the list in the answer, or -1 when the answer carries none.
func (a listAnswer) revision() int64 {
	if a.list.Revision == nil {
		return -1
	}

	return *a.list.Revision
}

// do sends one request to a path below the management API prefix.
func (f *listsFixture) do(t *testing.T, method, path string, body any, headers ...string) listAnswer {
	t.Helper()

	var answer listAnswer

	answer.managedAnswer = sendManaged(t, f.router, f.store, method, definitions.APIV1PathPrefix+path, body, headers,
		&answer.list, &answer.page, &answer.history, &answer.report, &answer.document)

	return answer
}

// listBody returns the body that creates a list.
func listBody(name, kind string, elements ...string) map[string]any {
	return map[string]any{"name": name, "type": kind, "elements": append([]string{}, elements...)}
}

// TestListsAPILifecycle follows one list through the API: create with elements in another spelling, read,
// a replace of another type, replace, history, rollback, delete, and the name that is not free yet.
func TestListsAPILifecycle(t *testing.T) {
	f := newListsFixture(t, true, definitions.ScopeConfigWrite)
	one := ListsPath + "/relay"

	created := f.do(t, http.MethodPost, ListsPath, listBody("relay", "domains", "Example.COM."))
	tag := created.header.Get(headerETag)

	created.expect(t, "create", created.status == http.StatusCreated, created.list.Source == "managed",
		created.list.Elements[0] == "example.com", created.header.Get(headerLocate) == definitions.APIV1PathPrefix+one,
		tag == `"`+strconv.FormatInt(created.revision(), 10)+`"`)

	read := f.do(t, http.MethodGet, one, nil)
	read.expect(t, "read", read.status == http.StatusOK, read.header.Get(headerETag) == tag, len(read.list.Elements) == 1)

	requireProblem(t, f.do(t, http.MethodPut, one, listBody("relay", "strings", "x"), headerIfMatch, tag),
		http.StatusUnprocessableEntity, "invalid-list")
	requireProblem(t, f.do(t, http.MethodPut, one, listBody("other", "domains"), headerIfMatch, tag),
		http.StatusUnprocessableEntity, "invalid-list")

	// A replace without a type keeps the stored one.
	replaced := f.do(t, http.MethodPut, one, map[string]any{"elements": []string{"example.org"}}, headerIfMatch, tag)
	replaced.expect(t, "replace", replaced.status == http.StatusOK, replaced.list.Name == "relay", replaced.list.Type == "domains",
		replaced.list.Elements[0] == "example.org", replaced.revision() > created.revision())

	history := f.do(t, http.MethodGet, one+managedHistorySuffix, nil)
	history.expect(t, "history", history.status == http.StatusOK, history.history.Name == "relay",
		len(history.history.Versions) == 2, history.history.Versions[0].Settings.Elements[0] == "example.com")

	rolled := f.do(t, http.MethodPost, one+managedRollbackSuffix,
		map[string]any{"revision": history.history.Versions[0].Revision}, headerIfMatch, replaced.header.Get(headerETag))
	rolled.expect(t, "rollback", rolled.status == http.StatusOK, rolled.list.Elements[0] == "example.com")

	gone := f.do(t, http.MethodDelete, one, nil, headerIfMatch, anyRevisionTag)
	gone.expect(t, "delete", gone.status == http.StatusOK, gone.gone.Revision > rolled.revision())

	requireProblem(t, f.do(t, http.MethodGet, one, nil), http.StatusNotFound, "list-not-found")
	requireProblem(t, f.do(t, http.MethodPost, ListsPath, listBody("relay", "domains")), http.StatusConflict, "list-deleted")
}

// TestListsAPIPagesListsWithoutTheirElements pins that a page of lists carries the number of the elements of
// each list and not the elements, and that a list larger than the body bound of other managed resources is
// taken.
func TestListsAPIPagesListsWithoutTheirElements(t *testing.T) {
	f := newListsFixture(t, true, definitions.ScopeConfigWrite)

	elements := make([]string, 15000)
	for index := range elements {
		elements[index] = fmt.Sprintf("element_%05d", index)
	}

	large := f.do(t, http.MethodPost, ListsPath, listBody("large", "strings", elements...))
	large.expect(t, "a list above 128 KiB", large.status == http.StatusCreated, len(large.list.Elements) == len(elements))

	page := f.do(t, http.MethodGet, ListsPath, nil)
	page.expect(t, "page", page.status == http.StatusOK, len(page.page.Lists) == 1, page.page.Lists[0].Elements == len(elements),
		!strings.Contains(page.body, "element_00000"))

	refused := f.do(t, http.MethodPost, ListsPath, listBody("broken", "networks", "192.0.2.0/24", "not a network"))
	requireProblem(t, refused, http.StatusUnprocessableEntity, "invalid-list")
	refused.expect(t, "a refused element is named by its place", strings.Contains(refused.body, "elements[1]"),
		!strings.Contains(refused.body, "not a network"))
}

// TestListsAPIServesTheDefaultTenantAlone covers the requests that reach no list: another tenant, an instance
// without lists, and a caller with a read scope alone.
func TestListsAPIServesTheDefaultTenantAlone(t *testing.T) {
	f := newListsFixture(t, true, definitions.ScopeConfigWrite)
	requireProblem(t, f.do(t, http.MethodGet, ListsPath+"?tenant=other", nil), http.StatusNotFound, "managed-lists-disabled")

	off := newListsFixture(t, false, definitions.ScopeConfigWrite)
	requireProblem(t, off.do(t, http.MethodGet, ListsPath, nil), http.StatusNotFound, "managed-lists-disabled")

	reader := newListsFixture(t, true, definitions.ScopeConfigRead)

	for _, request := range []struct{ method, path string }{
		{http.MethodGet, ListsExportPath}, {http.MethodPost, ListsPath}, {http.MethodPost, ListsImportPath},
	} {
		if answer := reader.do(t, request.method, request.path, listBody("vip", "strings")); answer.status != http.StatusForbidden {
			t.Fatalf("%s %s with a read scope = %d %s", request.method, request.path, answer.status, answer.body)
		}
	}
}

// TestListsAPIRoundTripsADocument exports the lists, imports the document again unchanged, refuses a document
// that changes the type of a list, and prunes the lists with an empty list.
func TestListsAPIRoundTripsADocument(t *testing.T) {
	f := newListsFixture(t, true, definitions.ScopeConfigWrite)
	f.do(t, http.MethodPost, ListsPath, listBody("vip", "strings", "alice"))

	exported := f.do(t, http.MethodGet, ListsExportPath, nil)
	exported.expect(t, "export", exported.status == http.StatusOK, len(exported.document.Lists) == 1,
		len(exported.document.Lists) == 1 && exported.document.Lists[0].Elements[0] == "alice")

	again := f.do(t, http.MethodPost, ListsImportPath, exported.body)
	again.expect(t, "import of the export", again.status == http.StatusOK, again.report.Complete,
		again.report.Summary.Unchanged == 1, again.report.Lists[0].Name == "vip")

	retyped := f.do(t, http.MethodPost, ListsImportPath, `{"lists":[{"name":"vip","type":"networks","elements":[]}]}`)
	requireProblem(t, retyped, http.StatusUnprocessableEntity, "invalid-list")
	retyped.expect(t, "a document of another type", strings.Contains(retyped.body, "lists[0].type"))

	pruned := f.do(t, http.MethodPost, ListsImportPath+"?prune=true", `{"lists":[]}`)
	pruned.expect(t, "prune", pruned.status == http.StatusOK, pruned.report.Summary.Deleted == 1,
		len(pruned.report.Lists) == 1, pruned.report.Lists[0].Name == "vip")

	requireProblem(t, f.do(t, http.MethodPost, ListsImportPath, `{}`), http.StatusUnprocessableEntity, "invalid-list")
	requireProblem(t, f.do(t, http.MethodPost, ListsImportPath, `{"lists":[{"nme":"x"}]}`), http.StatusBadRequest, "bad-request")
}

// TestListsAPIRefusesAWriteWithoutElements proves that a create, a replace or an imported list without elements,
// or with elements that are null, is refused instead of read as an empty list: an empty list is sent as [].
func TestListsAPIRefusesAWriteWithoutElements(t *testing.T) {
	f := newListsFixture(t, true, definitions.ScopeConfigWrite)
	created := f.do(t, http.MethodPost, ListsPath, listBody("vip", "strings", "alice"))
	tag := created.header.Get(headerETag)

	for name, write := range map[string]func() listAnswer{
		"create without elements": func() listAnswer {
			return f.do(t, http.MethodPost, ListsPath, `{"name":"other","type":"strings"}`)
		},
		"replace without elements": func() listAnswer {
			return f.do(t, http.MethodPut, ListsPath+"/vip", `{"description":"renamed"}`, headerIfMatch, tag)
		},
		"replace with null elements": func() listAnswer {
			return f.do(t, http.MethodPut, ListsPath+"/vip", `{"elements":null}`, headerIfMatch, tag)
		},
		"import without elements": func() listAnswer {
			return f.do(t, http.MethodPost, ListsImportPath, `{"lists":[{"name":"vip","type":"strings"}]}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			refused := write()
			requireProblem(t, refused, http.StatusUnprocessableEntity, "invalid-list")
			refused.expect(t, "the refusal names the field", strings.Contains(refused.body, "elements"))
		})
	}

	kept := f.do(t, http.MethodGet, ListsPath+"/vip", nil)
	kept.expect(t, "the list keeps its elements", len(kept.list.Elements) == 1)

	emptied := f.do(t, http.MethodPut, ListsPath+"/vip", `{"elements":[]}`, headerIfMatch, tag)
	emptied.expect(t, "an explicit empty list", emptied.status == http.StatusOK, len(emptied.list.Elements) == 0)
}
