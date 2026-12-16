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
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp/managedsptest"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/gin-gonic/gin"
)

const samlTestPrefix = definitions.APIV1PathPrefix

// samlServiceProvidersFixture is the service provider API over the real service and a store in memory.
type samlServiceProvidersFixture struct {
	router *gin.Engine
	store  *managedresourcetest.Store
}

// newSAMLServiceProvidersFixture builds the protected route shape of the service provider API for a caller with
// the given scopes. The file of its configuration holds the service provider of managedsptest.FileEntityID.
// Without managed service providers the dependencies carry no service.
func newSAMLServiceProvidersFixture(t *testing.T, managed bool, scopes ...string) *samlServiceProvidersFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)

	configured := managedsptest.Config()
	service, store := managedsptest.Start(t, configured, managedresourcetest.NewClock())

	d := newOIDCSessionsTestDeps(nil)
	d.Cfg = configured

	if managed {
		d.ManagedServiceProviders = service
	}

	router := gin.New()
	group := router.Group(definitions.APIV1PathPrefix)
	group.Use(oidcbearer.Middleware(newOIDCSessionsTokenValidator(scopes...), d.Cfg, d.Logger))
	NewSAMLServiceProvidersAPI(d).Register(group)

	return &samlServiceProvidersFixture{router: router, store: store}
}

// samlAnswer is what a request of a test of the service provider API returned.
type samlAnswer struct {
	managedAnswer
	provider samlServiceProviderResponse
	list     samlServiceProviderListResponse
	history  samlServiceProviderHistoryResponse
	report   samlServiceProviderImportResponse
	document samlServiceProviderDocument
}

// revision returns the revision of the service provider in the answer, or -1 when the answer carries none.
func (a samlAnswer) revision() int64 {
	if a.provider.Revision == nil {
		return -1
	}

	return *a.provider.Revision
}

// do sends one request to a path below the management API prefix.
func (f *samlServiceProvidersFixture) do(t *testing.T, method, path string, body any, headers ...string) samlAnswer {
	t.Helper()

	var answer samlAnswer

	answer.managedAnswer = sendManaged(t, f.router, f.store, method, samlTestPrefix+path, body, headers,
		&answer.provider, &answer.list, &answer.history, &answer.report, &answer.document)

	return answer
}

// oneServiceProvider returns the path of one service provider, named by an entity ID, with a further query.
func oneServiceProvider(suffix, entityID, query string) string {
	path := SAMLServiceProviderPath + suffix + "?entity_id=" + url.QueryEscape(entityID)
	if query != "" {
		path += "&" + query
	}

	return path
}

// serviceProviderBody returns the body that creates the service provider of an entity ID.
func serviceProviderBody(entityID, name string) map[string]any {
	return map[string]any{"entity_id": entityID, "name": name, "acs_url": managedsptest.ACSURL}
}

// TestSAMLServiceProvidersAPILifecycle follows one service provider through the API: create, read under
// another spelling of its entity ID, replace, history, rollback, delete, and the entity ID that is not free
// yet.
func TestSAMLServiceProvidersAPILifecycle(t *testing.T) {
	f := newSAMLServiceProvidersFixture(t, true, definitions.ScopeConfigWrite)
	entityID := managedsptest.EntityID

	created := f.do(t, http.MethodPost, SAMLServiceProvidersPath, serviceProviderBody(entityID, "First"))
	tag := created.header.Get(headerETag)

	created.expect(t, "create",
		created.status == http.StatusCreated, created.provider.EntityID == entityID, created.provider.Source == "managed",
		created.header.Get(headerLocate) == samlTestPrefix+oneServiceProvider("", entityID, ""),
		tag == `"`+strconv.FormatInt(created.revision(), 10)+`"`, !strings.Contains(created.body, managedsp.ID(entityID)))

	// A login accepts the host in upper case and a trailing slash; the API names the same service provider.
	spelled := strings.Replace(entityID, "sp.example.test", "SP.example.test", 1) + "/"
	read := f.do(t, http.MethodGet, oneServiceProvider("", spelled, ""), nil)
	read.expect(t, "read", read.status == http.StatusOK, read.header.Get(headerETag) == tag, read.provider.Name == "First")

	other := f.do(t, http.MethodPut, oneServiceProvider("", entityID, ""), serviceProviderBody("https://sp.example.test/other", "Other"),
		headerIfMatch, tag)
	requireProblem(t, other, http.StatusUnprocessableEntity, "invalid-service-provider")

	replaced := f.do(t, http.MethodPut, oneServiceProvider("", entityID, ""), map[string]any{"name": "Second", "acs_url": managedsptest.ACSURL},
		headerIfMatch, tag)
	replaced.expect(t, "replace", replaced.status == http.StatusOK, replaced.provider.Name == "Second",
		replaced.provider.EntityID == entityID, replaced.revision() > created.revision())

	history := f.do(t, http.MethodGet, oneServiceProvider(managedHistorySuffix, entityID, ""), nil)
	history.expect(t, "history", history.status == http.StatusOK, history.history.EntityID == entityID,
		len(history.history.Versions) == 2, history.history.Versions[0].Settings.Name == "First")

	rolled := f.do(t, http.MethodPost, oneServiceProvider(managedRollbackSuffix, entityID, ""),
		map[string]any{"revision": history.history.Versions[0].Revision}, headerIfMatch, replaced.header.Get(headerETag))
	rolled.expect(t, "rollback", rolled.status == http.StatusOK, rolled.provider.Name == "First")

	gone := f.do(t, http.MethodDelete, oneServiceProvider("", entityID, ""), nil, headerIfMatch, anyRevisionTag)
	gone.expect(t, "delete", gone.status == http.StatusOK, gone.gone.Revision > rolled.revision())

	requireProblem(t, f.do(t, http.MethodGet, oneServiceProvider("", entityID, ""), nil), http.StatusNotFound, "service-provider-not-found")
	requireProblem(t, f.do(t, http.MethodPost, SAMLServiceProvidersPath, serviceProviderBody(entityID, "Again")),
		http.StatusConflict, "service-provider-deleted")
}

// TestSAMLServiceProvidersAPIShowsTheFileByEntityIDAlone pins that a service provider of the configuration file
// is listed and read by its entity ID and owner, without its settings, and that its entity ID is not free for a
// managed one.
func TestSAMLServiceProvidersAPIShowsTheFileByEntityIDAlone(t *testing.T) {
	f := newSAMLServiceProvidersFixture(t, true, definitions.ScopeConfigWrite)

	list := f.do(t, http.MethodGet, SAMLServiceProvidersPath, nil)
	list.expect(t, "list", list.status == http.StatusOK, len(list.list.ServiceProviders) == 1,
		list.list.ServiceProviders[0].EntityID == managedsptest.FileEntityID, list.list.ServiceProviders[0].Source == "file",
		!strings.Contains(list.body, "acs_url"), !strings.Contains(list.body, "Portal"))

	read := f.do(t, http.MethodGet, oneServiceProvider("", managedsptest.FileEntityID, ""), nil)
	read.expect(t, "read", read.status == http.StatusOK, read.provider.Source == "file", read.provider.ACSURL == "")

	requireProblem(t, f.do(t, http.MethodPost, SAMLServiceProvidersPath, serviceProviderBody(managedsptest.FileEntityID, "Copy")),
		http.StatusConflict, "service-provider-owned")
}

// TestSAMLServiceProvidersAPIRefusesRequestsWithoutAServiceProvider covers the requests that name none: no
// entity_id in the query, a tenant without managed service providers, and a caller with a read scope alone.
func TestSAMLServiceProvidersAPIRefusesRequestsWithoutAServiceProvider(t *testing.T) {
	f := newSAMLServiceProvidersFixture(t, true, definitions.ScopeConfigWrite)

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		requireProblem(t, f.do(t, method, SAMLServiceProviderPath, nil, headerIfMatch, anyRevisionTag), http.StatusBadRequest, "bad-request")
	}

	off := newSAMLServiceProvidersFixture(t, false, definitions.ScopeConfigWrite)
	requireProblem(t, off.do(t, http.MethodGet, SAMLServiceProvidersPath, nil), http.StatusNotFound, "managed-service-providers-disabled")

	reader := newSAMLServiceProvidersFixture(t, true, definitions.ScopeConfigRead)

	for _, path := range []string{SAMLServiceProvidersExportPath, SAMLServiceProvidersPath} {
		method := http.MethodGet
		if path == SAMLServiceProvidersPath {
			method = http.MethodPost
		}

		if answer := reader.do(t, method, path, serviceProviderBody(managedsptest.EntityID, "Read")); answer.status != http.StatusForbidden {
			t.Fatalf("%s %s with a read scope = %d %s", method, path, answer.status, answer.body)
		}
	}
}

// TestSAMLServiceProvidersAPIRoundTripsADocument exports the managed service providers, imports the document
// again unchanged, and prunes them with an empty list: the report names every service provider by its entity
// ID.
func TestSAMLServiceProvidersAPIRoundTripsADocument(t *testing.T) {
	f := newSAMLServiceProvidersFixture(t, true, definitions.ScopeConfigWrite)
	f.do(t, http.MethodPost, SAMLServiceProvidersPath, serviceProviderBody(managedsptest.EntityID, "Exported"))

	exported := f.do(t, http.MethodGet, SAMLServiceProvidersExportPath, nil)
	listed := exported.document.Identity.SAML.ServiceProviders

	exported.expect(t, "export", exported.status == http.StatusOK, len(listed) == 1,
		len(listed) == 1 && listed[0].EntityID == managedsptest.EntityID, !strings.Contains(exported.body, "Portal"))

	again := f.do(t, http.MethodPost, SAMLServiceProvidersImportPath, exported.body)
	again.expect(t, "import of the export", again.status == http.StatusOK, again.report.Complete,
		again.report.Summary.Unchanged == 1, again.report.ServiceProviders[0].EntityID == managedsptest.EntityID)

	pruned := f.do(t, http.MethodPost, SAMLServiceProvidersImportPath+"?prune=true", `{"identity":{"saml":{"service_providers":[]}}}`)
	pruned.expect(t, "prune", pruned.status == http.StatusOK, pruned.report.Summary.Deleted == 1,
		len(pruned.report.ServiceProviders) == 1, pruned.report.ServiceProviders[0].EntityID == managedsptest.EntityID)

	oversized := `{"identity":{"saml":{"service_providers":[` + strings.Repeat(`{},`, managedresource.MaxImportEntries) + `{}]}}}`
	tooMany := f.do(t, http.MethodPost, SAMLServiceProvidersImportPath, oversized)
	requireProblem(t, tooMany, http.StatusUnprocessableEntity, "invalid-service-provider")
	tooMany.expect(t, "a document above the bound", strings.Contains(tooMany.body, "must list at most"))

	requireProblem(t, f.do(t, http.MethodPost, SAMLServiceProvidersImportPath, `{"identity":{"saml":{}}}`),
		http.StatusUnprocessableEntity, "invalid-service-provider")
	requireProblem(t, f.do(t, http.MethodPost, SAMLServiceProvidersImportPath, `{"identity":{"saml":{"service_providers":[{"entity":"x"}]}}}`),
		http.StatusBadRequest, "bad-request")
}
