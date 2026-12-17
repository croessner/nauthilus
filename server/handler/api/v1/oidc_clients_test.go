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
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"
	"github.com/gin-gonic/gin"
)

const oidcClientsTestPath = definitions.APIV1PathPrefix + OIDCClientsPath

// oidcClientsFixture is the client API over the real service and a store in memory.
type oidcClientsFixture struct {
	router  *gin.Engine
	service *managedclient.Service
	store   *managedclienttest.Store
	clock   *managedclienttest.Clock
}

// newOIDCClientsFixture builds the protected route shape of the client API for a caller with the given scopes.
// The file of its configuration holds the client "portal".
func newOIDCClientsFixture(t *testing.T, scopes ...string) *oidcClientsFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)

	configured := &config.FileSettings{
		Server: &config.ServerSection{},
		IDP:    managedclienttest.Identity(config.OIDCClient{ClientID: "portal", Name: "Portal"}),
	}
	clock := managedclienttest.NewClock()
	service, store := managedclienttest.Start(t, configured, clock)

	d := newOIDCSessionsTestDeps(nil)
	d.Cfg = configured
	d.ManagedClients = service

	router := gin.New()
	group := router.Group(definitions.APIV1PathPrefix)
	group.Use(oidcbearer.Middleware(newOIDCSessionsTokenValidator(scopes...), d.Cfg, d.Logger))
	NewOIDCClientsAPI(d).Register(group)

	return &oidcClientsFixture{router: router, service: service, store: store, clock: clock}
}

// managedAnswer is what a request of a test of a managed resource API returned, whatever the kind.
type managedAnswer struct {
	header http.Header
	gone   managedDeletedResponse
	fault  problemDetails
	body   string
	status int
}

// expect fails the test when one of the statements about the answer does not hold.
func (a managedAnswer) expect(t *testing.T, what string, holds ...bool) {
	t.Helper()

	if slices.Contains(holds, false) {
		t.Fatalf("%s = %d %s, headers %v, statements %v", what, a.status, a.body, a.header, holds)
	}
}

// answered returns the answer itself, the part every kind of answer shares.
func (a managedAnswer) answered() managedAnswer {
	return a
}

// sendManaged sends one request to a managed resource API, waits until the copy of the store shows what it
// wrote, and decodes the body into every target that takes it.
func sendManaged(t *testing.T, router *gin.Engine, store *managedresourcetest.Store, method, target string, body any, headers []string, into ...any) managedAnswer {
	t.Helper()

	var payload bytes.Buffer

	switch typed := body.(type) {
	case nil:
	case string:
		payload.WriteString(typed)
	default:
		if err := json.NewEncoder(&payload).Encode(typed); err != nil {
			t.Fatal(err)
		}
	}

	request := httptest.NewRequest(method, target, &payload)
	request.Header.Set("Authorization", "Bearer token")

	for index := 0; index+1 < len(headers); index += 2 {
		request.Header.Set(headers[index], headers[index+1])
	}

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	store.Await(t)

	answer := managedAnswer{header: recorder.Header(), body: recorder.Body.String(), status: recorder.Code}

	for _, decoded := range append(into, &answer.gone, &answer.fault) {
		_ = json.Unmarshal(recorder.Body.Bytes(), decoded)
	}

	return answer
}

// oidcClientsAnswer is what a request of a test of the client API returned.
type oidcClientsAnswer struct {
	managedAnswer
	client   oidcClientResponse
	list     oidcClientListResponse
	report   oidcClientImportResponse
	document oidcClientDocument
}

// revision returns the revision of the client in the answer, or -1 when the answer carries none.
func (a oidcClientsAnswer) revision() int64 {
	if a.client.Revision == nil {
		return -1
	}

	return *a.client.Revision
}

// hasSecret reports whether the answer says that the client holds a secret.
func (a oidcClientsAnswer) hasSecret() bool {
	return a.client.HasSecret != nil && *a.client.HasSecret
}

// freeAt returns the time the problem of the answer frees an identifier at, or the zero time without one.
func (a oidcClientsAnswer) freeAt() time.Time {
	if a.fault.FreeAt == nil {
		return time.Time{}
	}

	return *a.fault.FreeAt
}

// do sends one request and waits until the copy of the store shows what it wrote.
func (f *oidcClientsFixture) do(t *testing.T, method, path string, body any, headers ...string) oidcClientsAnswer {
	t.Helper()

	var answer oidcClientsAnswer

	answer.managedAnswer = sendManaged(t, f.router, f.store, method, oidcClientsTestPath+path, body, headers,
		&answer.client, &answer.list, &answer.report, &answer.document)

	return answer
}

// confidentialBody returns the body that creates a confidential client.
func confidentialBody(clientID string) map[string]any {
	return map[string]any{
		"client_id":     clientID,
		"name":          "Example application",
		"redirect_uris": []string{managedclienttest.RedirectURI},
		"scopes":        []string{definitions.ScopeOpenID, "profile"},
		"grant_types":   []string{"authorization_code", "refresh_token"},
	}
}

// requireProblem checks the status, the media type and the type of a problem answer.
func requireProblem(t *testing.T, of interface{ answered() managedAnswer }, status int, name string) {
	t.Helper()

	answer := of.answered()

	if answer.status != status || answer.fault.Type != problemTypePrefix+name || answer.fault.Status != status ||
		answer.header.Get("Content-Type") != problemContentType {
		t.Fatalf("answer = %d %s (%s), want %d %s as a problem", answer.status, answer.body, answer.header.Get("Content-Type"), status, name)
	}
}

// TestOIDCClientsAPILifecycle follows one client through the API: create with a generated secret, read with
// its ETag, replace at that revision, rotate the secret, delete, and the identifier that is not free yet.
func TestOIDCClientsAPILifecycle(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	created := f.do(t, http.MethodPost, "", confidentialBody("app-one"))
	tag := created.header.Get(headerETag)

	created.expect(t, "create",
		created.status == http.StatusCreated, len(created.client.ClientSecret) == 64, created.client.Source == "managed",
		created.header.Get(headerLocate) == oidcClientsTestPath+"/app-one", created.header.Get("Cache-Control") == "no-store",
		!strings.Contains(created.body, "digest"), tag == `"`+strconv.FormatInt(created.revision(), 10)+`"`)

	read := f.do(t, http.MethodGet, "/app-one?min_revision="+strconv.FormatInt(created.revision(), 10), nil)
	read.expect(t, "read",
		read.status == http.StatusOK, read.header.Get(headerETag) == tag, read.client.ClientSecret == "", read.hasSecret(),
		read.client.Name == "Example application")

	// A caller sends back what it read, with one setting changed.
	var roundTrip map[string]any

	if err := json.Unmarshal([]byte(read.body), &roundTrip); err != nil {
		t.Fatal(err)
	}

	roundTrip["name"] = "Renamed"

	requireProblem(t, f.do(t, http.MethodPut, "/app-one", roundTrip), http.StatusPreconditionRequired, "revision-required")
	requireProblem(t, f.do(t, http.MethodPut, "/app-one", roundTrip, headerIfMatch, `"1"`), http.StatusPreconditionFailed, "revision-mismatch")

	replaced := f.do(t, http.MethodPut, "/app-one", roundTrip, headerIfMatch, tag)
	replaced.expect(t, "replace",
		replaced.status == http.StatusOK, replaced.client.Name == "Renamed", replaced.client.ClientSecret == "",
		replaced.header.Get(headerETag) != tag)

	rotated := f.do(t, http.MethodPost, "/app-one/secret", nil)
	rotated.expect(t, "rotate",
		rotated.status == http.StatusOK, len(rotated.client.ClientSecret) == 64,
		rotated.client.ClientSecret != created.client.ClientSecret)

	supplied := f.do(t, http.MethodPost, "/app-one/secret", map[string]string{"client_secret": strings.Repeat("k", 32)})
	supplied.expect(t, "set secret", supplied.status == http.StatusOK, supplied.client.ClientSecret == "")

	requireProblem(t, f.do(t, http.MethodDelete, "/app-one", nil), http.StatusPreconditionRequired, "revision-required")

	dry := f.do(t, http.MethodDelete, "/app-one?dry_run=true", nil, headerIfMatch, anyRevisionTag)
	dry.expect(t, "dry delete", dry.status == http.StatusOK, dry.gone.DryRun, dry.gone.Revision == 0)

	deleted := f.do(t, http.MethodDelete, "/app-one", nil, headerIfMatch, supplied.header.Get(headerETag))
	deleted.expect(t, "delete", deleted.status == http.StatusOK, deleted.gone.Revision > created.revision())

	requireProblem(t, f.do(t, http.MethodGet, "/app-one", nil), http.StatusNotFound, "client-not-found")

	again := f.do(t, http.MethodPost, "", confidentialBody("app-one"))
	requireProblem(t, again, http.StatusConflict, "client-deleted")
	again.expect(t, "create under a deleted identifier",
		again.freeAt().Equal(f.clock.Now().Add(15*time.Minute)), again.header.Get(headerRetryAfter) != "")
}

// resourceServerBody returns the body of a managed resource server that owns resource indicators.
func resourceServerBody(clientID string, resources ...string) map[string]any {
	return map[string]any{
		"client_id":           clientID,
		"name":                "Example API",
		"scopes":              []string{definitions.ScopeAuthenticate},
		"grant_types":         []string{"client_credentials"},
		"token_introspection": map[string]any{"resources": resources, "managed_clients": true},
	}
}

// TestOIDCClientsAPIRefusesAClaimedResource pins the problem of a resource indicator another managed client owns:
// a conflict that names the place of the indicator and never its value.
func TestOIDCClientsAPIRefusesAClaimedResource(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite, definitions.ScopeAuthenticate)
	resource := "https://api.example.test/" + refusalMarker

	first := f.do(t, http.MethodPost, "", resourceServerBody("mail-api", resource))
	first.expect(t, "create of the owner", first.status == http.StatusCreated)

	second := f.do(t, http.MethodPost, "", resourceServerBody("other-api", resource))
	requireProblem(t, second, http.StatusConflict, "client-claimed")
	expectRefusalField(t, second, "token_introspection.resources[0]")
	second.expect(t, "a problem without the indicator", !strings.Contains(second.body, refusalMarker))
}

// refusalMarker stands for a value of a request, which no problem may repeat.
const refusalMarker = "MARKER-51d0"

// oidcClientRefusal is one request the API refuses and the problem it answers with.
type oidcClientRefusal struct {
	body    any
	name    string
	method  string
	path    string
	problem string
	// field is the one field the problem names, when the refusal is about one.
	field string
	// detail is the detail of the problem, when the refusal pins it.
	detail  string
	headers []string
	status  int
}

// oidcClientRefusals lists the refusals of an API that holds the file client "portal" and the managed client
// "app-one".
func oidcClientRefusals() []oidcClientRefusal {
	anyRevision := []string{headerIfMatch, "*"}

	return []oidcClientRefusal{
		{name: "identifier of a file client", method: http.MethodPost, body: confidentialBody("portal"), status: http.StatusConflict, problem: "client-owned"},
		{name: "existing client", method: http.MethodPost, body: confidentialBody("app-one"), status: http.StatusConflict, problem: "client-exists"},
		{name: "replace of a file client", method: http.MethodPut, path: "/portal", body: confidentialBody("portal"), headers: anyRevision, status: http.StatusConflict, problem: "client-owned"},
		{name: "delete of a file client", method: http.MethodDelete, path: "/portal", headers: anyRevision, status: http.StatusConflict, problem: "client-owned"},
		{name: "replace under another identifier", method: http.MethodPut, path: "/app-one", body: confidentialBody("app-two"), headers: anyRevision, status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "replace of a missing client", method: http.MethodPut, path: "/missing", body: confidentialBody(""), headers: anyRevision, status: http.StatusNotFound, problem: "client-not-found"},
		{name: "secret of a missing client", method: http.MethodPost, path: "/missing/secret", status: http.StatusNotFound, problem: "client-not-found"},
		{name: "body that is no object", method: http.MethodPost, body: `["` + refusalMarker + `"]`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "wrong type", method: http.MethodPost, body: `{"client_id":"x","scopes":"` + refusalMarker + `"}`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "field that is named twice", method: http.MethodPost, body: `{"client_id":"app-two","client_id":"app-three"}`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "field that is named twice in two spellings", method: http.MethodPost, body: `{"client_id":"app-two","Client_ID":"app-three"}`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "body that is no object", method: http.MethodPost, body: `null`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "space after the object that is none of JSON", method: http.MethodPost, body: "{\"client_id\":\"x\"}\f", status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "element of a list with the wrong type", method: http.MethodPost, body: `{"client_id":"x","redirect_uris":["https://app.example.test/cb",5]}`, status: http.StatusBadRequest, problem: problemBadRequest, detail: "redirect_uris[1] has the wrong type"},
		{name: "list in another spelling with an element of the wrong type", method: http.MethodPost, body: `{"client_id":"x","Redirect_URIs":[5]}`, status: http.StatusBadRequest, problem: problemBadRequest, detail: "Redirect_URIs[0] has the wrong type"},
		{name: "data after the object", method: http.MethodPost, body: `{"client_id":"x"}}`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "two objects", method: http.MethodPost, body: `{"client_id":"x"}{"client_id":"y"}`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "weak tag", method: http.MethodDelete, path: "/app-one", headers: []string{headerIfMatch, `W/"3"`}, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "tag that is no revision", method: http.MethodDelete, path: "/app-one", headers: []string{headerIfMatch, `"abc"`}, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "tag with a sign", method: http.MethodDelete, path: "/app-one", headers: []string{headerIfMatch, `"+5"`}, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "tag in two pairs of quotes", method: http.MethodDelete, path: "/app-one", headers: []string{headerIfMatch, `""5""`}, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "unknown field that is no field name", method: http.MethodPost, body: `{"` + refusalMarker + `":1}`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "unknown field as long as a secret", method: http.MethodPost, body: `{"` + strings.Repeat("k", 32) + refusalMarker + `":1}`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "dry run that is no switch", method: http.MethodPost, path: "?dry_run=perhaps", body: confidentialBody("app-two"), status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "dry run of a secret", method: http.MethodPost, path: "/app-one/secret?dry_run=true", status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "unknown owner filter", method: http.MethodGet, path: "?source=dynamic", status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "limit out of range", method: http.MethodGet, path: "?limit=501", status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "unknown tenant", method: http.MethodGet, path: "?tenant=elsewhere", status: http.StatusNotFound, problem: "managed-clients-disabled"},
		{name: "history of a missing client", method: http.MethodGet, path: "/missing/history", status: http.StatusNotFound, problem: "client-not-found"},
		{name: "history of a file client", method: http.MethodGet, path: "/portal/history", status: http.StatusConflict, problem: "client-owned"},
		{name: "rollback without If-Match", method: http.MethodPost, path: "/app-one/rollback", body: `{"revision":1}`, status: http.StatusPreconditionRequired, problem: "revision-required"},
		{name: "rollback of a file client", method: http.MethodPost, path: "/portal/rollback", body: `{"revision":1}`, headers: anyRevision, status: http.StatusConflict, problem: "client-owned"},
		{name: "rollback of a missing client", method: http.MethodPost, path: "/missing/rollback", body: `{"revision":1}`, headers: anyRevision, status: http.StatusNotFound, problem: "client-not-found"},
		{name: "rollback without a revision", method: http.MethodPost, path: "/app-one/rollback", body: `{}`, headers: anyRevision, status: http.StatusUnprocessableEntity, problem: "invalid-client", field: "revision"},
		{name: "rollback to revision zero", method: http.MethodPost, path: "/app-one/rollback", body: `{"revision":0}`, headers: anyRevision, status: http.StatusUnprocessableEntity, problem: "invalid-client", field: "revision"},
		{name: "rollback of a missing client to a negative revision", method: http.MethodPost, path: "/missing/rollback", body: `{"revision":-1}`, headers: anyRevision, status: http.StatusUnprocessableEntity, problem: "invalid-client", field: "revision"},
		{name: "rollback to revision zero without If-Match", method: http.MethodPost, path: "/app-one/rollback", body: `{"revision":0}`, status: http.StatusUnprocessableEntity, problem: "invalid-client", field: "revision"},
		{name: "rollback to a revision the history does not keep", method: http.MethodPost, path: "/app-one/rollback", body: `{"revision":999999}`, headers: anyRevision, status: http.StatusUnprocessableEntity, problem: "invalid-client", field: "revision"},
		{name: "rollback to a revision of the wrong type", method: http.MethodPost, path: "/app-one/rollback", body: `{"revision":"` + refusalMarker + `"}`, headers: anyRevision, status: http.StatusBadRequest, problem: problemBadRequest, detail: "revision has the wrong type"},
		{name: "rollback without a body", method: http.MethodPost, path: "/app-one/rollback", headers: anyRevision, status: http.StatusBadRequest, problem: problemBadRequest},
	}
}

// expectRefusalField checks that a problem names exactly the field of a refusal, when the refusal names one.
func expectRefusalField(t *testing.T, answer oidcClientsAnswer, field string) {
	t.Helper()

	if field != "" && (len(answer.fault.Errors) != 1 || answer.fault.Errors[0].Field != field) {
		t.Fatalf("the problem names %+v, want the field %q", answer.fault.Errors, field)
	}
}

// TestOIDCClientsAPIRefusals covers what the API refuses and how it says so.
func TestOIDCClientsAPIRefusals(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	created := f.do(t, http.MethodPost, "", confidentialBody("app-one"))
	created.expect(t, "create", created.status == http.StatusCreated)

	for _, test := range oidcClientRefusals() {
		t.Run(test.name, func(t *testing.T) {
			answer := f.do(t, test.method, test.path, test.body, test.headers...)
			requireProblem(t, answer, test.status, test.problem)
			answer.expect(t, "a problem that repeats no value of the request", !strings.Contains(answer.body, refusalMarker))
			answer.expect(t, "the detail "+test.detail+", got "+answer.fault.Detail, test.detail == "" || answer.fault.Detail == test.detail)
			expectRefusalField(t, answer, test.field)
		})
	}

	dry := f.do(t, http.MethodPost, "?dry_run=true", confidentialBody("app-two"))
	dry.expect(t, "dry create",
		dry.status == http.StatusOK, dry.client.DryRun, dry.client.ClientSecret == "", dry.header.Get(headerLocate) == "")

	requireProblem(t, f.do(t, http.MethodGet, "/app-two", nil), http.StatusNotFound, "client-not-found")
}

// TestOIDCClientsAPINamesFieldsAndNoValues covers the problems of a client that breaks a rule: every field is
// named, and neither a redirect URI, a secret nor the value of an unknown field comes back.
func TestOIDCClientsAPINamesFieldsAndNoValues(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	outside := confidentialBody("app-two")
	outside["redirect_uris"] = []string{"https://" + refusalMarker + ".example.test/cb"}
	outside["grant_types"] = []string{"authorization_code", "password"}

	invalid := f.do(t, http.MethodPost, "", outside)
	requireProblem(t, invalid, http.StatusUnprocessableEntity, "invalid-client")

	fields := make([]string, 0, len(invalid.fault.Errors))
	for _, finding := range invalid.fault.Errors {
		fields = append(fields, finding.Field)
	}

	invalid.expect(t, "a problem with both fields and no value",
		slices.Equal(fields, []string{"redirect_uris[0]", "grant_types[1]"}), !strings.Contains(invalid.body, refusalMarker))

	short := confidentialBody("app-two")
	short["client_secret"] = refusalMarker

	refused := f.do(t, http.MethodPost, "", short)
	refused.expect(t, "short secret", refused.status == http.StatusUnprocessableEntity, !strings.Contains(refused.body, refusalMarker))

	typo := confidentialBody("app-two")
	typo["redirect_uri"] = refusalMarker

	unknown := f.do(t, http.MethodPost, "", typo)
	unknown.expect(t, "unknown field",
		unknown.status == http.StatusBadRequest, strings.Contains(unknown.fault.Detail, `unknown field "redirect_uri"`),
		!strings.Contains(unknown.body, refusalMarker))
}

// TestOIDCClientsAPIKeyBasedClient follows a private_key_jwt client through the API: it is created with its
// public key and without a secret, a read returns the key, the secret operation refuses the client, and a key
// that is none is refused for its field without being repeated.
func TestOIDCClientsAPIKeyBasedClient(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	publicKey := testpki.PublicKeyPEM(&key.PublicKey)
	body := confidentialBody("app-key")
	body["token_endpoint_auth_method"] = config.AuthorityPrivateKeyJWTAuth
	body["client_public_key"] = publicKey

	created := f.do(t, http.MethodPost, "", body)
	created.expect(t, "create",
		created.status == http.StatusCreated, created.client.ClientSecret == "", !created.hasSecret(),
		created.client.ClientPublicKey == publicKey, created.client.RequirePKCE != nil && *created.client.RequirePKCE)

	read := f.do(t, http.MethodGet, "/app-key", nil)
	read.expect(t, "read",
		read.status == http.StatusOK, read.client.ClientPublicKey == publicKey,
		read.client.TokenEndpointAuthMethod == config.AuthorityPrivateKeyJWTAuth)

	requireProblem(t, f.do(t, http.MethodPost, "/app-key/secret", nil), http.StatusUnprocessableEntity, "invalid-client")

	body["client_id"] = "app-bad"
	body["client_public_key"] = refusalMarker

	bad := f.do(t, http.MethodPost, "", body)
	requireProblem(t, bad, http.StatusUnprocessableEntity, "invalid-client")
	bad.expect(t, "a problem that names the key field and no value",
		len(bad.fault.Errors) == 1 && bad.fault.Errors[0].Field == "client_public_key",
		!strings.Contains(bad.body, refusalMarker))
}

// TestOIDCClientsAPIListsBothOwners pins the list: file clients by identifier and owner alone, managed clients
// with their settings, in pages.
func TestOIDCClientsAPIListsBothOwners(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	for _, clientID := range []string{"zeta", "alpha"} {
		created := f.do(t, http.MethodPost, "", confidentialBody(clientID))
		created.expect(t, "create", created.status == http.StatusCreated)
	}

	first := f.do(t, http.MethodGet, "?limit=2", nil)
	first.expect(t, "first page", first.status == http.StatusOK, len(first.list.Clients) == 2, first.list.Next == "portal")

	portal := first.list.Clients[1]
	first.expect(t, "a file client with its identifier and owner alone",
		portal.ClientID == "portal", portal.Source == "file", portal.Name == "", portal.HasSecret == nil, portal.Revision == nil)

	second := f.do(t, http.MethodGet, "?limit=2&after="+first.list.Next, nil)
	second.expect(t, "second page", len(second.list.Clients) == 1, second.list.Next == "")
	second.expect(t, "last client", second.list.Clients[0].ClientID == "zeta")

	managed := f.do(t, http.MethodGet, "?source=managed", nil)
	managed.expect(t, "managed clients", len(managed.list.Clients) == 2)
	managed.expect(t, "settings of a managed client", managed.list.Clients[0].Name == "Example application")

	single := f.do(t, http.MethodGet, "/portal", nil)
	single.expect(t, "file client",
		single.status == http.StatusOK, single.client.Source == "file", single.header.Get(headerETag) == "",
		!strings.Contains(single.body, "Portal"))
}

// TestOIDCClientsAPIScopesAndState covers who may call the API and what it answers when it cannot serve.
func TestOIDCClientsAPIScopesAndState(t *testing.T) {
	reader := newOIDCClientsFixture(t, definitions.ScopeConfigRead)

	if answer := reader.do(t, http.MethodGet, "", nil); answer.status != http.StatusOK {
		t.Fatalf("a reader cannot list: %d %s", answer.status, answer.body)
	}

	for _, request := range []struct{ method, path string }{
		{http.MethodPost, ""}, {http.MethodPut, "/app-one"}, {http.MethodDelete, "/app-one"}, {http.MethodPost, "/app-one/secret"},
		{http.MethodPost, "/app-one/rollback"},
	} {
		if answer := reader.do(t, request.method, request.path, confidentialBody("app-one"), headerIfMatch, "*"); answer.status != http.StatusForbidden {
			t.Errorf("a reader may %s %s: %d", request.method, request.path, answer.status)
		}
	}

	if answer := newOIDCClientsFixture(t, definitions.ScopeSecurityWrite).do(t, http.MethodGet, "", nil); answer.status != http.StatusForbidden {
		t.Fatalf("a security scope reads clients: %d", answer.status)
	}

	writer := newOIDCClientsFixture(t, definitions.ScopeAdmin)
	writer.store.Memory.SetUnavailable(true)

	away := writer.do(t, http.MethodPost, "", confidentialBody("app-one"))
	requireProblem(t, away, http.StatusServiceUnavailable, "store-unavailable")

	if away.header.Get(headerRetryAfter) == "" {
		t.Fatal("an outage of the store names no retry time")
	}

	if answer := writer.do(t, http.MethodGet, "", nil); answer.status != http.StatusOK {
		t.Fatalf("a read fails while the store is away: %d %s", answer.status, answer.body)
	}

	writer.store.Memory.SetUnavailable(false)

	late := writer.do(t, http.MethodGet, "?min_revision=999999", nil)
	requireProblem(t, late, http.StatusPreconditionFailed, "revision-not-applied")

	// Without managed clients the routes exist and say so.
	gin.SetMode(gin.TestMode)

	d := newOIDCSessionsTestDeps(nil)
	router := gin.New()
	group := router.Group(definitions.APIV1PathPrefix)
	group.Use(oidcbearer.Middleware(newOIDCSessionsTokenValidator(definitions.ScopeAdmin), d.Cfg, d.Logger))
	NewOIDCClientsAPI(d).Register(group)

	request := httptest.NewRequest(http.MethodGet, oidcClientsTestPath, nil)
	request.Header.Set("Authorization", "Bearer token")

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Body.String(), "managed-clients-disabled") {
		t.Fatalf("an instance without managed clients answers %d %s", recorder.Code, recorder.Body.String())
	}
}

// TestOIDCClientsAPIChecksTheScopeFirst pins that a caller without a configuration scope learns nothing from
// the client API, not even whether the instance has managed clients.
func TestOIDCClientsAPIChecksTheScopeFirst(t *testing.T) {
	gin.SetMode(gin.TestMode)

	d := newOIDCSessionsTestDeps(nil)
	router := gin.New()
	group := router.Group(definitions.APIV1PathPrefix)
	group.Use(oidcbearer.Middleware(newOIDCSessionsTokenValidator(definitions.ScopeSecurityWrite), d.Cfg, d.Logger))
	NewOIDCClientsAPI(d).Register(group)

	request := httptest.NewRequest(http.MethodGet, oidcClientsTestPath, nil)
	request.Header.Set("Authorization", "Bearer token")

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a caller without a configuration scope gets %d %s", recorder.Code, recorder.Body.String())
	}
}
