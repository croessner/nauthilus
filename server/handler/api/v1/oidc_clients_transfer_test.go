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
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"
	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

const (
	// oidcClientsExportSuffix and oidcClientsImportSuffix turn the path of the collection into the paths of
	// the document routes, which lie beside it.
	oidcClientsExportSuffix = "-export"
	oidcClientsImportSuffix = "-import"

	// transferSecret is the secret of the confidential client of the transfer tests. The digest of the
	// document in oidcClientsExportDocument belongs to it.
	transferSecret = "transfer-test-secret-0123456789abcdef"

	// oidcClientsExportDocument is the document the transfer fixture exports. The configuration package loads
	// the same file through the loader of the configuration file.
	oidcClientsExportDocument = "../../../config/testdata/managed_oidc_clients_export.json"

	transferSecretClient = "app-secret"
	transferPublicClient = "app-public"
	transferKeyedClient  = "app-keyed"
)

// transferClients returns the bodies that create the clients of the transfer tests: one of each kind of
// credential, with fixed values so that their export is a fixed document.
func transferClients() []map[string]any {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public()

	secret := confidentialBody(transferSecretClient)
	secret["client_secret"] = transferSecret
	secret["access_token_lifetime"] = 1800
	secret["refresh_token_lifetime"] = 86400
	secret["post_logout_redirect_uris"] = []string{"https://app.example.test/bye"}

	public := confidentialBody(transferPublicClient)
	public["token_endpoint_auth_method"] = "none"

	keyed := confidentialBody(transferKeyedClient)
	keyed["token_endpoint_auth_method"] = "private_key_jwt"
	keyed["client_public_key"] = testpki.PublicKeyPEM(key)
	keyed["client_public_key_algorithm"] = "EdDSA"

	return []map[string]any{secret, public, keyed}
}

// newTransferFixture returns the client API of a writer that holds the clients of transferClients.
func newTransferFixture(t *testing.T) *oidcClientsFixture {
	t.Helper()

	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	for _, body := range transferClients() {
		created := f.do(t, http.MethodPost, "", body)
		created.expect(t, "create", created.status == http.StatusCreated)
	}

	return f
}

// sameJSON reports whether two JSON texts hold the same value.
func sameJSON(t *testing.T, left, right []byte) bool {
	t.Helper()

	var one, other any

	if err := json.Unmarshal(left, &one); err != nil {
		t.Fatalf("no JSON: %v", err)
	}

	if err := json.Unmarshal(right, &other); err != nil {
		t.Fatalf("no JSON: %v", err)
	}

	return reflect.DeepEqual(one, other)
}

// TestOIDCClientsExportIsTheDocumentTheFileLoaderReads pins the export of the transfer clients to the document
// the configuration package loads as a part of a configuration file: what the server writes is what the file
// schema reads. The document names no secret, no revision and no creation time.
func TestOIDCClientsExportIsTheDocumentTheFileLoaderReads(t *testing.T) {
	f := newTransferFixture(t)

	exported := f.do(t, http.MethodGet, oidcClientsExportSuffix, nil)
	exported.expect(t, "export",
		exported.status == http.StatusOK,
		exported.header.Get("Cache-Control") == "no-store",
		len(exported.document.Identity.OIDC.Clients) == 3,
	)

	want, err := os.ReadFile(oidcClientsExportDocument)
	if err != nil {
		t.Fatal(err)
	}

	if !sameJSON(t, []byte(exported.body), want) {
		t.Fatalf("the export differs from %s:\n%s", oidcClientsExportDocument, exported.body)
	}

	for _, absent := range []string{`"client_secret"`, `"revision"`, `"created_at"`, `"source"`, `"has_secret"`, transferSecret} {
		if strings.Contains(exported.body, absent) {
			t.Errorf("the export carries %s", absent)
		}
	}

	empty := newOIDCClientsFixture(t, definitions.ScopeConfigWrite).do(t, http.MethodGet, oidcClientsExportSuffix, nil)
	empty.expect(t, "export of no clients", empty.status == http.StatusOK, strings.Contains(empty.body, `"clients":[]`))
}

// TestOIDCClientsImportRestoresAnExport imports the export of one instance into an empty one and follows the
// document from there: the clients are there with their settings, the same document changes nothing, a
// pruning dry run names what it would remove, and the pruning import removes it.
func TestOIDCClientsImportRestoresAnExport(t *testing.T) {
	document := newTransferFixture(t).do(t, http.MethodGet, oidcClientsExportSuffix, nil).body
	target := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	imported := target.do(t, http.MethodPost, oidcClientsImportSuffix, document)
	imported.expect(t, "import",
		imported.status == http.StatusOK, imported.report.Complete, imported.report.Summary.Created == 3,
		imported.report.Revision > 0, len(imported.report.Clients) == 3, imported.header.Get("Cache-Control") == "no-store",
	)

	restored := target.do(t, http.MethodGet, "/"+transferSecretClient, nil)
	restored.expect(t, "the imported client",
		restored.status == http.StatusOK, restored.hasSecret(), restored.client.AccessTokenLifetime == 1800,
		restored.client.RefreshTokenLifetime == 86400,
	)

	again := target.do(t, http.MethodGet, oidcClientsExportSuffix, nil)
	again.expect(t, "the export of the target", sameJSON(t, []byte(again.body), []byte(document)))

	revision := target.store.Memory.Revision()

	repeated := target.do(t, http.MethodPost, oidcClientsImportSuffix+"?prune=true", document)
	repeated.expect(t, "the same import again",
		repeated.status == http.StatusOK, repeated.report.Summary.Unchanged == 3, repeated.report.Revision == 0,
		target.store.Memory.Revision() == revision,
	)

	// A digest that differs only in case is the same digest.
	upper := regexp.MustCompile(`sha256:[0-9a-f]{64}`).ReplaceAllStringFunc(document, func(digest string) string {
		return "sha256:" + strings.ToUpper(strings.TrimPrefix(digest, "sha256:"))
	})

	spelled := target.do(t, http.MethodPost, oidcClientsImportSuffix, upper)
	spelled.expect(t, "the import of upper-case digests",
		upper != document, spelled.status == http.StatusOK, spelled.report.Summary.Unchanged == 3,
		target.store.Memory.Revision() == revision,
	)

	var shorter oidcClientDocument
	if err := json.Unmarshal([]byte(document), &shorter); err != nil {
		t.Fatal(err)
	}

	shorter.Identity.OIDC.Clients = shorter.Identity.OIDC.Clients[:2]

	checked := target.do(t, http.MethodPost, oidcClientsImportSuffix+"?prune=true&dry_run=true", shorter)
	checked.expect(t, "pruning dry run",
		checked.status == http.StatusOK, checked.report.DryRun, checked.report.Summary.Deleted == 1,
		checked.report.Revision == 0, target.store.Memory.Revision() == revision,
	)

	kept := target.do(t, http.MethodPost, oidcClientsImportSuffix, shorter)
	kept.expect(t, "import without pruning", kept.status == http.StatusOK, kept.report.Summary.Deleted == 0, len(kept.report.Clients) == 2)

	pruned := target.do(t, http.MethodPost, oidcClientsImportSuffix+"?prune=true", shorter)
	pruned.expect(t, "pruning import",
		pruned.status == http.StatusOK, pruned.report.Summary.Deleted == 1,
		pruned.report.Clients[2].ClientID == transferSecretClient, pruned.report.Clients[2].Outcome == string(managedclient.ImportDeleted),
	)

	requireProblem(t, target.do(t, http.MethodGet, "/"+transferSecretClient, nil), http.StatusNotFound, "client-not-found")
}

// documentOf returns a document with one client: the confidential client of the tests with extra keys.
func documentOf(extra string) string {
	return `{"identity":{"oidc":{"clients":[{"client_id":"app-new","scopes":["openid"],"redirect_uris":["` + managedclienttest.RedirectURI +
		`"],"client_secret_digest":"sha256:` + strings.Repeat("ab", 32) + `"` + extra + `}]}}}`
}

// oidcClientTransferRefusals lists what the document routes refuse.
func oidcClientTransferRefusals() []oidcClientRefusal {
	post := http.MethodPost

	return []oidcClientRefusal{
		{name: "document without the list", field: "identity.oidc.clients", method: post, path: oidcClientsImportSuffix + "?prune=true", body: `{}`, status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "list that is null", field: "identity.oidc.clients", method: post, path: oidcClientsImportSuffix + "?prune=true", body: `{"identity":{"oidc":{"clients":null}}}`, status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "lifetime in seconds", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"access_token_lifetime":1800`), status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "lifetime that is no duration", field: "identity.oidc.clients[0].access_token_lifetime", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"access_token_lifetime":"` + refusalMarker + `"`), status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "lifetime below a second", field: "identity.oidc.clients[0].refresh_token_lifetime", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"refresh_token_lifetime":"1500ms"`), status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "negative lifetime", field: "identity.oidc.clients[0].refresh_token_lifetime", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"refresh_token_lifetime":"-1h"`), status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "secret instead of its digest", field: "identity.oidc.clients[0].client_secret", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"client_secret":"` + refusalMarker + strings.Repeat("s", 32) + `"`), status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "key of the file a managed client cannot have", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"client_public_key_file":"/etc/key.pem"`), status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "grant the provider does not serve", field: "identity.oidc.clients[0].grant_types[1]", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"grant_types":["authorization_code","password"]`), status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "identifier of a file client", field: "identity.oidc.clients[0].client_id", method: post, path: oidcClientsImportSuffix, body: strings.Replace(documentOf(""), "app-new", "portal", 1), status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "empty secret beside the digest", field: "identity.oidc.clients[0].client_secret", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"client_secret":""`), status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "null secret beside the digest", field: "identity.oidc.clients[0].client_secret", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"client_secret":null`), status: http.StatusUnprocessableEntity, problem: "invalid-client"},
		{name: "key that is named twice", method: post, path: oidcClientsImportSuffix, body: strings.Replace(documentOf(""), `"client_id":"app-new"`, `"client_id":"app-new","client_id":"app-other"`, 1), status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "list that is named twice", method: post, path: oidcClientsImportSuffix + "?prune=true", body: `{"identity":{"oidc":{"clients":[],"clients":[]}}}`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "list that is named twice in two spellings", method: post, path: oidcClientsImportSuffix + "?prune=true", body: `{"identity":{"oidc":{"clients":[{"client_id":"app-secret"}],"Clients":[]}}}`, status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "pruning that is no switch", method: post, path: oidcClientsImportSuffix + "?prune=perhaps", body: documentOf(""), status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "dry run that is no switch", method: post, path: oidcClientsImportSuffix + "?dry_run=perhaps", body: documentOf(""), status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "document above the size bound", method: post, path: oidcClientsImportSuffix, body: documentOf(`,"name":"` + strings.Repeat("n", managedImportMaxBodyBytes) + `"`), status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "import without a body", method: post, path: oidcClientsImportSuffix + "?prune=true", status: http.StatusBadRequest, problem: problemBadRequest},
		{name: "import for an unknown tenant", method: post, path: oidcClientsImportSuffix + "?tenant=elsewhere", body: documentOf(""), status: http.StatusNotFound, problem: "managed-clients-disabled"},
		{name: "export for an unknown tenant", method: http.MethodGet, path: oidcClientsExportSuffix + "?tenant=elsewhere", status: http.StatusNotFound, problem: "managed-clients-disabled"},
		{name: "export of a revision that is not applied", method: http.MethodGet, path: oidcClientsExportSuffix + "?min_revision=999999", status: http.StatusPreconditionFailed, problem: "revision-not-applied"},
	}
}

// TestOIDCClientsTransferRefusals covers what the document routes refuse. A refused import leaves the store
// alone, also when it asks for pruning, and its problem repeats no value of the document.
func TestOIDCClientsTransferRefusals(t *testing.T) {
	f := newTransferFixture(t)
	revision := f.store.Memory.Revision()

	for _, test := range oidcClientTransferRefusals() {
		t.Run(test.name, func(t *testing.T) {
			answer := f.do(t, test.method, test.path, test.body)
			requireProblem(t, answer, test.status, test.problem)
			answer.expect(t, "a problem that repeats no value and a store that is left alone",
				!strings.Contains(answer.body, refusalMarker), f.store.Memory.Revision() == revision)

			if test.field != "" {
				answer.expect(t, "the one field "+test.field, len(answer.fault.Errors) == 1, answer.fault.Errors[0].Field == test.field)
			}
		})
	}

	valid := f.do(t, http.MethodPost, oidcClientsImportSuffix+"?dry_run=true", documentOf(""))
	valid.expect(t, "the document the refusals start from", valid.status == http.StatusOK, valid.report.Summary.Created == 1)

	reader := newOIDCClientsFixture(t, definitions.ScopeConfigRead)

	for _, request := range []struct{ method, path string }{
		{http.MethodGet, oidcClientsExportSuffix}, {http.MethodPost, oidcClientsImportSuffix},
	} {
		if answer := reader.do(t, request.method, request.path, documentOf("")); answer.status != http.StatusForbidden {
			t.Errorf("a reader may %s %s: %d %s", request.method, request.path, answer.status, answer.body)
		}
	}
}

// TestImportListIsBoundedWhileItIsRead reads a list far above what an import takes: the reader keeps one
// client more than the bound and no further, and the document is refused for its size alone.
func TestImportListIsBoundedWhileItIsRead(t *testing.T) {
	body := `{"identity":{"oidc":{"clients":[` + strings.Repeat(`{},`, managedclient.MaxImportClients+500) + `{}]}}}`

	var document oidcClientImportDocument
	if err := decodeManagedBody([]byte(body), &document); err != nil {
		t.Fatal(err)
	}

	if kept := len(document.Identity.OIDC.Clients.entries); kept != managedclient.MaxImportClients+1 {
		t.Fatalf("the reader kept %d clients, want one more than the bound", kept)
	}

	read := document.document()
	if len(read.Clients) != 0 || len(read.Findings) != 1 || read.Findings[0] != managedclient.ImportBoundFinding() {
		t.Fatalf("document = %d clients, findings %+v; want the bound as the one finding", len(read.Clients), read.Findings)
	}
}

// TestImportBodyThatCannotBeReadNamesTheField pins what a caller is told about a document the reader cannot
// take: the field, and nothing of its value.
func TestImportBodyThatCannotBeReadNamesTheField(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	for body, detail := range map[string]string{
		documentOf(`,"access_token_lifetime":1800`):                        "identity.oidc.clients[0].access_token_lifetime has the wrong type",
		`{"identity":{"oidc":{"clients":"` + refusalMarker + `"}}}`:        "identity.oidc.clients has the wrong type",
		documentOf(`,"client_public_key_file":"key.pem"`):                  `unknown field "client_public_key_file"`,
		`{"identity":{"oidc":{"clients":[],"clients":[]}}}`:                "the body names a field more than once",
		`{"identity":{"oidc":{"clients":[{},["` + refusalMarker + `"]]}}}`: "identity.oidc.clients[1] has the wrong type",
		documentOf(`,"scopes":["openid",5]`):                               "identity.oidc.clients[0].scopes[1] has the wrong type",
		`null`:                                                             "the body must be one JSON object",
		`{"identity":{"oidc":{"clients":1e1000}}}`:                         "identity.oidc.clients has the wrong type",
	} {
		answer := f.do(t, http.MethodPost, oidcClientsImportSuffix, body)
		requireProblem(t, answer, http.StatusBadRequest, problemBadRequest)
		answer.expect(t, "the detail "+detail+", got "+answer.fault.Detail, answer.fault.Detail == detail, !strings.Contains(answer.body, refusalMarker))
	}
}

// expectedRefusedImports is the counter of writes after the three refused documents of
// TestARefusedDocumentIsCountedWhateverRefusedIt.
const expectedRefusedImports = `
# HELP managed_oidc_client_writes_total Writes of managed OIDC clients through the management API by operation and outcome.
# TYPE managed_oidc_client_writes_total counter
managed_oidc_client_writes_total{operation="import",outcome="invalid"} 3
`

// TestARefusedDocumentIsCountedWhateverRefusedIt sends a document without the list, one with a lifetime that
// is no duration and one that names a client twice. The reader of the document finds the first two and the
// rules the third; each is an import that was refused, and each leaves its trace.
func TestARefusedDocumentIsCountedWhateverRefusedIt(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)
	twice := strings.Replace(documentOf(""), `}]}}}`, `},{"client_id":"app-new"}]}}}`, 1)

	for _, body := range []string{`{}`, documentOf(`,"access_token_lifetime":"soon"`), twice} {
		requireProblem(t, f.do(t, http.MethodPost, oidcClientsImportSuffix, body), http.StatusUnprocessableEntity, "invalid-client")
	}

	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(f.service.Collector())

	err := testutil.GatherAndCompare(registry, strings.NewReader(expectedRefusedImports), "managed_oidc_client_writes_total")
	if err != nil {
		t.Fatal(err)
	}
}

// TestOIDCClientsImportThatCannotFinish covers the problem of an incomplete import: it carries the report, the
// client that failed says why, and an outage of the store names a retry time.
func TestOIDCClientsImportThatCannotFinish(t *testing.T) {
	f := newTransferFixture(t)
	document := f.do(t, http.MethodGet, oidcClientsExportSuffix, nil).body

	gone := f.do(t, http.MethodDelete, "/"+transferPublicClient, nil, headerIfMatch, "*")
	gone.expect(t, "delete", gone.status == http.StatusOK)

	blocked := f.do(t, http.MethodPost, oidcClientsImportSuffix, document)
	requireProblem(t, blocked, http.StatusConflict, "import-incomplete")
	blocked.expect(t, "an import over an identifier that is not free",
		!blocked.report.Complete, blocked.report.Summary.Failed == 1, blocked.report.Summary.Unchanged == 2,
		blocked.report.Clients[1].ClientID == transferPublicClient, blocked.report.Clients[1].Problem != nil,
		blocked.header.Get(headerRetryAfter) == "",
	)

	reason := blocked.report.Clients[1].Problem
	if reason.Type != problemTypePrefix+"client-deleted" || reason.FreeAt == nil || reason.Status != http.StatusConflict {
		t.Fatalf("the reason of the failed client = %+v", reason)
	}

	f.store.Memory.SetUnavailable(true)

	away := f.do(t, http.MethodPost, oidcClientsImportSuffix+"?prune=true", documentOf(""))
	requireProblem(t, away, http.StatusServiceUnavailable, "import-incomplete")
	away.expect(t, "an import during an outage",
		away.report.Summary.Failed == 1, away.report.Summary.Skipped == 2, away.report.Summary.Deleted == 0,
		away.header.Get(headerRetryAfter) == "5",
	)

	f.store.Memory.SetUnavailable(false)
}

// incompleteAnswer returns what the API answers for the report of an import that did not finish.
func incompleteAnswer(t *testing.T, report *managedclient.ImportReport) (*httptest.ResponseRecorder, oidcClientImportIncomplete) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)

	NewOIDCClientsAPI(&deps.Deps{}).respondImport(ctx, report, newOIDCClientImportResponse(report, false))

	var answer oidcClientImportIncomplete
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}

	if recorder.Header().Get("Content-Type") != problemContentType || answer.Type != problemTypePrefix+"import-incomplete" || answer.Complete {
		t.Fatalf("answer = %d %s, headers %v", recorder.Code, recorder.Body.String(), recorder.Header())
	}

	return recorder, answer
}

// TestIncompleteImportThatRanOutOfTimeIsWorthRepeating pins the answer of an import that skipped clients for
// lack of time: the caller is told to repeat it soon. With a client that failed for a reason of its own the
// answer is the one of that client, and it still says that clients were left.
func TestIncompleteImportThatRanOutOfTimeIsWorthRepeating(t *testing.T) {
	report := &managedclient.ImportReport{
		OutOfTime: true,
		Entries: []managedclient.ImportedClient{
			{ID: "app-one", Outcome: managedclient.ImportCreated, Revision: 7},
			{ID: "app-two", Outcome: managedclient.ImportSkipped},
		},
		StoreRevision: 7,
	}

	recorder, answer := incompleteAnswer(t, report)
	if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get(headerRetryAfter) != "1" ||
		answer.Summary.Skipped != 1 || answer.Summary.Created != 1 || answer.Revision != 7 {
		t.Fatalf("answer = %d %s, headers %v", recorder.Code, recorder.Body.String(), recorder.Header())
	}

	report.Entries[0] = managedclient.ImportedClient{
		ID: "app-one", Outcome: managedclient.ImportFailed, Problem: &managedclient.Problem{Kind: managedclient.ProblemDeleted},
	}

	recorder, answer = incompleteAnswer(t, report)
	if recorder.Code != http.StatusConflict || recorder.Header().Get(headerRetryAfter) != "" ||
		!strings.Contains(answer.Detail, "repeat it for the clients it skipped") {
		t.Fatalf("answer = %d %s, headers %v", recorder.Code, recorder.Body.String(), recorder.Header())
	}

	report.Unavailable = true

	if recorder, _ = incompleteAnswer(t, report); recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get(headerRetryAfter) != "5" {
		t.Fatalf("answer for a store that is away = %d %s, headers %v", recorder.Code, recorder.Body.String(), recorder.Header())
	}
}
