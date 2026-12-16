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
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

// history reads the history of a client through the API.
func (f *oidcClientsFixture) history(t *testing.T, clientID string) (oidcClientsAnswer, oidcClientHistoryResponse) {
	t.Helper()

	answer := f.do(t, http.MethodGet, "/"+clientID+"/history", nil)

	var history oidcClientHistoryResponse
	if err := json.Unmarshal([]byte(answer.body), &history); err != nil {
		t.Fatalf("history body %s: %v", answer.body, err)
	}

	return answer, history
}

// TestOIDCClientsAPIHistoryAndRollback follows a client through a change and a rollback: the history lists
// every version with its revision and no secret, a reader may see it, and a rollback restores the settings of
// a version at the revision of If-Match and keeps the secret.
func TestOIDCClientsAPIHistoryAndRollback(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	created := f.do(t, http.MethodPost, "", confidentialBody("app-one"))
	created.expect(t, "create", created.status == http.StatusCreated)

	changed := confidentialBody("app-one")
	changed["name"] = "Renamed"

	replaced := f.do(t, http.MethodPut, "/app-one", changed, headerIfMatch, created.header.Get(headerETag))
	replaced.expect(t, "replace", replaced.status == http.StatusOK)

	answer, history := f.history(t, "app-one")
	answer.expect(t, "history",
		answer.status == http.StatusOK, answer.header.Get("Cache-Control") == "no-store", history.ClientID == "app-one",
		len(history.Versions) == 2, !strings.Contains(answer.body, "digest"), !strings.Contains(answer.body, "sha256"),
		!strings.Contains(answer.body, created.client.ClientSecret))

	first, second := history.Versions[0], history.Versions[1]
	answer.expect(t, "versions",
		first.Revision == created.revision(), first.Operation == "create", first.Secret == "set",
		first.Settings != nil && first.Settings.Name == "Example application", first.Actor != "",
		second.Revision == replaced.revision(), second.Operation == "replace", second.Secret == "kept")

	body := `{"revision":` + strconv.FormatInt(first.Revision, 10) + `}`

	dry := f.do(t, http.MethodPost, "/app-one/rollback?dry_run=true", body, headerIfMatch, replaced.header.Get(headerETag))
	dry.expect(t, "dry rollback", dry.status == http.StatusOK, dry.client.DryRun, dry.client.Name == "Example application")

	requireProblem(t, f.do(t, http.MethodPost, "/app-one/rollback", body, headerIfMatch, created.header.Get(headerETag)),
		http.StatusPreconditionFailed, "revision-mismatch")

	rolled := f.do(t, http.MethodPost, "/app-one/rollback", body, headerIfMatch, replaced.header.Get(headerETag))
	rolled.expect(t, "rollback",
		rolled.status == http.StatusOK, rolled.client.Name == "Example application", rolled.client.ClientSecret == "",
		rolled.hasSecret(), rolled.revision() > replaced.revision(), rolled.header.Get(headerETag) != replaced.header.Get(headerETag))

	deleted := f.do(t, http.MethodDelete, "/app-one", nil, headerIfMatch, anyRevisionTag)
	deleted.expect(t, "delete", deleted.status == http.StatusOK)

	answer, history = f.history(t, "app-one")
	last := history.Versions[len(history.Versions)-1]
	answer.expect(t, "history of a deleted client",
		answer.status == http.StatusOK, len(history.Versions) == 4, history.Versions[2].Operation == "rollback",
		last.Deleted, last.Settings == nil, last.Secret == "", last.Revision == deleted.gone.Revision)

	reader := newOIDCClientsFixture(t, definitions.ScopeConfigRead)
	if answer := reader.do(t, http.MethodGet, "/missing/history", nil); answer.status != http.StatusNotFound {
		t.Fatalf("a reader cannot read a history: %d %s", answer.status, answer.body)
	}
}
