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
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
	management "github.com/croessner/nauthilus/v4/server/openapi/generated/management"
)

// serviceBody returns the body that creates a confidential client of the client credentials grant.
func serviceBody(clientID string, scopes ...string) map[string]any {
	return map[string]any{
		"client_id":   clientID,
		"scopes":      scopes,
		"grant_types": []string{definitions.OIDCFlowClientCredentials},
	}
}

// TestAWriterHandsOnOnlyTheScopesOfNauthilusItHolds pins the HTTP form of the rule against escalation: a writer
// that gives a client a scope of Nauthilus it does not hold is refused with 403, without the scope in the answer,
// and a holder of nauthilus:admin creates the same client.
func TestAWriterHandsOnOnlyTheScopesOfNauthilusItHolds(t *testing.T) {
	writer := newOIDCClientsFixture(t, definitions.ScopeConfigWrite)

	refused := writer.do(t, http.MethodPost, "", serviceBody("reporting", definitions.ScopeSecurity))
	requireProblem(t, refused, http.StatusForbidden, "forbidden-client")

	if strings.Contains(refused.body, definitions.ScopeSecurity) {
		t.Fatalf("the problem repeats the scope: %s", refused.body)
	}

	admin := newOIDCClientsFixture(t, definitions.ScopeAdmin)

	created := admin.do(t, http.MethodPost, "", serviceBody("reporting", definitions.ScopeSecurity))
	created.expect(t, "create of a service client by an administrator", created.status == http.StatusCreated,
		created.client.ClientSecret != "")
}

// TestTheSettingsOfAFileClientRoundTrip writes the settings that a client of the file knows and reads them back:
// the localized description of a custom scope sits beside its other keys, and how long a consent lasts is whole
// seconds. A key of a custom scope that is neither a field nor a localized description is refused.
func TestTheSettingsOfAFileClientRoundTrip(t *testing.T) {
	f := newOIDCClientsFixture(t, definitions.ScopeAdmin)

	body := confidentialBody("mail-app")
	body["scopes"] = []string{definitions.ScopeOpenID, "profile", "mail"}
	body["custom_scopes"] = []map[string]any{{
		"name": "mail", "description": "Mail access", "description_de": "Mailzugriff",
		"claims": []map[string]string{{"name": "mail_quota", "type": "integer"}},
	}}
	body["consent_ttl"] = 3600
	body["consent_mode"] = "granular_optional"
	body["optional_scopes"] = []string{"mail"}
	body["token_introspection"] = map[string]any{"clients": []string{"portal"}}

	created := f.do(t, http.MethodPost, "", body)
	created.expect(t, "create with the settings of a file client", created.status == http.StatusCreated)

	read := f.do(t, http.MethodGet, "/mail-app", nil)
	scopes := read.client.CustomScopes
	read.expect(t, "read of the settings",
		read.client.ConsentTTL == 3600, read.client.ConsentMode == "granular_optional",
		len(scopes) == 1 && scopes[0].Descriptions["description_de"] == "Mailzugriff",
		len(scopes) == 1 && len(scopes[0].Claims) == 1,
		read.client.TokenIntrospection != nil && len(read.client.TokenIntrospection.Clients) == 1,
		strings.Contains(read.body, `"description_de":"Mailzugriff"`))

	// A client built on the generated bindings sends back what it read, localized descriptions included.
	var generated management.OIDCClient

	if err := json.Unmarshal([]byte(read.body), &generated); err != nil {
		t.Fatalf("read into the generated bindings: %v", err)
	}

	resent, err := json.Marshal(generated)
	if err != nil {
		t.Fatal(err)
	}

	read.expect(t, "the generated bindings keep a localized description", strings.Contains(string(resent), `"description_de":"Mailzugriff"`))

	body["client_id"] = "other-app"
	body["custom_scopes"] = []map[string]any{{"name": "mail", "description": "Mail access", "colour": "red"}}

	refused := f.do(t, http.MethodPost, "", body)
	refused.expect(t, "a custom scope with an unknown key", refused.status == http.StatusBadRequest,
		!strings.Contains(refused.body, "red"))

	body["custom_scopes"] = []map[string]any{{
		"name": "mail", "description": "Mail access",
		"claims": []map[string]string{{"name": "mail_quota", "type": "integer", "colour": "red"}},
	}}

	nested := f.do(t, http.MethodPost, "", body)
	nested.expect(t, "a claim of a custom scope with an unknown key", nested.status == http.StatusBadRequest,
		!strings.Contains(nested.body, "red"))

	body["custom_scopes"] = []map[string]any{{"name": "mail", "description": "Mail access", "description_de": nil}}

	empty := f.do(t, http.MethodPost, "", body)
	empty.expect(t, "a localized description that is null", empty.status == http.StatusBadRequest,
		strings.Contains(empty.body, "description_de"))
}
