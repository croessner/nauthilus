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

package remote

import (
	"log/slog"
	"reflect"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
)

// TestAuthDTOFromStateCarriesTheClientFacts covers what an edge tells its authority about the OIDC client of a
// request: the facts the IdP resolved, detached from the state, and nothing when the edge knows no such client.
func TestAuthDTOFromStateCarriesTheClientFacts(t *testing.T) {
	auth := newRemoteAuthState(t, false)

	if facts := authDTOFromState(auth).OIDCClient; facts != nil {
		t.Fatalf("facts of a client the edge does not know = %+v, want none", facts)
	}

	handed := &core.OIDCClientFacts{
		ClientID: auth.Request.OIDCCID, Name: "Registered", Source: "dcr",
		AllowedScopes: []string{"openid"}, AllowedGrantTypes: []string{"authorization_code"},
	}
	auth.Runtime.OIDCClient = handed

	facts := authDTOFromState(auth).OIDCClient
	if !reflect.DeepEqual(facts, handed) || facts == handed {
		t.Fatalf("facts = %+v, want a detached copy of %+v", facts, handed)
	}

	facts.AllowedScopes[0] = "changed"

	if handed.AllowedScopes[0] != "openid" {
		t.Fatal("the request shares its scope list with the state")
	}

	auth.Runtime.OIDCClient = &core.OIDCClientFacts{ClientID: "another-client", Name: "Another"}

	if facts := authDTOFromState(auth).OIDCClient; facts != nil {
		t.Fatalf("facts about another client = %+v, want none", facts)
	}
}

// TestAuthDTOFromStateDescribesAFileClientOfTheEdge covers a client of the edge's own file: the authority need
// not know it, so the edge describes it too.
func TestAuthDTOFromStateDescribesAFileClientOfTheEdge(t *testing.T) {
	cfg := &config.FileSettings{IDP: &config.IDPSection{OIDC: config.OIDCConfig{Clients: []config.OIDCClient{{
		ClientID: "portal", Name: "Portal", Scopes: []string{"openid"},
	}}}}}
	auth := core.NewAuthStateFromContextWithDeps(nil, core.AuthDeps{Cfg: cfg, Logger: slog.Default()}).(*core.AuthState)
	auth.Request.OIDCCID = "portal"

	facts := authDTOFromState(auth).OIDCClient
	if facts == nil || facts.Name != "Portal" || facts.Source != "file" || !reflect.DeepEqual(facts.AllowedScopes, []string{"openid"}) {
		t.Fatalf("facts = %+v, want the file client Portal", facts)
	}
}
