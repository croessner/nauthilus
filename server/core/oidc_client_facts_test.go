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

package core

import (
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/model/authdto"
	"github.com/gin-gonic/gin"
)

// clientFactsTestConfig returns a configuration whose file knows one client.
func clientFactsTestConfig() *config.FileSettings {
	return &config.FileSettings{IDP: &config.IDPSection{OIDC: config.OIDCConfig{
		Clients: []config.OIDCClient{{
			ClientID: "portal", Name: "Portal", Scopes: []string{"openid", "email"},
			GrantTypes: []string{"authorization_code"},
		}},
	}}}
}

// TestNewOIDCClientFactsDescribesAClient pins what policy code learns about a client, and that a file client
// without an explicit owner is reported as one of the file.
func TestNewOIDCClientFactsDescribesAClient(t *testing.T) {
	if facts := NewOIDCClientFacts(nil); facts != nil {
		t.Fatalf("NewOIDCClientFacts(nil) = %+v, want nil", facts)
	}

	client := &config.OIDCClient{
		ClientID: "app", Name: "App", Scopes: []string{"openid"}, GrantTypes: []string{"refresh_token"},
		Source: config.OIDCClientSourceDCR,
	}
	want := &OIDCClientFacts{
		ClientID: "app", Name: "App", AllowedScopes: client.GetAllowedScopes(), AllowedGrantTypes: client.GetGrantTypes(),
		Source: "dcr",
	}

	facts := NewOIDCClientFacts(client)
	if !reflect.DeepEqual(facts, want) {
		t.Fatalf("NewOIDCClientFacts() = %+v, want %+v", facts, want)
	}

	if source := NewOIDCClientFacts(&config.OIDCClient{ClientID: "file"}).Source; source != "file" {
		t.Fatalf("source of a client without an owner = %q, want file", source)
	}

	clone := facts.Clone()
	clone.AllowedScopes[0], clone.AllowedGrantTypes[0] = "changed", "changed"

	if !reflect.DeepEqual(facts, want) {
		t.Fatalf("facts after changing a clone = %+v, want %+v", facts, want)
	}

	if clone := (*OIDCClientFacts)(nil).Clone(); clone != nil {
		t.Fatalf("clone of no facts = %+v, want nil", clone)
	}
}

// TestOIDCClientFactsComeFromTheFileOrTheProtocolPath pins where the auth pipeline takes the client facts from:
// its own file, which it reads without store I/O, and for a client the file does not know those that the
// protocol path or an edge handed over. What a peer says never replaces what the file says about a client, and
// facts about another client are never used.
func TestOIDCClientFactsComeFromTheFileOrTheProtocolPath(t *testing.T) {
	registered := &OIDCClientFacts{ClientID: "dcr_app", Name: "Registered", Source: "dcr"}
	shadow := &OIDCClientFacts{ClientID: "portal", Name: "Handed over", Source: "managed"}

	tests := []struct {
		handed     *OIDCClientFacts
		name       string
		clientID   string
		wantName   string
		wantSource string
		found      bool
	}{
		{name: "file client without facts", clientID: "portal", wantName: "Portal", wantSource: "file", found: true},
		{name: "facts of a registered client", clientID: "dcr_app", handed: registered, wantName: "Registered", wantSource: "dcr", found: true},
		{name: "the file wins over facts", clientID: "portal", handed: shadow, wantName: "Portal", wantSource: "file", found: true},
		{name: "facts of another client fall back to the file", clientID: "portal", handed: registered, wantName: "Portal", wantSource: "file", found: true},
		{name: "facts of another client for an unknown one", clientID: "ghost", handed: registered},
		{name: "unknown client without facts", clientID: "ghost"},
		{name: "no client", handed: &OIDCClientFacts{Name: "Nobody"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			auth := &AuthState{
				deps:    AuthDeps{Cfg: clientFactsTestConfig()},
				Request: AuthRequest{OIDCCID: test.clientID},
				Runtime: AuthRuntime{OIDCClient: test.handed},
			}

			facts := auth.OIDCClientFacts()
			if (facts != nil) != test.found {
				t.Fatalf("OIDCClientFacts() = %+v, want found = %v", facts, test.found)
			}

			if facts != nil && (facts.Name != test.wantName || facts.Source != test.wantSource || facts.ClientID != test.clientID) {
				t.Fatalf("OIDCClientFacts() = %+v, want name %q source %q", facts, test.wantName, test.wantSource)
			}

			if facts != nil && facts == test.handed {
				t.Fatal("OIDCClientFacts() hands out the facts of the state instead of a copy the caller owns")
			}
		})
	}
}

// TestFillIDPFieldsCarriesTheClientFacts covers the request that Lua and plugins read: name, scopes, grant types
// and owner of the client, detached from the state.
func TestFillIDPFieldsCarriesTheClientFacts(t *testing.T) {
	gin.SetMode(gin.TestMode)

	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest("GET", "/oidc/authorize", nil)

	handed := &OIDCClientFacts{
		ClientID: "dcr_app", Name: "Registered", AllowedScopes: []string{"openid"},
		AllowedGrantTypes: []string{"authorization_code", "refresh_token"}, Source: "dcr",
	}
	auth := &AuthState{
		deps:    AuthDeps{Cfg: clientFactsTestConfig()},
		Request: AuthRequest{HTTPClientContext: ctx, OIDCCID: "dcr_app"},
		Runtime: AuthRuntime{OIDCClient: handed},
	}

	request := &lualib.CommonRequest{}
	auth.fillIDPFields(request)

	got := []any{request.OIDCClientName, request.OIDCClientSource, request.AllowedClientScopes, request.AllowedClientGrantTypes}
	want := []any{"Registered", "dcr", []string{"openid"}, []string{"authorization_code", "refresh_token"}}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("client fields = %v, want %v", got, want)
	}

	request.AllowedClientScopes[0] = "changed"

	if handed.AllowedScopes[0] != "openid" {
		t.Fatal("the request shares its scope list with the state")
	}

	auth.Request.OIDCCID, auth.Runtime.OIDCClient = "portal", nil
	request = &lualib.CommonRequest{}
	auth.fillIDPFields(request)

	if request.OIDCClientName != "Portal" || request.OIDCClientSource != "file" {
		t.Fatalf("file client fields = %q %q, want Portal file", request.OIDCClientName, request.OIDCClientSource)
	}
}

// TestAuthInputHandsTheClientFactsToTheState covers the way from the application input to the state: detached at
// both steps, and absent facts clear what an earlier request left.
func TestAuthInputHandsTheClientFactsToTheState(t *testing.T) {
	handed := &OIDCClientFacts{ClientID: "dcr_app", Name: "Registered", AllowedScopes: []string{"openid"}, Source: "dcr"}
	input := NewAuthInputFromStructuredRequest(definitions.ServIDP, AuthModeLookupIdentity, authdto.Request{
		Username: "user@example.test", OIDCCID: "dcr_app",
	})
	input.IDP = input.IDP.WithOIDCClient(handed)

	normalized := normalizeAuthInput(input, AuthModeLookupIdentity)
	handed.AllowedScopes[0] = "changed"

	auth := &AuthState{Runtime: AuthRuntime{OIDCClient: &OIDCClientFacts{Name: "Earlier"}}}
	auth.applyAuthInput(normalized)

	facts := auth.Runtime.OIDCClient
	if facts == nil || facts.Name != "Registered" || facts.AllowedScopes[0] != "openid" || facts == normalized.IDP.Client {
		t.Fatalf("state facts = %+v, want a detached copy of the handed facts", facts)
	}

	auth.applyAuthInput(NewAuthInputFromStructuredRequest(definitions.ServIDP, AuthModeLookupIdentity, authdto.Request{}))

	if auth.Runtime.OIDCClient != nil {
		t.Fatalf("state facts after an input without facts = %+v, want nil", auth.Runtime.OIDCClient)
	}
}

// TestStructuredRequestFactsReachTheLuaRequest follows the facts of an edge through the authority: from the
// structured request over the application input and the state into the request that Lua and plugins read.
func TestStructuredRequestFactsReachTheLuaRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)

	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest("POST", "/", nil)

	tests := []struct {
		name       string
		clientID   string
		wantName   string
		wantSource string
	}{
		{name: "client only the edge knows", clientID: "dcr_app", wantName: "Registered", wantSource: "dcr"},
		{name: "client of the authority's file", clientID: "portal", wantName: "Portal", wantSource: "file"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			auth := &AuthState{deps: AuthDeps{Cfg: clientFactsTestConfig()}, Request: AuthRequest{HTTPClientContext: ctx}}
			auth.applyAuthInput(NewAuthInputFromStructuredRequest(definitions.ServGRPC, AuthModeAuthenticate, authdto.Request{
				Username: "user@example.test", OIDCCID: test.clientID,
				OIDCClient: &authdto.OIDCClientFacts{
					ClientID: test.clientID, Name: "Registered", Source: "dcr", AllowedScopes: []string{"mail"},
				},
			}))

			request := &lualib.CommonRequest{}
			auth.fillIDPFields(request)

			if request.OIDCClientName != test.wantName || request.OIDCClientSource != test.wantSource {
				t.Fatalf("client fields = %q %q, want %q %q", request.OIDCClientName, request.OIDCClientSource,
					test.wantName, test.wantSource)
			}
		})
	}
}
