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

package managedclient_test

import (
	"context"
	"errors"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

// hostedConfig returns a configuration whose hosted resource lists the managed client "support-app".
func hostedConfig() *config.FileSettings {
	settings := &config.FileSettings{IDP: managedclienttest.Identity()}
	settings.IDP.OIDC.HostedResources = []config.OIDCHostedResource{{
		Name: "support-mcp", Resource: "https://idp.example.test/mcp", Scopes: []string{definitions.ScopeHistoryRead},
		StaticClients: []string{"support-app"},
		UserRight:     config.OIDCHostedResourceUserRight{From: config.HostedResourceUserRightFromGroups, AnyOf: []string{"support"}},
	}}

	return settings
}

// supportApp returns the input of a public client that keeps the rules of support access.
func supportApp() managedclient.Input {
	return managedclient.Input{Resource: managedclient.Resource{
		Name: "Support", RedirectURIs: []string{managedclienttest.RedirectURI}, TokenEndpointAuthMethod: "none",
		RequirePKCE: true, RequireMFA: []string{"totp"},
		Scopes:     []string{definitions.ScopeOpenID, definitions.ScopeHistoryRead},
		GrantTypes: []string{definitions.OIDCFlowAuthorizationCode, definitions.OIDCFlowRefreshToken},
	}}
}

// TestAStaticClientOfAHostedResourceKeepsItsRules pins that the write of a managed client that a hosted resource
// lists is held to the rules of support access, while a stored client that breaks them is still served: the
// listing may come after the record, and the request path refuses its admission instead.
func TestAStaticClientOfAHostedResourceKeepsItsRules(t *testing.T) {
	f := newFixture(t, hostedConfig())

	if kind := f.create(t, "support-app", supportApp()); kind != "" {
		t.Fatalf("a fit static client was refused: %s", kind)
	}

	unfit := supportApp()
	unfit.Resource.RequireMFA = nil

	_, err := f.service.Replace(context.Background(), adminWrite("support-app"), unfit)

	var failed *managedresource.Problem
	if !errors.As(err, &failed) || failed.Kind != managedresource.ProblemInvalid || failed.Fields[0].Field != "client_id" {
		t.Fatalf("an unfit static client was stored: %v", err)
	}

	if kind := f.create(t, "other-app", unfit); kind != "" {
		t.Fatalf("a client the hosted resource does not list was refused: %s", kind)
	}

	rules := managedclient.NewRuleSet(hostedConfig())[config.DefaultTenantName]
	stored := unfit.Resource
	stored.CreatedAt = f.clock.Now()

	if found := rules.Check("support-app", &stored); len(found) != 0 {
		t.Fatalf("a stored client is refused for the rules of the listing: %v", found)
	}
}
