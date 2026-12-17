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

package managedclient_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
)

// grantedScopes is the authority of a caller that holds the listed scopes.
type grantedScopes []string

// MayGrant reports whether the caller holds the scope, or nauthilus:admin, which may hand on every scope.
func (g grantedScopes) MayGrant(scope string) bool {
	return slices.Contains(g, scope) || slices.Contains(g, definitions.ScopeAdmin)
}

// writeBy returns a write of the default tenant by a caller with an authority.
func writeBy(clientID string, authority grantedScopes) managedclient.Write {
	written := write(clientID)
	written.Authority = authority

	return written
}

// serviceClient returns a confidential client that uses only the client credentials grant.
func serviceClient(scopes ...string) managedclient.Input {
	input := managedclienttest.Confidential()
	input.Resource.RedirectURIs = nil
	input.Resource.GrantTypes = []string{definitions.OIDCFlowClientCredentials}
	input.Resource.Scopes = scopes

	return input
}

// TestAServiceClientIsAManagedClient creates a client that only fetches service tokens: it needs no redirect URI,
// and the protocol paths see the grant it was given.
func TestAServiceClientIsAManagedClient(t *testing.T) {
	f := newFixture(t, testConfig())
	admin := grantedScopes{definitions.ScopeAdmin}

	if _, err := f.service.Create(context.Background(), writeBy("reporting", admin), serviceClient(definitions.ScopeConfigRead)); err != nil {
		t.Fatalf("create of a service client: %v", err)
	}

	client, err := f.resolve(t, "reporting")
	if err != nil {
		t.Fatal(err)
	}

	if !client.SupportsGrantType(definitions.OIDCFlowClientCredentials) || client.IsPublicClient() ||
		!slices.Equal(client.Scopes, []string{definitions.ScopeConfigRead}) {
		t.Fatalf("the service client reaches the protocol paths as %+v", client)
	}
}

// TestAPublicClientMayUseTheDeviceGrant creates a public client of a device that has no browser: the device
// grant needs no redirect URI and no PKCE.
func TestAPublicClientMayUseTheDeviceGrant(t *testing.T) {
	f := newFixture(t, testConfig())

	input := managedclienttest.Confidential()
	input.Resource.RedirectURIs = nil
	input.Resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
	input.Resource.GrantTypes = []string{definitions.OIDCGrantTypeDeviceCode, definitions.OIDCFlowRefreshToken}

	if _, err := f.service.Create(context.Background(), write("television"), input); err != nil {
		t.Fatalf("create of a device client: %v", err)
	}

	client, err := f.resolve(t, "television")
	if err != nil {
		t.Fatal(err)
	}

	if !client.SupportsGrantType(definitions.OIDCGrantTypeDeviceCode) || !client.IsPublicClient() {
		t.Fatalf("the device client reaches the protocol paths as %+v", client)
	}
}

// TestAWriterGrantsOnlyTheScopesOfNauthilusItHolds pins the rule against escalation: a caller may give a client
// a scope of Nauthilus only when it holds that scope itself, or nauthilus:admin. Other scopes are not its to
// grant, so they pass.
func TestAWriterGrantsOnlyTheScopesOfNauthilusItHolds(t *testing.T) {
	for _, testCase := range []struct {
		name      string
		authority grantedScopes
		scope     string
		forbidden bool
	}{
		{name: "config writer grants admin", authority: grantedScopes{definitions.ScopeConfigWrite}, scope: definitions.ScopeAdmin, forbidden: true},
		{name: "config writer grants what it holds", authority: grantedScopes{definitions.ScopeConfigWrite}, scope: definitions.ScopeConfigWrite},
		{name: "config writer grants security", authority: grantedScopes{definitions.ScopeConfigWrite}, scope: definitions.ScopeSecurity, forbidden: true},
		{name: "admin grants any scope of Nauthilus", authority: grantedScopes{definitions.ScopeAdmin}, scope: definitions.ScopeAuthenticate},
		{name: "a caller without authority grants a scope of Nauthilus", scope: definitions.ScopeConfigRead, forbidden: true},
		{name: "a caller without authority grants a user scope", scope: definitions.ScopeProfile},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			f := newFixture(t, testConfig())

			_, err := f.service.Create(context.Background(), writeBy("service", testCase.authority), serviceClient(testCase.scope))

			if got := problemKind(t, err) == managedclient.ProblemForbidden; got != testCase.forbidden {
				t.Fatalf("create refused as forbidden = %v (%v), want %v", got, err, testCase.forbidden)
			}

			if testCase.forbidden && strings.Contains(err.Error(), testCase.scope) {
				t.Fatalf("the problem %q repeats the scope", err)
			}
		})
	}
}

// TestAWriterCannotTakeOverAClientWithMoreRights pins that the rule covers every write that leaves a record
// with the scope, not only the create: a narrower caller can neither change nor take the secret of a client an
// administrator gave more rights, while it may still delete it.
func TestAWriterCannotTakeOverAClientWithMoreRights(t *testing.T) {
	f := newFixture(t, testConfig())
	admin := grantedScopes{definitions.ScopeAdmin}
	writer := grantedScopes{definitions.ScopeConfigWrite}

	if _, err := f.service.Create(context.Background(), writeBy("operations", admin), serviceClient(definitions.ScopeSecurity)); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	renamed := serviceClient(definitions.ScopeSecurity)
	renamed.Resource.Name = "Renamed"

	if _, err := f.service.Replace(context.Background(), writeBy("operations", writer), renamed); problemKind(t, err) != managedclient.ProblemForbidden {
		t.Fatalf("replace by a narrower caller = %v", err)
	}

	if _, err := f.service.SetSecret(context.Background(), writeBy("operations", writer), ""); problemKind(t, err) != managedclient.ProblemForbidden {
		t.Fatalf("secret of the client by a narrower caller = %v", err)
	}

	if _, err := f.service.Delete(context.Background(), writeBy("operations", writer)); err != nil {
		t.Fatalf("delete by a narrower caller: %v", err)
	}
}

// TestARollbackGrantsOnlyTheScopesOfNauthilusTheCallerHolds pins the rule for a rollback: a narrower caller
// cannot restore a version an administrator gave more rights, and the record keeps its revision.
func TestARollbackGrantsOnlyTheScopesOfNauthilusTheCallerHolds(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()
	admin := grantedScopes{definitions.ScopeAdmin}
	writer := grantedScopes{definitions.ScopeConfigWrite, definitions.ScopeConfigRead}

	privileged, err := f.service.Create(ctx, writeBy("operations", admin), serviceClient(definitions.ScopeSecurity))
	if err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	narrowed, err := f.service.Replace(ctx, writeBy("operations", admin), serviceClient(definitions.ScopeConfigRead))
	if err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	if _, err = f.service.Rollback(ctx, writeBy("operations", writer), privileged.StoreRevision); problemKind(t, err) != managedclient.ProblemForbidden {
		t.Fatalf("rollback by a narrower caller = %v", err)
	}

	current, err := f.service.Get(config.DefaultTenantName, "operations")
	if err != nil || current.Revision != narrowed.View.Revision {
		t.Fatalf("record after the refused rollback = %+v, %v; want revision %d", current, err, narrowed.View.Revision)
	}
}

// TestAnImportGrantsOnlyTheScopesOfNauthilusTheCallerHolds pins the rule for imports: a document that would
// give a client more rights than the caller holds is refused before anything is written, and a client the
// document leaves as it is needs no rights.
func TestAnImportGrantsOnlyTheScopesOfNauthilusTheCallerHolds(t *testing.T) {
	f := newFixture(t, testConfig())
	admin := grantedScopes{definitions.ScopeAdmin}
	writer := grantedScopes{definitions.ScopeConfigWrite}

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, "portal-app", managedclienttest.Confidential())

	if _, err := f.service.Create(context.Background(), writeBy("operations", admin), serviceClient(definitions.ScopeSecurity)); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	entries := entriesOf(f.exported(t))

	report, err := f.service.Import(context.Background(), managedclient.ImportOptions{
		Tenant: config.DefaultTenantName, Actor: "writer", Authority: writer,
	}, managedclient.ImportDocument{Clients: entries})
	if err != nil || !report.Complete {
		t.Fatalf("import of an unchanged document by a narrower caller = %+v, %v", report, err)
	}

	for index := range entries {
		if entries[index].ClientID == "portal-app" {
			entries[index].Input.Resource.Scopes = append(entries[index].Input.Resource.Scopes, definitions.ScopeAdmin)
		}
	}

	_, err = f.service.Import(context.Background(), managedclient.ImportOptions{
		Tenant: config.DefaultTenantName, Actor: "writer", Authority: writer,
	}, managedclient.ImportDocument{Clients: entries})
	if problemKind(t, err) != managedclient.ProblemForbidden {
		t.Fatalf("import that grants admin by a narrower caller = %v", err)
	}
}

// clientWithEverySetting returns a confidential client that sets every field a client of the file has and a
// managed client can carry.
func clientWithEverySetting() managedclient.Input {
	enabled, disabled := true, false
	input := managedclienttest.Confidential()
	resource := &input.Resource
	resource.Scopes = []string{definitions.ScopeOpenID, definitions.ScopeProfile, definitions.ScopeEmail, "mail"}
	resource.ImpliedScopes = []string{definitions.ScopeProfile}
	resource.RequiredScopes = []string{definitions.ScopeOpenID}
	resource.OptionalScopes = []string{definitions.ScopeEmail}
	resource.CustomScopes = []managedclient.CustomScope{{
		Name: "mail", Description: "Mail access", Descriptions: map[string]string{"description_de": "Mailzugriff"},
		Claims: []managedclient.CustomClaim{{Name: "mail_quota", Type: "integer"}},
	}}
	resource.ConsentMode = "granular_optional"
	resource.ConsentTTL = 3600
	resource.SkipConsent = true
	resource.PasswordlessLogin = &enabled
	resource.RevokeRefreshToken = &disabled
	resource.DelayedResponse = true
	resource.AllowBackchannelIntrospection = true
	resource.AllowRefreshTokenCombinedClientAuth = true
	resource.LogoutRedirectURI = "https://app.example.test/signed-out"
	resource.MFAPolicy = &managedclient.MFAPolicy{Levels: map[string]int{"totp": 2}}
	resource.IDTokenClaims = &managedclient.ClaimMappings{Mappings: []managedclient.ClaimMapping{{Claim: "mail_quota", Attribute: "mailQuota", Type: "integer"}}}
	resource.AccessTokenClaims = &managedclient.ClaimMappings{Mappings: []managedclient.ClaimMapping{{Claim: "groups", From: "groups"}}}
	resource.TokenIntrospection = &managedclient.TokenIntrospection{Clients: []string{"portal"}, ManagedClients: true}

	return input
}

// TestTheSettingsOfAFileClientReachAManagedClient sets every field the configuration file knows for a client
// and a managed client can carry, and follows them to the client the protocol paths use.
func TestTheSettingsOfAFileClientReachAManagedClient(t *testing.T) {
	f := newFixture(t, testConfig())
	input := clientWithEverySetting()
	resource := &input.Resource

	if _, err := f.service.Create(context.Background(), write("mail-app"), input); err != nil {
		t.Fatalf("create with every setting: %v", err)
	}

	client, err := f.resolve(t, "mail-app")
	if err != nil {
		t.Fatal(err)
	}

	checks := map[string]bool{
		"implied scopes":    slices.Equal(client.ImpliedScopes, resource.ImpliedScopes),
		"required scopes":   slices.Equal(client.RequiredScopes, resource.RequiredScopes),
		"optional scopes":   slices.Equal(client.OptionalScopes, resource.OptionalScopes),
		"custom scope":      len(client.CustomScopes) == 1 && client.CustomScopes[0].Name == "mail" && client.CustomScopes[0].Other["description_de"] == "Mailzugriff",
		"custom claim":      len(client.CustomScopes) == 1 && len(client.CustomScopes[0].Claims) == 1 && client.CustomScopes[0].Claims[0].Type == "integer",
		"consent mode":      client.ConsentMode == "granular_optional",
		"consent ttl":       client.ConsentTTL == time.Hour,
		"skip consent":      client.SkipConsent,
		"passwordless":      client.GetPasswordlessLogin(false),
		"revoke refresh":    !client.GetRevokeRefreshToken(true),
		"delayed response":  client.DelayedResponse,
		"backchannel":       client.AllowsBackchannelIntrospection(),
		"combined auth":     client.AllowsRefreshTokenCombinedClientAuth(),
		"logout redirect":   client.LogoutRedirectURI == resource.LogoutRedirectURI,
		"mfa policy":        client.MFAPolicy.Levels["totp"] == 2,
		"id token claims":   len(client.IDTokenClaims.Mappings) == 1 && client.IDTokenClaims.Mappings[0].Attribute == "mailQuota",
		"access claims":     len(client.AccessTokenClaims.Mappings) == 1 && client.AccessTokenClaims.Mappings[0].From == "groups",
		"introspection":     client.AllowsTokenIntrospection() && client.TokenIntrospection.ManagedClients,
		"introspection ids": slices.Equal(client.TokenIntrospection.Clients, []string{"portal"}),
	}

	for name, ok := range checks {
		if !ok {
			t.Errorf("%s did not reach the protocol client: %+v", name, client)
		}
	}
}

// TestTheRulesOfTheFileHoldForAManagedClient pins that a managed client is held to the per-client rules of the
// configuration file, and that a finding names the field without repeating its value.
func TestTheRulesOfTheFileHoldForAManagedClient(t *testing.T) {
	for _, testCase := range []struct {
		change func(resource *managedclient.Resource)
		name   string
		field  string
	}{
		{name: "unknown consent mode", field: "consent_mode", change: func(resource *managedclient.Resource) { resource.ConsentMode = "sometimes" }},
		{name: "openid is optional", field: "optional_scopes", change: func(resource *managedclient.Resource) { resource.OptionalScopes = []string{definitions.ScopeOpenID} }},
		{name: "invalid claim name", field: "id_token_claims", change: func(resource *managedclient.Resource) {
			resource.IDTokenClaims = &managedclient.ClaimMappings{Mappings: []managedclient.ClaimMapping{{Claim: "bad\nclaim", Attribute: "cn"}}}
		}},
		{name: "repeated custom scope", field: "custom_scopes", change: func(resource *managedclient.Resource) {
			scope := managedclient.CustomScope{Name: "mail", Description: "Mail"}
			resource.CustomScopes = []managedclient.CustomScope{scope, scope}
		}},
		{name: "public service client", field: "grant_types", change: func(resource *managedclient.Resource) {
			resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
			resource.GrantTypes = []string{definitions.OIDCFlowClientCredentials}
			resource.ClientSecretDigest = ""
			resource.RequirePKCE = true
		}},
		{name: "public backchannel inspector", field: "allow_backchannel_introspection", change: func(resource *managedclient.Resource) {
			resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
			resource.ClientSecretDigest = ""
			resource.RequirePKCE = true
			resource.AllowBackchannelIntrospection = true
		}},
		{name: "introspection names the client itself", field: "token_introspection", change: func(resource *managedclient.Resource) {
			resource.TokenIntrospection = &managedclient.TokenIntrospection{Clients: []string{testClientID}}
		}},
		{name: "unknown MFA method", field: "mfa_policy.levels", change: func(resource *managedclient.Resource) {
			resource.MFAPolicy = &managedclient.MFAPolicy{Levels: map[string]int{"carrier-pigeon": 1}}
		}},
		{name: "scope that is no scope token", field: "scopes[1]", change: func(resource *managedclient.Resource) {
			resource.Scopes = []string{definitions.ScopeOpenID, "carrier pigeon"}
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			rules := managedclient.NewRuleSet(testConfig())[config.DefaultTenantName]
			resource := validResource()
			testCase.change(&resource)

			found := rules.Check(testClientID, &resource)
			if !slices.ContainsFunc(found, func(finding managedclient.FieldError) bool { return strings.HasPrefix(finding.Field, testCase.field) }) {
				t.Fatalf("findings = %+v, want one for %s", found, testCase.field)
			}

			for _, finding := range found {
				if strings.Contains(finding.Field+finding.Detail, "carrier") {
					t.Fatalf("finding %+v repeats a value", finding)
				}

				for _, value := range []string{"sometimes", "bad\nclaim", "cn"} {
					if strings.Contains(finding.Detail, value) {
						t.Fatalf("finding %+v repeats a value", finding)
					}
				}
			}
		})
	}
}

// TestAScopeOfNauthilusIsReadAsTheIssuerReadsIt pins that the authority rule reads a scope as the issuer does,
// which trims it: a scope of the provider with surrounding space would otherwise pass as no scope of Nauthilus.
func TestAScopeOfNauthilusIsReadAsTheIssuerReadsIt(t *testing.T) {
	rules := managedclient.NewRuleSet(testConfig())[config.DefaultTenantName]
	resource := validResource()
	resource.Scopes = []string{definitions.ScopeOpenID, " " + definitions.ScopeAdmin}

	found := rules.CheckAuthority(grantedScopes{definitions.ScopeConfigWrite}, &resource)
	if len(found) != 1 || found[0].Field != "scopes[1]" {
		t.Fatalf("findings = %+v, want one for scopes[1]", found)
	}
}

// TestRedirectPatternsOnlyNarrow pins the bounds of the file as narrowing: without redirect patterns a browser
// client may carry any redirect and logout URI of a valid form, while a back-channel logout URI, which makes the
// server send requests, still needs a pattern of its own.
func TestRedirectPatternsOnlyNarrow(t *testing.T) {
	configured := testConfig()
	configured.IDP.OIDC.ManagedClients.AllowedRedirectURIs = nil
	configured.IDP.OIDC.ManagedClients.AllowedPostLogoutRedirectURIs = nil
	configured.IDP.OIDC.ManagedClients.AllowedBackchannelLogoutURIs = nil

	rules := managedclient.NewRuleSet(configured)[config.DefaultTenantName]
	resource := validResource()
	resource.RedirectURIs = []string{"https://anywhere.example.org/callback", "com.example.app:/callback"}
	resource.PostLogoutRedirectURIs = []string{"https://anywhere.example.org/signed-out"}
	resource.LogoutRedirectURI = "https://anywhere.example.org/signed-out"

	if found := rules.Check(testClientID, &resource); len(found) != 0 {
		t.Fatalf("findings without patterns = %+v, want none", found)
	}

	resource.RedirectURIs = []string{"http://anywhere.example.org/callback"}
	resource.BackChannelLogoutURI = "https://anywhere.example.org/logout"

	found := rules.Check(testClientID, &resource)
	fields := make([]string, 0, len(found))

	for _, finding := range found {
		fields = append(fields, finding.Field)
	}

	if !slices.Equal(fields, []string{"redirect_uris[0]", "backchannel_logout_uri"}) {
		t.Fatalf("findings = %+v, want the plain http redirect and the back-channel URI", found)
	}
}

// TestALongScopeListIsRefusedAsAWhole pins the bound of the lists that pick scopes out of the scopes of a client:
// a list past the bound is refused once, before its entries are compared with each other.
func TestALongScopeListIsRefusedAsAWhole(t *testing.T) {
	rules := managedclient.NewRuleSet(testConfig())[config.DefaultTenantName]
	resource := validResource()
	resource.ImpliedScopes = make([]string, 65)

	for index := range resource.ImpliedScopes {
		resource.ImpliedScopes[index] = fmt.Sprintf("carrier-%d", index)
	}

	found := rules.Check(testClientID, &resource)
	if len(found) != 1 || found[0].Field != "implied_scopes" {
		t.Fatalf("findings = %d, first %+v; want one for implied_scopes", len(found), found[0])
	}
}

// hookScopeConfig returns the test configuration with a Lua hook and a plugin hook that each ask for a scope the
// operator names, as the scopes of service clients that call those hooks.
func hookScopeConfig() *config.FileSettings {
	configured := testConfig()
	configured.Lua = &config.LuaSection{Hooks: []config.LuaHooks{{
		Location: "/mail-protocols", Method: http.MethodGet, Scopes: []string{"nauthilus:custom:mail-protocols"},
	}}}
	configured.Plugins = &config.PluginsSection{Modules: []config.PluginModule{{
		Name: "postfix",
		Hooks: []config.PluginHookAuthorization{
			{Name: "postfix_map", RequiredScopes: []string{definitions.ScopeAdmin, "nauthilus:custom:postfix"}},
			{Name: "postfix_policy", RequiredScopes: []string{"postfix:policy"}},
		},
	}}}

	return configured
}

// hookServiceClient returns a service client that asks for the scopes of both hooks of hookScopeConfig and
// describes one of them as a custom scope of its own, as a client of the file may.
func hookServiceClient() managedclient.Resource {
	resource := validResource()
	resource.RedirectURIs = nil
	resource.GrantTypes = []string{definitions.OIDCFlowClientCredentials}
	resource.Scopes = []string{"nauthilus:custom:mail-protocols", "nauthilus:custom:postfix"}
	resource.CustomScopes = []managedclient.CustomScope{{Name: "nauthilus:custom:postfix", Description: "Postfix maps"}}

	return resource
}

// TestAServiceClientMayAskForTheScopesOfHooks pins parity with clients of the file for the scopes the operator
// names at Lua and plugin hooks: a managed service client may carry them and describe them as its own custom
// scopes. Only the names of the scopes Nauthilus itself defines stay refused as custom scopes.
func TestAServiceClientMayAskForTheScopesOfHooks(t *testing.T) {
	rules := managedclient.NewRuleSet(hookScopeConfig())[config.DefaultTenantName]
	resource := hookServiceClient()

	if found := rules.Check(testClientID, &resource); len(found) != 0 {
		t.Fatalf("a service client of the hook scopes was refused: %+v", found)
	}
}

// TestHandingOnAHookScopeNeedsTheScope pins the rule against escalation for the scopes of hooks: a caller that
// does not hold such a scope may neither list it nor describe it as a custom scope of a client.
func TestHandingOnAHookScopeNeedsTheScope(t *testing.T) {
	rules := managedclient.NewRuleSet(hookScopeConfig())[config.DefaultTenantName]
	resource := hookServiceClient()

	found := rules.CheckAuthority(grantedScopes{definitions.ScopeConfigWrite, "nauthilus:custom:mail-protocols"}, &resource)

	if fields := findingFields(found); !slices.Equal(fields, []string{"scopes[1]", "custom_scopes[0].name"}) {
		t.Fatalf("findings = %v, want scopes[1] and custom_scopes[0].name", fields)
	}
}

// TestAHookScopeOfAnyNameIsARight pins that the rule against escalation follows what a hook requires, not the
// namespace: a scope an operator requires at a hook under a name outside nauthilus: is a right as well, listed or
// described, while a scope no hook requires stays free to hand on.
func TestAHookScopeOfAnyNameIsARight(t *testing.T) {
	rules := managedclient.NewRuleSet(hookScopeConfig())[config.DefaultTenantName]
	resource := validResource()
	resource.RedirectURIs = nil
	resource.GrantTypes = []string{definitions.OIDCFlowClientCredentials}
	resource.Scopes = []string{"postfix:policy", "calendar"}
	resource.CustomScopes = []managedclient.CustomScope{
		{Name: "calendar", Description: "Calendar"},
		{Name: "postfix:policy", Description: "Postfix policy"},
	}

	if found := rules.Check(testClientID, &resource); len(found) != 0 {
		t.Fatalf("the client was refused: %+v", found)
	}

	if got := findingFields(rules.CheckAuthority(grantedScopes{definitions.ScopeConfigWrite}, &resource)); !slices.Equal(got, []string{"scopes[0]", "custom_scopes[1].name"}) {
		t.Fatalf("findings = %v, want scopes[0] and custom_scopes[1].name", got)
	}

	if got := rules.CheckAuthority(grantedScopes{definitions.ScopeConfigWrite, "postfix:policy"}, &resource); len(got) != 0 {
		t.Fatalf("a caller that holds the hook scope was refused: %+v", got)
	}
}

// findingFields returns the places the findings name, in their order.
func findingFields(found []managedclient.FieldError) []string {
	places := make([]string, 0, len(found))
	for _, finding := range found {
		places = append(places, finding.Field)
	}

	return places
}

// TestANativeApplicationSchemeTakesAnyForm pins parity with clients of the file for the redirect URIs of native
// applications: a scheme without a dot and a scheme that names a host, as mobile applications ship them, are
// valid, while the schemes a browser handles itself stay refused.
func TestANativeApplicationSchemeTakesAnyForm(t *testing.T) {
	configured := testConfig()
	configured.IDP.OIDC.ManagedClients.AllowedRedirectURIs = nil
	configured.IDP.OIDC.ManagedClients.AllowedPostLogoutRedirectURIs = nil

	rules := managedclient.NewRuleSet(configured)[config.DefaultTenantName]

	for _, uri := range []string{"oc://android.example.org", "arcane:/callback", "com.example.app:/callback"} {
		resource := validResource()
		resource.RedirectURIs = []string{uri}
		resource.PostLogoutRedirectURIs = []string{uri}

		if found := rules.Check(testClientID, &resource); len(found) != 0 {
			t.Fatalf("%s was refused: %+v", uri, found)
		}
	}

	for _, uri := range []string{
		"file:///etc/passwd", "FILESYSTEM:/x", "about:/blank", "blob:/x", "JaVaScRiPt:/x", "chrome://settings",
		"oc:", "oc://user@host/cb", "oc://host/cb#", "javascript:alert(1)", "mailto:user@example.org",
	} {
		resource := validResource()
		resource.RedirectURIs = []string{uri}

		if fields := findingFields(rules.Check(testClientID, &resource)); !slices.Equal(fields, []string{"redirect_uris[0]"}) {
			t.Fatalf("%s: findings = %v, want redirect_uris[0]", uri, fields)
		}
	}
}

// TestAResourceServerThatOnlyIntrospectsNeedsNoRedirect pins parity with clients of the file for a resource server
// that only introspects the tokens of other clients: a client of the authorization code grant without a redirect
// URI is valid. An authorization request of it fails, as for a client of the file, because it has no redirect URI
// to answer at; the create without any grant is pinned by TestAResourceServerCreatedWithoutGrantsAndRedirectsIsValid.
func TestAResourceServerThatOnlyIntrospectsNeedsNoRedirect(t *testing.T) {
	rules := managedclient.NewRuleSet(testConfig())[config.DefaultTenantName]
	resource := validResource()
	resource.RedirectURIs = nil
	resource.TokenIntrospection = &managedclient.TokenIntrospection{Clients: []string{"portal"}}

	if found := rules.Check(testClientID, &resource); len(found) != 0 {
		t.Fatalf("a resource server that only introspects was refused: %+v", found)
	}

	if client := rules.Build(testClientID, &resource); len(client.RedirectURIs) != 0 || !client.AllowsTokenIntrospection() {
		t.Fatalf("built client = redirects %v, introspection %t", client.RedirectURIs, client.AllowsTokenIntrospection())
	}
}
