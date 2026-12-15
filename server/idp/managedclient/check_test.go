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
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
)

const (
	testClientID = "app-one"
	otherTenant  = "customer"
)

// testConfig returns a configuration whose default tenant has managed clients on and one file client.
func testConfig() *config.FileSettings {
	return &config.FileSettings{IDP: managedclienttest.Identity(config.OIDCClient{ClientID: "portal", Name: "Portal"})}
}

// validResource returns a stored resource that keeps every rule of testConfig.
func validResource() managedclient.Resource {
	resource := managedclienttest.Confidential().Resource
	resource.TokenEndpointAuthMethod = config.AuthorityClientSecretBasicAuth
	resource.ClientSecretDigest = string(config.NewOIDCClientSecretDigest(strings.Repeat("s", managedclient.MinimumSecretLength)))

	return resource
}

// boundCase is one client held against the rules: valid, or refused for a field.
type boundCase struct {
	change   func(resource *managedclient.Resource)
	name     string
	clientID string
	field    string
}

// makePublic turns a confidential client into a valid public one.
func makePublic(resource *managedclient.Resource) {
	resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
	resource.ClientSecretDigest = ""
	resource.RequirePKCE = true
}

// boundCases lists a valid client of each form and every change that leaves a bound, with the field that is
// refused for it.
var boundCases = []boundCase{
	{name: "valid confidential client"},
	{name: "valid public client", change: makePublic},
	{name: "native client on the loopback host", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"http://127.0.0.1:49152/callback"}
	}},
	{name: "native client with a private-use scheme", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"com.example.app:/callback"}
	}},
	{name: "identifier with a slash", clientID: "a/b", field: "client_id"},
	{name: "identifier of a dynamic client", clientID: "dcr_abc", field: "client_id"},
	{name: "no redirect URI", change: func(r *managedclient.Resource) { r.RedirectURIs = nil }, field: "redirect_uris"},
	{name: "redirect outside the patterns", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"https://evil.example.test/callback"}
	}, field: "redirect_uris[0]"},
	{name: "redirect with a wildcard", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"https://app.example.test/*"}
	}, field: "redirect_uris[0]"},
	{name: "redirect with a fragment", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"https://app.example.test/callback#x"}
	}, field: "redirect_uris[0]"},
	{name: "redirect with a user", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"https://user@app.example.test/callback"}
	}, field: "redirect_uris[0]"},
	{name: "plain http to another host", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"http://app.example.test/callback"}
	}, field: "redirect_uris[0]"},
	{name: "redirect that climbs out of its path", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"https://app.example.test/a/../../callback"}
	}, field: "redirect_uris[0]"},
	{name: "repeated redirect", change: func(r *managedclient.Resource) {
		r.RedirectURIs = append(r.RedirectURIs, r.RedirectURIs[0])
	}, field: "redirect_uris[1]"},
	{name: "no scope", change: func(r *managedclient.Resource) { r.Scopes = nil }, field: "scopes"},
	{name: "scope of Nauthilus", change: func(r *managedclient.Resource) {
		r.Scopes = append(r.Scopes, definitions.ScopeNauthilusPrefix+"admin")
	}, field: "scopes[2]"},
	{name: "scope the provider does not know", change: func(r *managedclient.Resource) {
		r.Scopes = append(r.Scopes, "payroll")
	}, field: "scopes[2]"},
	{name: "offline access with the refresh grant", change: func(r *managedclient.Resource) {
		r.Scopes = append(r.Scopes, definitions.ScopeOfflineAccess)
	}},
	{name: "offline access without the refresh grant", change: func(r *managedclient.Resource) {
		r.Scopes = append(r.Scopes, definitions.ScopeOfflineAccess)
		r.GrantTypes = []string{definitions.OIDCFlowAuthorizationCode}
	}, field: "scopes[2]"},
	{name: "client credentials grant", change: func(r *managedclient.Resource) {
		r.GrantTypes = append(r.GrantTypes, "client_credentials")
	}, field: "grant_types[2]"},
	{name: "no authorization code grant", change: func(r *managedclient.Resource) {
		r.GrantTypes = []string{definitions.OIDCFlowRefreshToken}
	}, field: "grant_types"},
	{name: "confidential client without a secret", change: func(r *managedclient.Resource) {
		r.ClientSecretDigest = ""
	}, field: "client_secret"},
	{name: "digest that is none", change: func(r *managedclient.Resource) {
		r.ClientSecretDigest = "plain-text"
	}, field: "client_secret_digest"},
	{name: "public client with a secret", change: func(r *managedclient.Resource) {
		r.TokenEndpointAuthMethod = managedclient.AuthMethodNone
		r.RequirePKCE = true
	}, field: "client_secret"},
	{name: "public client without PKCE", change: func(r *managedclient.Resource) {
		makePublic(r)
		r.RequirePKCE = false
	}, field: "require_pkce"},
	{name: "key based authentication", change: func(r *managedclient.Resource) {
		r.TokenEndpointAuthMethod = "private_key_jwt"
	}, field: "token_endpoint_auth_method"},
	{name: "back-channel logout without a pattern", change: func(r *managedclient.Resource) {
		r.BackChannelLogoutURI = "https://app.example.test/logout"
	}, field: "backchannel_logout_uri"},
	{name: "front-channel logout over http", change: func(r *managedclient.Resource) {
		r.FrontChannelLogoutURI = "http://127.0.0.1:8080/callback"
	}, field: "frontchannel_logout_uri"},
	{name: "session flag without a front-channel URI", change: func(r *managedclient.Resource) {
		r.FrontChannelLogoutSessionRequired = true
	}, field: "frontchannel_logout_session_required"},
	{name: "post-logout redirect outside the patterns", change: func(r *managedclient.Resource) {
		r.PostLogoutRedirectURIs = []string{"https://evil.example.test/bye"}
	}, field: "post_logout_redirect_uris[0]"},
	{name: "unknown token type", change: func(r *managedclient.Resource) { r.AccessTokenType = "paseto" }, field: "access_token_type"},
	{name: "access token that lives too long", change: func(r *managedclient.Resource) {
		r.AccessTokenLifetime = 7200
	}, field: "access_token_lifetime"},
	{name: "negative refresh token lifetime", change: func(r *managedclient.Resource) {
		r.RefreshTokenLifetime = -1
	}, field: "refresh_token_lifetime"},
	{name: "required method that is not supported", change: func(r *managedclient.Resource) {
		r.RequireMFA = []string{"totp"}
		r.SupportedMFA = []string{"webauthn"}
	}, field: "require_mfa"},
	{name: "unknown supported method", change: func(r *managedclient.Resource) {
		r.SupportedMFA = []string{"carrier-pigeon"}
	}, field: "supported_mfa"},
	{name: "level no supported method reaches", change: func(r *managedclient.Resource) {
		r.RequiredMFALevel = 99
	}, field: "required_mfa_level"},
	{name: "name with a control character", change: func(r *managedclient.Resource) { r.Name = "a\nb" }, field: "name"},
}

// judge holds the client of the case against the rules and compares the first finding with the expected field.
func (c boundCase) judge(t *testing.T, rules *managedclient.Rules) {
	t.Helper()

	resource := validResource()
	if c.change != nil {
		c.change(&resource)
	}

	clientID := c.clientID
	if clientID == "" {
		clientID = testClientID
	}

	found := rules.Check(clientID, &resource)

	if c.field == "" {
		if len(found) > 0 {
			t.Fatalf("a valid client was refused: %v", found)
		}

		return
	}

	if len(found) == 0 || found[0].Field != c.field {
		t.Fatalf("findings = %v, want the first one for %q", found, c.field)
	}
}

// TestCheckAppliesTheBoundsOfTheFile holds a client against every rule: a valid one passes, and each change
// that leaves a bound is refused for the field that left it.
func TestCheckAppliesTheBoundsOfTheFile(t *testing.T) {
	rules := managedclient.NewRuleSet(testConfig())[config.DefaultTenantName]
	if rules == nil {
		t.Fatal("no rules for the default tenant")
	}

	for _, test := range boundCases {
		t.Run(test.name, func(t *testing.T) { test.judge(t, rules) })
	}
}

// TestCheckNeverRepeatsAValue pins that the reason of a refusal names a rule and no content of the client:
// reasons end up in logs and in the status every instance reports.
func TestCheckNeverRepeatsAValue(t *testing.T) {
	rules := managedclient.NewRuleSet(testConfig())[config.DefaultTenantName]

	const marker = "MARKER-9f3a"

	resource := validResource()
	resource.Name = marker + "\x00"
	resource.RedirectURIs = []string{"https://" + marker + ".example.test/cb", "ftp://" + marker}
	resource.PostLogoutRedirectURIs = []string{"https://" + marker + ".example.test/bye"}
	resource.Scopes = []string{marker}
	resource.GrantTypes = []string{marker}
	resource.TokenEndpointAuthMethod = marker
	resource.ClientSecretDigest = marker
	resource.FrontChannelLogoutURI = "https://" + marker
	resource.BackChannelLogoutURI = "https://" + marker
	resource.AccessTokenType = marker
	resource.RequireMFA = []string{marker}
	resource.SupportedMFA = []string{marker}

	found := rules.Check(marker+"/x", &resource)
	if len(found) < 10 {
		t.Fatalf("only %d findings for a client that breaks every rule: %v", len(found), found)
	}

	for _, finding := range found {
		if strings.Contains(finding.Error(), marker) {
			t.Errorf("a finding repeats a value of the client: %s", finding.Error())
		}
	}
}
