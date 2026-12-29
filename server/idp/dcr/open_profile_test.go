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
package dcr

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

const (
	openTestPrivateRedirect = "com.example.app:/callback"
	openTestScope           = "urn:ietf:params:oauth:scope:calendars"
	openTestSkippedScope    = "urn:ietf:params:oauth:scope:unknown"
)

// openTestPolicy returns a policy that registers new clients under the open profile.
func openTestPolicy() config.OIDCDynamicClientRegistrationConfig {
	return config.OIDCDynamicClientRegistrationConfig{
		Enabled:             true,
		Profile:             ProfileOpenClientV1,
		OptionalScopes:      []string{definitions.ScopeOfflineAccess, openTestScope, "openid"},
		AllowRefreshTokens:  true,
		AccessTokenLifetime: time.Hour,
	}
}

// openTestRequest returns a complete registration request of the open profile.
func openTestRequest() RegistrationRequest {
	return RegistrationRequest{
		RedirectURIs:            []string{"http://127.0.0.1/cb?from=login", openTestPrivateRedirect},
		TokenEndpointAuthMethod: "none",
		GrantTypes:              []string{GrantAuthorizationCode, GrantRefreshToken},
		ResponseTypes:           []string{ResponseTypeCode},
		ClientName:              "Calendar",
		Scope:                   openTestSkippedScope + " " + openTestScope,
		ClientURI:               "https://example.com/",
	}
}

func TestOpenProfileDecodesDescriptionAndIgnoresTheRest(t *testing.T) {
	body := `{"client_name":"Calendar","client_uri":"https://example.com/","logo_uri":"https://example.com/l.png",
		"tos_uri":"https://example.com/t","policy_uri":"https://example.com/p","contacts":["a@example.com"],
		"software_statement":"x","dpop_bound_access_tokens":true}`

	request, err := DecodeMetadata(strings.NewReader(body), ProfileOpenClientV1)
	if err != nil {
		t.Fatalf("DecodeMetadata() error = %v", err)
	}

	if request.ClientURI == "" || request.LogoURI == "" || request.TermsURI == "" || request.PolicyURI == "" {
		t.Fatalf("description lost: %+v", request)
	}

	if _, err = DecodeMetadata(strings.NewReader(`{"client_uri":7}`), ProfileOpenClientV1); err == nil {
		t.Fatal("a client_uri of the wrong type was accepted")
	}

	if _, err = DecodeMetadata(strings.NewReader(body), ProfileMailClientV1); err == nil {
		t.Fatal("the mail profile accepted the metadata of the open profile")
	}
}

func TestOpenProfileLeavesOutScopesThatAreNotOffered(t *testing.T) {
	metadata, err := BuildEffectiveMetadata(openTestRequest(), openTestPolicy())
	if err != nil {
		t.Fatalf("BuildEffectiveMetadata() error = %v", err)
	}

	if metadata.Scope != openTestScope+" offline_access" {
		t.Fatalf("scope = %q", metadata.Scope)
	}

	if metadata.ClientURI != "https://example.com/" || !slices.Equal(metadata.RedirectURIs, openTestRequest().RedirectURIs) {
		t.Fatalf("metadata = %+v", metadata)
	}
}

func TestOpenProfileRefusesIncompleteOrMisleadingMetadata(t *testing.T) {
	tests := map[string]func(*RegistrationRequest){
		"no name":                 func(r *RegistrationRequest) { r.ClientName = " " },
		"name reorders text":      func(r *RegistrationRequest) { r.ClientName = "Cal\u202eendar" },
		"no auth method":          func(r *RegistrationRequest) { r.TokenEndpointAuthMethod = "" },
		"secret":                  func(r *RegistrationRequest) { r.TokenEndpointAuthMethod = "client_secret_basic" },
		"no refresh grant":        func(r *RegistrationRequest) { r.GrantTypes = []string{GrantAuthorizationCode} },
		"no response type":        func(r *RegistrationRequest) { r.ResponseTypes = nil },
		"no scope":                func(r *RegistrationRequest) { r.Scope = "" },
		"no offered scope":        func(r *RegistrationRequest) { r.Scope = openTestSkippedScope + " offline_access" },
		"plain http page":         func(r *RegistrationRequest) { r.ClientURI = "http://example.com/" },
		"script as terms":         func(r *RegistrationRequest) { r.TermsURI = "javascript:alert(1)" },
		"page with user name":     func(r *RegistrationRequest) { r.PolicyURI = "https://bank.example@example.com/" },
		"logo with line feed":     func(r *RegistrationRequest) { r.LogoURI = "https://example.com/\n" },
		"software id not bounded": func(r *RegistrationRequest) { r.SoftwareID = strings.Repeat("x", 100_000) },
	}

	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			request := openTestRequest()
			change(&request)

			if _, err := BuildEffectiveMetadata(request, openTestPolicy()); err == nil || err.Code != "invalid_client_metadata" {
				t.Fatalf("BuildEffectiveMetadata() error = %#v, want invalid_client_metadata", err)
			}
		})
	}
}

func TestOpenProfileRedirectRules(t *testing.T) {
	accepted := []string{
		"http://127.0.0.1/", "http://[::1]/cb", "http://127.0.0.1/cb%20x?a=b", "com.example:/", "com.example.app:/cb?x=1",
		"Com.Example:/cb",
	}
	refused := []string{
		"", "http://127.0.0.1", "http://127.0.0.1:8080/", "http://localhost/", "http://127.0.0.1.example.com/",
		"http://127.0.0.1@example.com/", "https://example.com/cb", "http://example.com/", "example:/cb", "javascript:alert(1)",
		"com.example:/a/../b", "com.example:/cb#x", "com.example:/a b", "com.example:/\"", "com.example:", "z39.50:/x",
		"com.example;x:/cb", "web+com.example:/cb", "com..example:/cb", "vnd.ms.radio:/x",
	}

	for _, value := range accepted {
		if _, err := validateOpenRedirectURIs([]string{value}, 4, 200); err != nil {
			t.Errorf("%q was refused: %v", value, err.Description)
		}
	}

	for _, value := range refused {
		if _, err := validateOpenRedirectURIs([]string{value}, 4, 200); err == nil || err.Code != "invalid_redirect_uri" {
			t.Errorf("%q: error = %#v, want invalid_redirect_uri", value, err)
		}
	}
}

func TestMatchOpenRedirectURIAllowsOnlyAnAddedPort(t *testing.T) {
	registered := []string{"http://127.0.0.1/cb?x=1", "http://[::1]/", openTestPrivateRedirect}

	for _, value := range append([]string{"http://127.0.0.1:49152/cb?x=1", "http://[::1]:1/"}, registered...) {
		if !MatchOpenRedirectURI(registered, value) {
			t.Errorf("%q does not match", value)
		}
	}

	for _, value := range []string{
		"", "http://127.0.0.1:0/cb?x=1", "http://127.0.0.1:65536/cb?x=1", "http://127.0.0.1:/cb?x=1", "http://127.0.0.1:80",
		"http://127.0.0.1:80/cb", "http://127.0.0.1:+80/cb?x=1", "http://127.0.0.1:80@example.com/cb?x=1", "com.example.app:80/callback",
		"com.example.app:/callback2",
	} {
		if MatchOpenRedirectURI(registered, value) {
			t.Errorf("%q matches", value)
		}
	}
}

// openTestRecord returns a stored client of the open profile.
func openTestRecord(t *testing.T) *DynamicClientRecord {
	t.Helper()

	metadata, err := BuildEffectiveMetadata(openTestRequest(), openTestPolicy())
	if err != nil {
		t.Fatal(err)
	}

	return &DynamicClientRecord{
		EffectiveMetadata: metadata, ClientID: ClientIDPrefix + "open", Profile: ProfileOpenClientV1, ProfileVersion: 1,
		AccessTokenTTL: time.Hour, RefreshTokenTTL: 30 * 24 * time.Hour,
	}
}

func TestRuntimePolicyKeepsThePromisesOfTheOpenProfile(t *testing.T) {
	policy := openTestPolicy()
	policy.SkipConsent = true
	policy.AccessTokenType = "jwt"
	policy.RequiredScopes = []string{"openid"}

	client, err := NewRuntimePolicy(policy, config.DefaultMFAPolicyLevels()).Resolve(openTestRecord(t))
	if err != nil {
		t.Fatal(err)
	}

	if !client.IsOpenClient() || client.SkipConsent || client.AccessTokenType != "opaque" || client.AccessTokenLifetime != time.Hour {
		t.Fatalf("client = %+v", client)
	}

	if !slices.Contains(client.ImpliedScopes, definitions.ScopeOfflineAccess) || client.Information.Homepage != "https://example.com/" {
		t.Fatalf("client = %+v", client)
	}
}

func TestRuntimePolicyResolvesClientsOfEveryAcceptedProfile(t *testing.T) {
	policy := openTestPolicy()
	policy.RequiredScopes = []string{"openid"}
	policy.OptionalScopes = append(policy.OptionalScopes, "mail:imap", "mail:smtp")
	policy.RequiredMFALevel = 1
	mail := runtimePolicyTestRecord()

	if _, err := NewRuntimePolicy(policy, config.DefaultMFAPolicyLevels()).Resolve(mail); !errors.Is(err, ErrNotFound) {
		t.Fatalf("client of a profile that is no longer valid: %v", err)
	}

	policy.AcceptedProfiles = []string{ProfileMailClientV1}

	client, err := NewRuntimePolicy(policy, config.DefaultMFAPolicyLevels()).Resolve(mail)
	if err != nil || client.IsOpenClient() || client.AccessTokenLifetime != 15*time.Minute {
		t.Fatalf("client of an accepted profile = %+v, %v", client, err)
	}

	mail.Profile = "other"
	if _, err = NewRuntimePolicy(policy, config.DefaultMFAPolicyLevels()).Resolve(mail); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("unknown profile: %v", err)
	}
}
