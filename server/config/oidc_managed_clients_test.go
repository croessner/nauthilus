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

package config

import (
	"slices"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

// redirectPatternCases lists redirect URIs with the pattern they are held against and whether it admits them.
var redirectPatternCases = []struct {
	pattern string
	uri     string
	want    bool
}{
	{"https://app.example.com/callback", "https://app.example.com/callback", true},
	{"https://app.example.com/callback", "https://APP.example.com/callback", true},
	{"https://app.example.com/callback", "https://app.example.com/callback?tenant=a", true},
	{"https://app.example.com/callback", "https://app.example.com/callback/", false},
	{"https://app.example.com/callback", "http://app.example.com/callback", false},
	{"https://app.example.com/callback", "https://app.example.com:8443/callback", false},
	{"https://app.example.com/callback", "https://user@app.example.com/callback", false},
	{"https://app.example.com", "https://app.example.com/", true},
	{"https://app.example.com", "https://app.example.com", true},
	{"https://*.example.com/callback", "https://a.example.com/callback", true},
	{"https://*.example.com/callback", "https://a.b.example.com/callback", true},
	{"https://*.example.com/callback", "https://example.com/callback", false},
	{"https://*.example.com/callback", "https://evil.com/callback?.example.com", false},
	{"https://*.example.com/callback", "https://a.example.com.evil.com/callback", false},
	{"https://*.example.com/callback", "https://evil.com/.example.com/callback", false},
	{"https://app.example.com:*/callback", "https://app.example.com:8443/callback", true},
	{"https://app.example.com:*/callback", "https://app.example.com/callback", true},
	{"https://app.example.com:8443/callback", "https://app.example.com:8443/callback", true},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/one/callback", true},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/", true},
	{"https://app.example.com/apps/*", "https://app.example.com/apps", false},
	{"https://app.example.com/apps/*", "https://app.example.com/appsevil", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/../admin", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/%2e%2e/admin", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/a%2Fb", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/a%5Cb", false},
	{"http://127.0.0.1:*/callback", "http://127.0.0.1:49152/callback", true},
	{"http://[::1]:*/callback", "http://[::1]:49152/callback", true},
	{"http://[::1]:*/callback", "http://127.0.0.1:49152/callback", false},
	{"com.example.app:/oauth", "com.example.app:/oauth", true},
	{"com.example.app:/oauth", "com.example.app:/oauth/extra", false},
	{"com.example.app:/oauth", "com.example.app://host/oauth", false},
	{"com.example.app:/oauth", "com.example.app:oauth", false},
	{"https://app.example.com/callback", "://broken", false},
	// A host below a wildcard is a host name: nothing a lenient receiver could read as a separator.
	{"https://*.example.com/callback", "https://evil.com\uff0f.example.com/callback", false},
	{"https://*.example.com/callback", "https://evil.com\uff03.example.com/callback", false},
	{"https://*.example.com/callback", "https://evil.com%EF%BC%8F.example.com/callback", false},
	{"https://*.example.com/callback", "https://evil.com&.example.com/callback", false},
	{"https://*.example.com/callback", "https://evil.com;x.example.com/callback", false},
	{"https://*.example.com/callback", "https://-a.example.com/callback", false},
	{"https://*.example.com/callback", "https://a..example.com/callback", false},
	// A port, where one is given, is a port number.
	{"https://app.example.com:*/callback", "https://app.example.com:0/callback", false},
	{"https://app.example.com:*/callback", "https://app.example.com:99999/callback", false},
	// A path below a wildcard consists of plain segments.
	{"https://app.example.com/apps/*", "https://app.example.com/apps/one-1/two_2/three.3/~four", true},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/..;/admin", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/%252e%252e/admin", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps//evil.com", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/a b", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/a%00b", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/a%0d%0ab", false},
	{"https://app.example.com/apps/*", "https://app.example.com/apps/.../x", false},
}

// TestRedirectURIPatternsCompareParts pins what a pattern admits: a wildcard stays within its part of the URI.
func TestRedirectURIPatternsCompareParts(t *testing.T) {
	for _, test := range redirectPatternCases {
		pattern, err := ParseOIDCRedirectURIPattern(test.pattern)
		if err != nil {
			t.Fatalf("pattern %q does not parse: %v", test.pattern, err)
		}

		if got := pattern.Matches(test.uri); got != test.want {
			t.Errorf("pattern %q admits %q = %t, want %t", test.pattern, test.uri, got, test.want)
		}
	}
}

// TestRedirectURIPatternsHaveOneForm pins the pattern texts that are refused.
func TestRedirectURIPatternsHaveOneForm(t *testing.T) {
	for _, text := range []string{
		"", "app.example.com/callback", "https//app.example.com", "HTTPS!://app.example.com/callback",
		"https://*/callback", "https://app.*.com/callback", "https://*.*.example.com/callback", "https://*example.com/callback",
		"https://app.example.com/*/callback", "https://app.example.com/call*", "https://app.example.com/callback?x=*",
		"https://app.example.com/callback#fragment", "https://user@app.example.com/callback", "https://app.example.com:0/callback",
		"https://app.example.com:port/callback", "https://app.example.com:99999/callback", "https:///callback",
		"http://[127.0.0.1]:80/callback", "http://[::1/callback", "http://[*.example.com]/callback", "https://a:b:443/callback",
		"com.example.app:oauth", "https://app.example.com/call back", `https://app.example.com\callback`,
		// A pattern that no redirect URI can meet is a mistake of its author, not a bound.
		"https://example.com/../*", "https://example.com//*", "https://example.com/a%2fb/*",
		"https://a..b/cb", "https://*..example.com/cb", "https://example.com/ä", "https://example.com/a^b",
		"https://example.com/a{b}", "https://example.com/%zz",
	} {
		if _, err := ParseOIDCRedirectURIPattern(text); err == nil {
			t.Errorf("pattern %q parses, want it refused", text)
		}
	}
}

// managedClientSettings returns file settings whose managed clients are switched on with the given bounds.
func managedClientSettings(managed OIDCManagedClientsConfig) *FileSettings {
	managed.Enabled = true

	return &FileSettings{
		Storage: &StorageSection{Etcd: EtcdSection{Endpoints: []string{"etcd-0:2379"}}},
		IDP: &IDPSection{OIDC: OIDCConfig{
			Enabled:        true,
			Issuer:         "https://issuer.example.com",
			CustomScopes:   []Oauth2CustomScope{{Name: "mail"}},
			ManagedClients: managed,
		}},
	}
}

// TestManagedClientSettingsValidation pins what the bounds of managed clients refuse.
func TestManagedClientSettingsValidation(t *testing.T) {
	redirects := []string{"https://*.example.com/callback"}

	tests := map[string]struct {
		managed OIDCManagedClientsConfig
		change  func(*FileSettings)
		want    string
	}{
		"valid":                    {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects}},
		"valid with every bound":   {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, AllowedScopes: []string{"openid", "mail"}, AllowedGrantTypes: []string{"authorization_code"}, AllowedBackchannelLogoutURIs: redirects, DeletionGracePeriod: time.Hour}},
		"no redirect pattern":      {},
		"short grace for devices":  {managed: OIDCManagedClientsConfig{DeletionGracePeriod: 11 * time.Minute}, change: func(f *FileSettings) { f.IDP.OIDC.DeviceCodeExpiry = time.Hour }, want: "the lifetime of a device code"},
		"no device grant":          {managed: OIDCManagedClientsConfig{DeletionGracePeriod: 11 * time.Minute, AllowedGrantTypes: []string{"authorization_code"}}, change: func(f *FileSettings) { f.IDP.OIDC.DeviceCodeExpiry = time.Hour }},
		"broken redirect pattern":  {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: []string{"https://*/callback"}}, want: "allowed_redirect_uris[0]"},
		"broken logout pattern":    {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, AllowedPostLogoutRedirectURIs: []string{"nothing"}}, want: "allowed_post_logout_redirect_uris[0]"},
		"broken backchannel":       {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, AllowedBackchannelLogoutURIs: []string{"nothing"}}, want: "allowed_backchannel_logout_uris[0]"},
		"service grant":            {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, AllowedGrantTypes: []string{"client_credentials"}}},
		"device grant":             {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, AllowedGrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}}},
		"unknown grant":            {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, AllowedGrantTypes: []string{"password"}}, want: "allowed_grant_types[0]"},
		"unknown scope":            {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, AllowedScopes: []string{"calendar"}}, want: "is not supported by the provider"},
		"scope of Nauthilus":       {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, AllowedScopes: []string{definitions.ScopeAdmin}}},
		"negative lifetime":        {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, MaximumAccessTokenLifetime: -time.Second}, want: "maximum_access_token_lifetime' must not be negative"},
		"grace shorter than codes": {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects, DeletionGracePeriod: 10 * time.Minute}, want: "deletion_grace_period' must be at least 11m0s"},
		"without the store":        {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects}, change: func(f *FileSettings) { f.Storage = nil }, want: "needs the managed resource store"},
		"without the provider":     {managed: OIDCManagedClientsConfig{AllowedRedirectURIs: redirects}, change: func(f *FileSettings) { f.IDP.OIDC.Enabled = false }, want: "identity.oidc.enabled"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			settings := managedClientSettings(test.managed)
			if test.change != nil {
				test.change(settings)
			}

			assertValidationOutcome(t, settings.validateIDPOIDCManagedClients(), test.want)
		})
	}

	off := managedClientSettings(OIDCManagedClientsConfig{})
	off.IDP.OIDC.ManagedClients.Enabled = false

	assertValidationOutcome(t, off.validateIDPOIDCManagedClients(), "")
}

// TestManagedClientScopesAreEveryScopeTheProviderKnows pins the scopes a managed client may ask for when the
// file names none: the supported and custom scopes and every scope Nauthilus defines, its own included. Which of
// its own scopes a caller may hand on, the rule against escalation decides when the client is written.
func TestManagedClientScopesAreEveryScopeTheProviderKnows(t *testing.T) {
	oidc := &OIDCConfig{
		ScopesSupported: []string{"openid", "profile"},
		CustomScopes:    []Oauth2CustomScope{{Name: "mail"}},
	}

	got := oidc.ManagedClientScopes(nil)

	for _, want := range append([]string{"mail", "openid", "profile"}, definitions.BuiltinScopes()...) {
		if !slices.Contains(got, want) {
			t.Fatalf("scopes = %v, want %s among them", got, want)
		}
	}

	oidc.ManagedClients.AllowedScopes = []string{"openid"}

	if got := oidc.ManagedClientScopes(nil); !slices.Equal(got, []string{"openid"}) {
		t.Fatalf("scopes = %v, want the configured list", got)
	}
}

// TestStateOlderThanAManagedClientIsNotItsOwn pins the rule that keeps the tokens and consents of a deleted
// client from serving a client created later under the same identifier.
func TestStateOlderThanAManagedClientIsNotItsOwn(t *testing.T) {
	created := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	managed := &OIDCClient{Source: OIDCClientSourceManaged, ManagedSince: created}

	tests := map[string]struct {
		client   *OIDCClient
		issuedAt time.Time
		want     bool
	}{
		"issued after the client":     {managed, created.Add(time.Hour), true},
		"issued with the client":      {managed, created, true},
		"within the clock tolerance":  {managed, created.Add(-definitions.ManagedClientClockTolerance), true},
		"before the clock tolerance":  {managed, created.Add(-definitions.ManagedClientClockTolerance - time.Second), false},
		"without an issue time":       {managed, time.Time{}, false},
		"file client, any time":       {&OIDCClient{}, time.Time{}, true},
		"registered client, any time": {&OIDCClient{Source: OIDCClientSourceDCR}, created.Add(-time.Hour), true},
		"no client":                   {nil, created, false},
	}

	for name, test := range tests {
		if got := test.client.OwnsStateFrom(test.issuedAt); got != test.want {
			t.Errorf("%s: owns = %t, want %t", name, got, test.want)
		}
	}
}

// TestManagedClientsMayUseEveryGrantByDefault pins the grants a managed client may use when the file names
// none: every grant the provider supports.
func TestManagedClientsMayUseEveryGrantByDefault(t *testing.T) {
	got := OIDCManagedClientsConfig{}.GetAllowedGrantTypes()

	for _, want := range []string{
		definitions.OIDCFlowAuthorizationCode, definitions.OIDCFlowRefreshToken,
		definitions.OIDCFlowClientCredentials, definitions.OIDCGrantTypeDeviceCode,
	} {
		if !slices.Contains(got, want) {
			t.Fatalf("grant types = %v, want %s among them", got, want)
		}
	}
}

// TestHostScopesAreTheScopesOfHooks pins where the scopes of hooks come from: the scopes of Lua hooks and the
// required scopes of plugin hooks, each once and sorted.
func TestHostScopesAreTheScopesOfHooks(t *testing.T) {
	configured := &FileSettings{
		Lua: &LuaSection{Hooks: []LuaHooks{{Scopes: []string{"nauthilus:custom:mail-protocols"}}}},
		Plugins: &PluginsSection{Modules: []PluginModule{{Hooks: []PluginHookAuthorization{{
			RequiredScopes: []string{definitions.ScopeAdmin, "nauthilus:custom:postfix", "nauthilus:custom:mail-protocols"},
		}}}}},
	}

	want := []string{definitions.ScopeAdmin, "nauthilus:custom:mail-protocols", "nauthilus:custom:postfix"}
	if got := HostScopes(configured); !slices.Equal(got, want) {
		t.Fatalf("host scopes = %v, want %v", got, want)
	}
}

// TestAManagedBoundMayNameTheScopeOfAHook pins that allowed_scopes of managed clients may name a scope the
// operator requires at a hook, while a scope nobody names stays refused.
func TestAManagedBoundMayNameTheScopeOfAHook(t *testing.T) {
	oidc := &OIDCConfig{ScopesSupported: []string{"openid"}}
	oidc.ManagedClients.AllowedScopes = []string{"openid", "nauthilus:custom:postfix"}

	if err := validateOIDCManagedScopes(oidc, []string{"nauthilus:custom:postfix"}); err != nil {
		t.Fatalf("the scope of a hook was refused as a bound: %v", err)
	}

	if err := validateOIDCManagedScopes(oidc, nil); err == nil {
		t.Fatal("a scope no hook names was accepted as a bound")
	}
}

// TestLuaHookScopesAreScopeTokens pins that loading reads the scopes of a Lua hook as a plugin hook's: trimmed, so
// the hook compares the token the issuer hands out, and refused when an entry is empty or no scope token.
func TestLuaHookScopesAreScopeTokens(t *testing.T) {
	configured := &FileSettings{Lua: &LuaSection{Hooks: []LuaHooks{{
		Location: "/postfix", Method: "GET", Scopes: []string{" nauthilus:custom:postfix ", "nauthilus:custom:postfix"},
	}}}}

	if err := configured.validateLuaHooks(); err != nil {
		t.Fatalf("validateLuaHooks() = %v", err)
	}

	if got := configured.Lua.Hooks[0].Scopes; !slices.Equal(got, []string{"nauthilus:custom:postfix"}) {
		t.Fatalf("scopes = %q, want the trimmed token once", got)
	}

	for _, scopes := range [][]string{{""}, {"two words"}} {
		configured.Lua.Hooks[0].Scopes = scopes

		if err := configured.validateLuaHooks(); err == nil {
			t.Fatalf("scopes %q were accepted", scopes)
		}
	}
}

// TestAManagedBoundMeetsTheNormalizedScopeOfALuaHook pins the order of loading: the scopes of Lua hooks are
// normalized before the bounds of managed clients are held against them, so a bound may name the token of a hook
// whose configuration pads it.
func TestAManagedBoundMeetsTheNormalizedScopeOfALuaHook(t *testing.T) {
	configured := managedClientSettings(OIDCManagedClientsConfig{AllowedScopes: []string{"postfix:policy"}})
	configured.Lua = &LuaSection{Hooks: []LuaHooks{{Location: "/policy", Method: "POST", Scopes: []string{" postfix:policy "}}}}

	if err := configured.validate(); err != nil {
		t.Fatalf("validate() = %v", err)
	}
}
