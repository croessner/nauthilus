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
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/go-viper/mapstructure/v2"
)

func TestOIDCDynamicClientRegistrationSecureDefaults(t *testing.T) {
	config := OIDCDynamicClientRegistrationConfig{}

	if got := config.GetProfile(); got != "mail-client-v1" {
		t.Fatalf("GetProfile() = %q, want mail-client-v1", got)
	}

	if got := config.GetProfileVersion(); got != 1 {
		t.Fatalf("GetProfileVersion() = %d, want 1", got)
	}

	if got := config.GetConsentMode(); got != "all_or_nothing" {
		t.Fatalf("GetConsentMode() = %q, want all_or_nothing", got)
	}

	if got := config.GetAccessTokenLifetime(); got != 15*time.Minute {
		t.Fatalf("GetAccessTokenLifetime() = %s, want 15m", got)
	}

	if got := config.GetRefreshTokenLifetime(); got != 30*24*time.Hour {
		t.Fatalf("GetRefreshTokenLifetime() = %s, want 720h", got)
	}

	limits := config.GetLimits()
	if limits.GetRequestBodyBytes() != 16_384 || limits.GetRedirectURIs() != 4 || limits.GetScopes() != 16 {
		t.Fatalf("GetLimits() returned unexpected request limits: %+v", limits)
	}

	lifecycle := config.GetLifecycle()
	if lifecycle.GetUnusedTTL() != 24*time.Hour || lifecycle.GetMaximumTTL() != 365*24*time.Hour {
		t.Fatalf("GetLifecycle() returned unexpected lifecycle defaults: %+v", lifecycle)
	}
}

func TestOIDCDynamicClientRegistrationStringRedactsSourceHMACKey(t *testing.T) {
	const sourceKey = "0123456789abcdef0123456789abcdef"

	config := OIDCDynamicClientRegistrationConfig{
		Enabled:       true,
		SourceHMACKey: secret.New(sourceKey),
	}

	got := config.String()
	if strings.Contains(got, sourceKey) {
		t.Fatal("String() exposed source_hmac_key")
	}

	if !strings.Contains(got, "SourceHMACKey:<hidden>") {
		t.Fatalf("String() = %q, want redacted source key marker", got)
	}
}

func TestValidateIDPOIDCDynamicClientRegistrationAcceptsValidProfile(t *testing.T) {
	settings := validOIDCDynamicClientRegistrationSettings()

	if err := settings.validateIDPOIDCDynamicClientRegistration(); err != nil {
		t.Fatalf("validateIDPOIDCDynamicClientRegistration() error = %v", err)
	}
}

func TestValidateIDPOIDCDynamicClientRegistrationAcceptsApplicationProfileDefaults(t *testing.T) {
	settings := validOIDCDynamicClientRegistrationSettings()
	settings.IDP.OIDC.CustomScopes = []Oauth2CustomScope{{Name: "roles"}}
	registration := &settings.IDP.OIDC.DynamicClientRegistration
	registration.OptionalScopes = []string{"offline_access", "profile", "roles"}
	registration.DefaultScopes = []string{"openid", "offline_access", "profile", "roles"}
	registration.ImpliedScopes = []string{"roles"}
	registration.AccessTokenType = "JWT"
	registration.IDTokenClaims = IDTokenClaims{Mappings: []OIDCClaimMapping{{Claim: "roles", Attribute: "memberOf", Type: "string_array"}}}

	if err := settings.validateIDPOIDCDynamicClientRegistration(); err != nil {
		t.Fatalf("validateIDPOIDCDynamicClientRegistration() error = %v", err)
	}

	if got := registration.GetAccessTokenType(); got != "jwt" {
		t.Fatalf("GetAccessTokenType() = %q, want normalized jwt", got)
	}
}

func TestOIDCDynamicClientRegistrationAccessTokenTypeDefaultsToOpaque(t *testing.T) {
	if got := (OIDCDynamicClientRegistrationConfig{}).GetAccessTokenType(); got != "opaque" {
		t.Fatalf("GetAccessTokenType() = %q, want opaque", got)
	}
}

func TestValidateIDPOIDCDynamicClientRegistrationDisabledHasNoRequirements(t *testing.T) {
	settings := &FileSettings{IDP: &IDPSection{}}

	if err := settings.validateIDPOIDCDynamicClientRegistration(); err != nil {
		t.Fatalf("validateIDPOIDCDynamicClientRegistration() error = %v", err)
	}
}

func TestValidateIDPOIDCDynamicClientRegistrationRejectsUnsafeProfiles(t *testing.T) { //nolint:funlen
	tests := []struct {
		mutate  func(*FileSettings)
		name    string
		wantErr string
	}{
		{
			name: "OIDC disabled",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.Enabled = false
			},
			wantErr: "identity.oidc.enabled",
		},
		{
			name: "non-HTTPS issuer",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.Issuer = "http://issuer.example.test"
			},
			wantErr: "identity.oidc.issuer",
		},
		{
			name: "issuer query",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.Issuer = "https://issuer.example.test?tenant=one"
			},
			wantErr: "identity.oidc.issuer",
		},
		{
			name: "unknown profile",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.Profile = "broad-native-v1"
			},
			wantErr: "identity.oidc.dynamic_client_registration.profile",
		},
		{
			name: "unknown profile version",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.ProfileVersion = 2
			},
			wantErr: "identity.oidc.dynamic_client_registration.profile_version",
		},
		{
			name: "short source key",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.SourceHMACKey = secret.New("too-short")
			},
			wantErr: "identity.oidc.dynamic_client_registration.source_hmac_key",
		},
		{
			name: "missing openid scope",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.RequiredScopes = []string{"profile"}
			},
			wantErr: "identity.oidc.dynamic_client_registration.required_scopes",
		},
		{
			name: "overlapping scopes",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.OptionalScopes = []string{"openid", "offline_access"}
			},
			wantErr: "identity.oidc.dynamic_client_registration.optional_scopes",
		},
		{
			name: "unsupported scope",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.OptionalScopes = []string{"offline_access", "mail:unknown"}
			},
			wantErr: "identity.oidc.dynamic_client_registration.optional_scopes",
		},
		{
			name: "invalid scope token",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.OptionalScopes = []string{"offline_access", "unicode-ä"}
			},
			wantErr: "identity.oidc.dynamic_client_registration.optional_scopes",
		},
		{
			name: "offline access required",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.RequiredScopes = []string{"openid", "offline_access"}
				settings.IDP.OIDC.DynamicClientRegistration.OptionalScopes = nil
			},
			wantErr: "identity.oidc.dynamic_client_registration.required_scopes",
		},
		{
			name: "refresh without offline access",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.OptionalScopes = []string{"profile"}
			},
			wantErr: "identity.oidc.dynamic_client_registration.optional_scopes",
		},
		{
			name: "offline access while refresh disabled",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.AllowRefreshTokens = false
			},
			wantErr: "identity.oidc.dynamic_client_registration.optional_scopes",
		},
		{
			name: "access token ceiling",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.AccessTokenLifetime = 16 * time.Minute
			},
			wantErr: "identity.oidc.dynamic_client_registration.access_token_lifetime",
		},
		{
			name: "refresh token ceiling",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.RefreshTokenLifetime = 31 * 24 * time.Hour
			},
			wantErr: "identity.oidc.dynamic_client_registration.refresh_token_lifetime",
		},
		{
			name: "invalid request limit",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.Limits.RequestBodyBytes = -1
			},
			wantErr: "identity.oidc.dynamic_client_registration.limits.request_body_bytes",
		},
		{
			name: "invalid lifecycle ordering",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.Lifecycle.InactivityTTL = 366 * 24 * time.Hour
			},
			wantErr: "identity.oidc.dynamic_client_registration.lifecycle.inactivity_ttl",
		},
		{
			name: "no RS256 signer",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.AutoKeyRotation = false
			},
			wantErr: "identity.oidc.signing_keys",
		},
		{
			name: "RS256 not advertised",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.IDTokenSigningAlgValuesSupported = []string{"EdDSA"}
			},
			wantErr: "identity.oidc.id_token_signing_alg_values_supported",
		},
		{
			name: "code response not advertised",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.ResponseTypesSupported = []string{"token"}
			},
			wantErr: "identity.oidc.response_types_supported",
		},
		{
			name: "public subject not advertised",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.SubjectTypesSupported = []string{"pairwise"}
			},
			wantErr: "identity.oidc.subject_types_supported",
		},
		{
			name: "none authentication not advertised",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.TokenEndpointAuthMethodsSupported = []string{"client_secret_basic"}
			},
			wantErr: "identity.oidc.token_endpoint_auth_methods_supported",
		},
		{
			name: "default scope outside allowlist",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.DefaultScopes = []string{"openid", "profile"}
			},
			wantErr: "identity.oidc.dynamic_client_registration.default_scopes",
		},
		{
			name: "duplicate default scope",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.DefaultScopes = []string{"openid", "openid"}
			},
			wantErr: "identity.oidc.dynamic_client_registration.default_scopes",
		},
		{
			name: "default scopes exceed scope limit",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.DefaultScopes = []string{"openid", "offline_access"}
				settings.IDP.OIDC.DynamicClientRegistration.Limits.Scopes = 1
			},
			wantErr: "identity.oidc.dynamic_client_registration.default_scopes",
		},
		{
			name: "implied scope outside allowlist",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.ImpliedScopes = []string{"profile"}
			},
			wantErr: "identity.oidc.dynamic_client_registration.implied_scopes",
		},
		{
			name: "implied offline access",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.ImpliedScopes = []string{"offline_access"}
			},
			wantErr: "identity.oidc.dynamic_client_registration.implied_scopes",
		},
		{
			name: "unknown access token type",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.DynamicClientRegistration.AccessTokenType = "paseto"
			},
			wantErr: "identity.oidc.dynamic_client_registration.access_token_type",
		},
		{
			name: "reserved static client prefix",
			mutate: func(settings *FileSettings) {
				settings.IDP.OIDC.Clients = []OIDCClient{{ClientID: "dcr_static-collision"}}
			},
			wantErr: "identity.oidc.clients[0].client_id",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings := validOIDCDynamicClientRegistrationSettings()
			test.mutate(settings)

			err := settings.validateIDPOIDCDynamicClientRegistration()
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("validateIDPOIDCDynamicClientRegistration() error = %v, want path containing %q", err, test.wantErr)
			}
		})
	}
}

// validOIDCDynamicClientRegistrationSettings returns a minimal valid native DCR profile.
func validOIDCDynamicClientRegistrationSettings() *FileSettings {
	return &FileSettings{
		IDP: &IDPSection{
			OIDC: OIDCConfig{
				Enabled:         true,
				Issuer:          "https://issuer.example.test",
				AutoKeyRotation: true,
				DynamicClientRegistration: OIDCDynamicClientRegistrationConfig{
					Enabled:            true,
					RequiredScopes:     []string{"openid"},
					OptionalScopes:     []string{"offline_access"},
					AllowRefreshTokens: true,
					SourceHMACKey:      secret.New("0123456789abcdef0123456789abcdef"),
				},
			},
		},
	}
}

func TestNativeLoopbackFormActionSources(t *testing.T) {
	tests := []struct {
		idp  *IDPSection
		name string
		want []string
	}{
		{name: "nil section", idp: nil, want: nil},
		{name: "nothing native", idp: &IDPSection{OIDC: OIDCConfig{Enabled: true, Clients: []OIDCClient{{RedirectURIs: []string{"https://app.example.test/cb"}}}}}, want: nil},
		{
			name: "dynamic registration",
			idp:  &IDPSection{OIDC: OIDCConfig{Enabled: true, DynamicClientRegistration: OIDCDynamicClientRegistrationConfig{Enabled: true}}},
			want: []string{"http://127.0.0.1:*"},
		},
		{
			name: "static loopback clients",
			idp: &IDPSection{OIDC: OIDCConfig{Enabled: true, Clients: []OIDCClient{
				{RedirectURIs: []string{"http://127.0.0.1", "http://localhost/cb", "https://127.0.0.1/cb"}},
				{RedirectURIs: []string{"http://[::1]:8080/cb", "http://127.0.0.1:1234"}},
			}}},
			// CSP cannot express IPv6 literals, so [::1] redirects contribute no source.
			want: []string{"http://127.0.0.1:*", "http://localhost:*"},
		},
		{
			name: "disabled OIDC",
			idp:  &IDPSection{OIDC: OIDCConfig{DynamicClientRegistration: OIDCDynamicClientRegistrationConfig{Enabled: true}}},
			want: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.idp.NativeLoopbackFormActionSources(); !slices.Equal(got, test.want) {
				t.Fatalf("NativeLoopbackFormActionSources() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestOIDCDynamicClientRegistrationProfileFlagsDefaultToFalse(t *testing.T) {
	tests := []struct {
		get     func(OIDCDynamicClientRegistrationConfig) bool
		enabled OIDCDynamicClientRegistrationConfig
		name    string
		output  string
	}{
		{
			name:    "skip_consent",
			get:     func(c OIDCDynamicClientRegistrationConfig) bool { return c.SkipConsent },
			enabled: OIDCDynamicClientRegistrationConfig{SkipConsent: true},
			output:  "SkipConsent:true",
		},
		{
			name:    "delayed_response",
			get:     func(c OIDCDynamicClientRegistrationConfig) bool { return c.DelayedResponse },
			enabled: OIDCDynamicClientRegistrationConfig{DelayedResponse: true},
			output:  "DelayedResponse:true",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.get(OIDCDynamicClientRegistrationConfig{}) {
				t.Fatalf("dynamic registration must keep %s disabled unless configured", test.name)
			}

			if !strings.Contains(test.enabled.String(), test.output) {
				t.Fatalf("String() must expose %s", test.name)
			}
		})
	}
}

func TestDynamicClientRegistrationMFAConfiguration(t *testing.T) {
	tests := []struct {
		name      string
		required  []string
		supported []string
		level     int
		wantErr   string
	}{
		{name: "enrollment", required: []string{"totp", "recovery_codes"}, level: 2},
		{name: "restricted methods", required: []string{"totp"}, supported: []string{"totp"}, level: 2},
		{name: "unsupported enrollment", required: []string{"totp"}, supported: []string{"webauthn"}, level: 2, wantErr: "require_mfa"},
		{name: "unreachable assurance", supported: []string{"recovery_codes"}, level: 2, wantErr: "required_mfa_level"},
		{name: "unknown required", required: []string{"sms"}, wantErr: "require_mfa"},
		{name: "unknown supported", supported: []string{"sms"}, wantErr: "supported_mfa"},
		{name: "duplicate required", required: []string{"totp", "totp"}, wantErr: "require_mfa"},
		{name: "duplicate supported", supported: []string{"totp", "totp"}, wantErr: "supported_mfa"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings := validOIDCDynamicClientRegistrationSettings()
			registration := &settings.IDP.OIDC.DynamicClientRegistration

			registration.RequiredMFALevel = test.level
			if err := mapstructure.Decode(map[string]any{"require_mfa": test.required, "supported_mfa": test.supported}, registration); err != nil {
				t.Fatal(err)
			}

			err := settings.validateIDPOIDCDynamicClientRegistration()
			if test.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("validation error = %v, want %s", err, test.wantErr)
			}
		})
	}
}

// openDynamicClientRegistrationSettings returns a minimal valid open profile.
func openDynamicClientRegistrationSettings() *FileSettings {
	settings := validOIDCDynamicClientRegistrationSettings()
	registration := &settings.IDP.OIDC.DynamicClientRegistration
	registration.Profile = OIDCDCRProfileOpenClientV1
	registration.RequiredScopes = nil
	registration.AccessTokenLifetime = time.Hour

	return settings
}

func TestValidateIDPOIDCDynamicClientRegistrationOpenProfile(t *testing.T) {
	disabled := func(registration *OIDCDynamicClientRegistrationConfig) { registration.Enabled = false }

	tests := []struct {
		change func(*OIDCDynamicClientRegistrationConfig)
		name   string
		want   string
	}{
		{name: "valid", change: func(*OIDCDynamicClientRegistrationConfig) {}},
		{name: "off", change: disabled},
		{name: "unknown profile", want: "profile", change: func(r *OIDCDynamicClientRegistrationConfig) { r.Profile = "open" }},
		{name: "unknown accepted profile", want: "accepted_profiles[0]", change: func(r *OIDCDynamicClientRegistrationConfig) {
			r.AcceptedProfiles = []string{"open"}
		}},
		{name: "accepted mail profile needs openid", want: "required_scopes", change: func(r *OIDCDynamicClientRegistrationConfig) {
			r.AcceptedProfiles = []string{OIDCDCRProfileMailClientV1}
		}},
		{name: "no consent", want: "skip_consent", change: func(r *OIDCDynamicClientRegistrationConfig) { r.SkipConsent = true }},
		{name: "no refresh tokens", want: "allow_refresh_tokens", change: func(r *OIDCDynamicClientRegistrationConfig) {
			r.AllowRefreshTokens, r.OptionalScopes = false, []string{"openid"}
		}},
		{name: "no offline access", want: "optional_scopes", change: func(r *OIDCDynamicClientRegistrationConfig) {
			r.OptionalScopes = []string{"openid"}
		}},
		{name: "short unused time", want: "lifecycle.unused_ttl", change: func(r *OIDCDynamicClientRegistrationConfig) {
			r.Lifecycle.UnusedTTL = 30 * time.Minute
		}},
		{name: "client ends before its login", want: "lifecycle.inactivity_ttl", change: func(r *OIDCDynamicClientRegistrationConfig) {
			r.Lifecycle.InactivityTTL = 24 * time.Hour
		}},
		{name: "short access tokens", want: "access_token_lifetime", change: func(r *OIDCDynamicClientRegistrationConfig) {
			r.AccessTokenLifetime = 9 * time.Minute
		}},
		{name: "long access tokens", want: "access_token_lifetime", change: func(r *OIDCDynamicClientRegistrationConfig) {
			r.AccessTokenLifetime = 61 * time.Minute
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings := openDynamicClientRegistrationSettings()
			test.change(&settings.IDP.OIDC.DynamicClientRegistration)

			err := settings.validateIDPOIDCDynamicClientRegistration()
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), oidcDCRPath+test.want)) {
				t.Fatalf("validateIDPOIDCDynamicClientRegistration() error = %v, want path %q", err, test.want)
			}
		})
	}
}

func TestOIDCDynamicClientRegistrationKeepsTheLifetimeOfTheMailProfile(t *testing.T) {
	registration := openDynamicClientRegistrationSettings().IDP.OIDC.DynamicClientRegistration

	if got := registration.GetAccessTokenLifetimeFor(OIDCDCRProfileMailClientV1); got != 15*time.Minute {
		t.Fatalf("mail profile = %s", got)
	}

	if got := registration.GetAccessTokenLifetimeFor(OIDCDCRProfileOpenClientV1); got != time.Hour {
		t.Fatalf("open profile = %s", got)
	}
}

func TestValidateOIDCResourceIndicatorAcceptsMailServerNames(t *testing.T) {
	for _, resource := range []string{"imap.example.com", "smtp.example.com", "https://dav.example.com/"} {
		if err := ValidateOIDCResourceIndicator(resource); err != nil {
			t.Errorf("%q was refused: %v", resource, err)
		}
	}

	for _, resource := range []string{"imap", "IMAP.example.com", "imap.example.com/", "imap..example.com", "-imap.example.com", ".example.com"} {
		if err := ValidateOIDCResourceIndicator(resource); err == nil {
			t.Errorf("%q was accepted", resource)
		}
	}
}
