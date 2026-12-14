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
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/secret"
	jsoniter "github.com/json-iterator/go"
	"gopkg.in/yaml.v3"
)

// clientSecretTestDigest is the digest form of clientSecretTestValue, as "printf %s ... | sha256sum" prints it.
const clientSecretTestDigest = "sha256:c4bbcb1fbec99d65bf59d85c8cb62ee2db963f0fe106f483d9afa73bd4e39a8a"

// emptyClientSecretTestDigest is the digest of an empty secret.
const emptyClientSecretTestDigest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// clientSecretTestValue is the secret behind the confidential clients of the client secret tests.
const clientSecretTestValue = "correct horse battery staple"

// clientSecretVerificationCase is one client with the secrets it accepts and refuses.
type clientSecretVerificationCase struct {
	client     *OIDCClient
	name       string
	accepted   []string
	refused    []string
	length     int
	hasSecret  bool
	lengthSeen bool
}

// clientSecretVerificationCases lists the forms in which a client holds a secret.
func clientSecretVerificationCases() []clientSecretVerificationCase {
	others := []string{"", "correct horse", clientSecretTestValue + " ", "CORRECT HORSE BATTERY STAPLE"}

	return []clientSecretVerificationCase{
		{name: "no client", refused: append([]string{clientSecretTestValue}, others...)},
		{name: "client without a secret", client: &OIDCClient{}, refused: append([]string{clientSecretTestValue}, others...)},
		{
			name:      "plain-text secret",
			client:    &OIDCClient{ClientSecret: secret.New(clientSecretTestValue)},
			accepted:  []string{clientSecretTestValue},
			refused:   others,
			hasSecret: true, length: len(clientSecretTestValue), lengthSeen: true,
		},
		{
			name:      "digest of the secret",
			client:    &OIDCClient{ClientSecretDigest: clientSecretTestDigest},
			accepted:  []string{clientSecretTestValue},
			refused:   append([]string{clientSecretTestDigest, strings.TrimPrefix(clientSecretTestDigest, "sha256:")}, others...),
			hasSecret: true,
		},
		{
			name:      "digest in upper-case digits",
			client:    &OIDCClient{ClientSecretDigest: "sha256:" + OIDCClientSecretDigest(strings.ToUpper(clientSecretTestDigest[7:]))},
			accepted:  []string{clientSecretTestValue},
			refused:   others,
			hasSecret: true,
		},
		{
			name:      "digest that differs in its last digit",
			client:    &OIDCClient{ClientSecretDigest: OIDCClientSecretDigest(clientSecretTestDigest[:len(clientSecretTestDigest)-1] + "b")},
			refused:   append([]string{clientSecretTestValue}, others...),
			hasSecret: true,
		},
		{
			name:      "digest that differs in its first digit",
			client:    &OIDCClient{ClientSecretDigest: OIDCClientSecretDigest("sha256:d" + clientSecretTestDigest[8:])},
			refused:   append([]string{clientSecretTestValue}, others...),
			hasSecret: true,
		},
		{
			name:      "both forms",
			client:    &OIDCClient{ClientSecret: secret.New(clientSecretTestValue), ClientSecretDigest: clientSecretTestDigest},
			refused:   append([]string{clientSecretTestValue}, others...),
			hasSecret: true,
		},
		{
			name:      "digest of an empty secret",
			client:    &OIDCClient{ClientSecretDigest: emptyClientSecretTestDigest},
			refused:   append([]string{clientSecretTestValue}, others...),
			hasSecret: true,
		},
		{
			name:      "value that is no digest",
			client:    &OIDCClient{ClientSecretDigest: clientSecretTestValue},
			refused:   append([]string{clientSecretTestValue}, others...),
			hasSecret: true,
		},
	}
}

// TestClientSecretVerification pins the one comparison of client secrets: only the secret of the client matches,
// and a client that holds none matches nothing, not even an empty secret.
func TestClientSecretVerification(t *testing.T) {
	for _, test := range clientSecretVerificationCases() {
		t.Run(test.name, func(t *testing.T) {
			if got := test.client.HasClientSecret(); got != test.hasSecret {
				t.Fatalf("HasClientSecret() = %v, want %v", got, test.hasSecret)
			}

			for _, presented := range test.accepted {
				if !test.client.VerifyClientSecret(presented) {
					t.Fatalf("VerifyClientSecret(%q) = false, want true", presented)
				}
			}

			for _, presented := range test.refused {
				if test.client.VerifyClientSecret(presented) {
					t.Fatalf("VerifyClientSecret(%q) = true, want false", presented)
				}
			}

			if length, seen := test.client.ClientSecretLength(); length != test.length || seen != test.lengthSeen {
				t.Fatalf("ClientSecretLength() = %d, %v; want %d, %v", length, seen, test.length, test.lengthSeen)
			}
		})
	}
}

// TestAClientIsPublicExactlyWhenItHoldsNoSecretOrDeclaresNone pins the reader that decides whether a presented
// secret is checked at all.
func TestAClientIsPublicExactlyWhenItHoldsNoSecretOrDeclaresNone(t *testing.T) {
	for _, test := range clientSecretVerificationCases() {
		if test.client == nil {
			continue
		}

		if got := test.client.IsPublicClient(); got == test.hasSecret {
			t.Fatalf("%s: IsPublicClient() = %v, want %v", test.name, got, !test.hasSecret)
		}

		declared := *test.client
		declared.TokenEndpointAuthMethod = oidcAuthMethodNone

		if !declared.IsPublicClient() {
			t.Fatalf("%s: a client that declares \"none\" is not public", test.name)
		}
	}
}

// TestNewOIDCClientSecretDigestIsThePlainSHA256 pins the digest form against a value computed outside the server,
// so a digest written by hand or by another tool is the one the server accepts.
func TestNewOIDCClientSecretDigestIsThePlainSHA256(t *testing.T) {
	if got := NewOIDCClientSecretDigest(clientSecretTestValue); got != clientSecretTestDigest {
		t.Fatalf("NewOIDCClientSecretDigest() = %q, want %q", string(got), clientSecretTestDigest)
	}

	if got := NewOIDCClientSecretDigest(""); got != emptyClientSecretTestDigest {
		t.Fatalf("NewOIDCClientSecretDigest(empty) = %q, want %q", string(got), emptyClientSecretTestDigest)
	}
}

// TestOIDCClientSecretDigestValidation pins which values a client may carry as its digest.
func TestOIDCClientSecretDigestValidation(t *testing.T) {
	digits := clientSecretTestDigest[7:]

	tests := []struct {
		name   string
		digest OIDCClientSecretDigest
		want   string
	}{
		{name: "digest", digest: clientSecretTestDigest},
		{name: "upper-case digits", digest: OIDCClientSecretDigest("sha256:" + strings.ToUpper(digits))},
		{name: "no prefix", digest: OIDCClientSecretDigest(digits), want: "must be"},
		{name: "another algorithm", digest: OIDCClientSecretDigest("sha512:" + digits), want: "must be"},
		{name: "upper-case prefix", digest: OIDCClientSecretDigest("SHA256:" + digits), want: "must be"},
		{name: "too short", digest: OIDCClientSecretDigest("sha256:" + digits[2:]), want: "must be"},
		{name: "too long", digest: OIDCClientSecretDigest("sha256:" + digits + "00"), want: "must be"},
		{name: "not hexadecimal", digest: OIDCClientSecretDigest("sha256:" + digits[:62] + "zz"), want: "must be"},
		{name: "surrounding space", digest: OIDCClientSecretDigest(" sha256:" + digits), want: "must be"},
		{name: "plain text", digest: clientSecretTestValue, want: "must be"},
		{name: "empty value", want: "must be"},
		{name: "digest of an empty secret", digest: emptyClientSecretTestDigest, want: "empty secret"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.digest.Validate()
			if test.want == "" {
				if err != nil {
					t.Fatalf("Validate() error = %v, want none", err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate() error = %v, want %q", err, test.want)
			}
		})
	}
}

// TestLoadingAcceptsOneFormOfAClientSecret pins the digest key of the file schema: a document with the digest
// loads, and one with both forms or an unusable digest does not. The rule sits in the validator list that the
// global section and every tenant share.
func TestLoadingAcceptsOneFormOfAClientSecret(t *testing.T) {
	const client = "      - {client_id: caller, redirect_uris: [https://x.test/cb]%s}\n"

	tests := []struct {
		name, fields, want string
	}{
		{name: "digest", fields: ", client_secret_digest: \"" + clientSecretTestDigest + "\""},
		{name: "plain text", fields: ", client_secret: \"" + clientSecretTestValue + "\""},
		{name: "neither"},
		{
			name:   "both forms",
			fields: ", client_secret: x, client_secret_digest: \"" + clientSecretTestDigest + "\"",
			want:   "field 'identity.oidc.clients[0].client_secret_digest' client_secret and client_secret_digest are mutually exclusive",
		},
		{
			name:   "no digest",
			fields: ", client_secret_digest: c4bbcb1f",
			want:   "field 'identity.oidc.clients[0].client_secret_digest' must be \"sha256:\"",
		},
		{
			name:   "digest of an empty secret",
			fields: ", client_secret_digest: \"" + emptyClientSecretTestDigest + "\"",
			want:   "field 'identity.oidc.clients[0].client_secret_digest' is the digest of an empty secret",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings, err := handleFileFromContent(t, tenancyBaseConfig(t)+"    clients:\n"+fmt.Sprintf(client, test.fields))
			if test.want != "" {
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("loading error = %v, want %q", err, test.want)
				}

				return
			}

			if err != nil {
				t.Fatalf("loading error = %v, want none", err)
			}

			loaded := &settings.GetIDP().OIDC.Clients[0]
			if got := loaded.VerifyClientSecret(clientSecretTestValue); got != (test.fields != "") {
				t.Fatalf("VerifyClientSecret() = %v after loading %q", got, test.name)
			}
		})
	}
}

// TestClientSecretDigestStaysOutOfLogsAndDumps pins that a digest is treated like a secret wherever a value is
// printed: a digest of a weak secret can be guessed offline.
func TestClientSecretDigestStaysOutOfLogsAndDumps(t *testing.T) {
	digits := clientSecretTestDigest[7:]
	section := &IDPSection{OIDC: OIDCConfig{Clients: []OIDCClient{{ClientID: "caller", ClientSecretDigest: clientSecretTestDigest}}}}
	client := section.OIDC.Clients[0]

	rendered := []string{
		section.String(),
		fmt.Sprintf("%+v", section),
		fmt.Sprintf("%+v", section.OIDC.Clients),
		fmt.Sprintf("%v %s %q %#v", client.ClientSecretDigest, client.ClientSecretDigest, client.ClientSecretDigest, client.ClientSecretDigest),
		slog.AnyValue(client.ClientSecretDigest).Resolve().String(),
	}

	rendered = append(rendered, encodedClientForms(t, client)...)

	for _, text := range rendered {
		if strings.Contains(text, digits) {
			t.Fatalf("the digest is printed: %s", text)
		}
	}

	SetConfigDumpPrintSensitiveValues(false)

	if !shouldRedactConfigDumpValue("identity.oidc.clients[0].client_secret_digest", clientSecretTestDigest) {
		t.Fatal("the configuration dump prints the digest")
	}

	if got := fmt.Sprint(OIDCClientSecretDigest("")); got != "" {
		t.Fatalf("an unset digest prints %q, want nothing", got)
	}
}

// encodedClientForms renders a client through the generic encoders a log handler or a careless caller may use.
func encodedClientForms(t *testing.T, client OIDCClient) []string {
	t.Helper()

	var logged bytes.Buffer

	slog.New(slog.NewJSONHandler(&logged, nil)).Info("client", "client", client, "pointer", &client)

	forms := []string{logged.String()}

	for name, marshal := range map[string]func(any) ([]byte, error){
		"json": json.Marshal, "jsoniter": jsoniter.ConfigFastest.Marshal, "yaml": yaml.Marshal,
	} {
		encoded, err := marshal(client)
		if err != nil {
			t.Fatalf("%s encoding of a client: %v", name, err)
		}

		forms = append(forms, string(encoded))
	}

	return forms
}

// TestATenantClientMayCarryADigest pins that the digest survives the way a tenant section is built from the
// document and that the shared rule reports a tenant client under the tenant.
func TestATenantClientMayCarryADigest(t *testing.T) {
	const tenant = "tenants:\n  acme:\n    domains: [a.test]\n    identity:\n      oidc:\n        issuer: https://a.test\n" +
		"        clients:\n          - {client_id: x, redirect_uris: [https://x.test/cb], client_secret_digest: \"%s\"}\n"

	settings, err := handleFileFromContent(t, tenancyBaseConfig(t)+fmt.Sprintf(tenant, clientSecretTestDigest))
	if err != nil {
		t.Fatalf("loading error = %v, want none", err)
	}

	acme, found := TenantsOf(settings).Lookup("acme")
	if !found || !acme.IDP().OIDC.Clients[0].VerifyClientSecret(clientSecretTestValue) {
		t.Fatalf("the tenant client does not accept the secret behind its digest (tenant found = %v)", found)
	}

	want := "tenants.acme: configuration errors: field 'identity.oidc.clients[0].client_secret_digest' is the digest of an empty secret"

	if _, err = handleFileFromContent(t, tenancyBaseConfig(t)+fmt.Sprintf(tenant, emptyClientSecretTestDigest)); err == nil ||
		!strings.Contains(err.Error(), want) {
		t.Fatalf("loading error = %v, want %q", err, want)
	}
}
