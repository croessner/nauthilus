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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/idp/signing"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"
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

// testKeys are the public keys the key based clients of the tests register, in their PEM form.
type testKeys struct {
	rsa         string
	weakRSA     string
	longRSA     string
	exponentRSA string
	paddedRSA   string
	ed25519     string
}

// clientKeys generates the keys once for the package; an RSA key costs too much to make one per case.
var clientKeys = sync.OnceValue(func() testKeys {
	strong, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		panic(err)
	}

	edwards, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	// A key of an unusual shape needs no private half: the rules read the public one only.
	long := new(big.Int).SetBit(new(big.Int).Lsh(big.NewInt(1), 8192), 0, 1)

	return testKeys{
		rsa:         testpki.PublicKeyPEM(&strong.PublicKey),
		weakRSA:     testpki.PublicKeyPEM(&weak.PublicKey),
		longRSA:     testpki.PublicKeyPEM(&rsa.PublicKey{N: long, E: strong.E}),
		exponentRSA: testpki.PublicKeyPEM(&rsa.PublicKey{N: strong.N, E: 3}),
		paddedRSA:   paddedRSAKeyPEM(&strong.PublicKey),
		ed25519:     testpki.PublicKeyPEM(edwards),
	}
})

// paddedRSAKeyPEM returns an RSA public key whose encoding carries bytes behind the key itself. A parser reads
// the key and passes over the rest, so the form would let a caller store anything beside a key.
func paddedRSAKeyPEM(key *rsa.PublicKey) string {
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.NullRawValue},
		Key:       asn1.BitString{Bytes: append(x509.MarshalPKCS1PublicKey(key), "anything beside the key"...)},
	})
	if err != nil {
		panic(err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// withLooseEncoding returns a PEM key whose last base64 character carries bits no byte uses. A lenient
// decoder reads the same key from it, although the text is another one.
func withLooseEncoding(key string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

	last := strings.Index(key, "=") - 1

	return key[:last] + string(alphabet[strings.IndexByte(alphabet, key[last])|1]) + key[last+1:]
}

// makeKeyed turns a confidential client into a valid one that signs in with its RSA key.
func makeKeyed(resource *managedclient.Resource) {
	resource.TokenEndpointAuthMethod = config.AuthorityPrivateKeyJWTAuth
	resource.ClientSecretDigest = ""
	resource.ClientPublicKey = clientKeys().rsa
	resource.RequirePKCE = true
}

// keyed returns a change that makes a client key based and then alters it.
func keyed(alter func(resource *managedclient.Resource)) func(resource *managedclient.Resource) {
	return func(resource *managedclient.Resource) {
		makeKeyed(resource)
		alter(resource)
	}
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
	{name: "confidential client that names no method", change: func(r *managedclient.Resource) {
		r.TokenEndpointAuthMethod = ""
	}},
	{name: "client that names no method and holds no secret", change: func(r *managedclient.Resource) {
		r.TokenEndpointAuthMethod = ""
		r.ClientSecretDigest = ""
	}, field: "client_secret"},
	{name: "native client on the loopback host", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"http://127.0.0.1:49152/callback"}
	}},
	{name: "native client with a private-use scheme", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"com.example.app:/callback"}
	}},
	{name: "redirect to a local file", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"file:///etc/passwd"}
	}, field: "redirect_uris[0]"},
	{name: "redirect to plain http on another host", change: func(r *managedclient.Resource) {
		r.RedirectURIs = []string{"http://app.example.test/callback"}
	}, field: "redirect_uris[0]"},
	{name: "identifier with a slash", clientID: "a/b", field: "client_id"},
	{name: "identifier of a dynamic client", clientID: "dcr_abc", field: "client_id"},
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
	// A scope of Nauthilus lies within the default bound; who may hand it on, CheckAuthority decides.
	{name: "scope of Nauthilus", change: func(r *managedclient.Resource) {
		r.Scopes = append(r.Scopes, definitions.ScopeNauthilusPrefix+"admin")
	}},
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
		r.GrantTypes = append(r.GrantTypes, definitions.OIDCFlowClientCredentials)
	}},
	{name: "unknown grant", change: func(r *managedclient.Resource) {
		r.GrantTypes = append(r.GrantTypes, "password")
	}, field: "grant_types[2]"},
	{name: "no grant", change: func(r *managedclient.Resource) { r.GrantTypes = nil }, field: "grant_types"},
	{name: "service client without a redirect URI", change: func(r *managedclient.Resource) {
		r.GrantTypes = []string{definitions.OIDCFlowClientCredentials}
		r.RedirectURIs = nil
	}},
	{name: "service client that signs in with its key", change: keyed(func(r *managedclient.Resource) {
		r.GrantTypes = []string{definitions.OIDCFlowClientCredentials}
		r.RedirectURIs = nil
	})},
	{name: "device client without PKCE", change: func(r *managedclient.Resource) {
		makePublic(r)
		r.RequirePKCE = false
		r.RedirectURIs = nil
		r.GrantTypes = []string{definitions.OIDCGrantTypeDeviceCode, definitions.OIDCFlowRefreshToken}
	}},
	{name: "implied scope the client does not have", change: func(r *managedclient.Resource) {
		r.ImpliedScopes = []string{definitions.ScopeEmail}
	}, field: "implied_scopes[0]"},
	{name: "custom scope named like a scope of Nauthilus", change: func(r *managedclient.Resource) {
		r.CustomScopes = []managedclient.CustomScope{{Name: definitions.ScopeAdmin, Description: "Everything"}}
	}, field: "custom_scopes[0].name"},
	{name: "custom scope of the client's own", change: func(r *managedclient.Resource) {
		r.CustomScopes = []managedclient.CustomScope{{Name: "calendar", Description: "Calendar"}}
		r.Scopes = append(r.Scopes, "calendar")
	}},
	{name: "logout redirect outside the patterns", change: func(r *managedclient.Resource) {
		r.LogoutRedirectURI = "https://evil.example.test/bye"
	}, field: "logout_redirect_uri"},
	{name: "negative consent lifetime", change: func(r *managedclient.Resource) { r.ConsentTTL = -1 }, field: "consent_ttl"},
	{name: "a long list of grant types", change: func(r *managedclient.Resource) {
		r.GrantTypes = slices.Repeat([]string{definitions.OIDCFlowAuthorizationCode}, 9)
	}, field: "grant_types"},
	{name: "refresh grant without a grant that signs a user in", change: func(r *managedclient.Resource) {
		r.GrantTypes = []string{definitions.OIDCFlowRefreshToken}
		r.RedirectURIs = nil
	}, field: "grant_types[0]"},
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
	{name: "unknown authentication method", change: func(r *managedclient.Resource) {
		r.TokenEndpointAuthMethod = "tls_client_auth"
	}, field: "token_endpoint_auth_method"},
	{name: "valid key based client", change: makeKeyed},
	{name: "valid key based client with a named algorithm", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKeyAlgorithm = signing.AlgorithmRS256
	})},
	{name: "valid key based client with an Ed25519 key", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = clientKeys().ed25519
		r.ClientPublicKeyAlgorithm = signing.AlgorithmEdDSA
	})},
	{name: "key based client without a key", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = ""
	}), field: "client_public_key"},
	{name: "key based client with a secret", change: keyed(func(r *managedclient.Resource) {
		r.ClientSecretDigest = validResource().ClientSecretDigest
	}), field: "client_secret"},
	{name: "key based client without PKCE", change: keyed(func(r *managedclient.Resource) {
		r.RequirePKCE = false
	}), field: "require_pkce"},
	{name: "key that is no key", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
	}), field: "client_public_key"},
	{name: "key of another algorithm", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKeyAlgorithm = signing.AlgorithmEdDSA
	}), field: "client_public_key"},
	{name: "RSA key that is too short", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = clientKeys().weakRSA
	}), field: "client_public_key"},
	{name: "RSA key that is too long", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = clientKeys().longRSA
	}), field: "client_public_key"},
	{name: "RSA key with an unusual exponent", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = clientKeys().exponentRSA
	}), field: "client_public_key"},
	{name: "key followed by a private key", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey += "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	}), field: "client_public_key"},
	{name: "key followed by a second key", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey += clientKeys().ed25519
	}), field: "client_public_key"},
	{name: "text before the key", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = "key of the application\n" + r.ClientPublicKey
	}), field: "client_public_key"},
	{name: "key under another label", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = strings.ReplaceAll(r.ClientPublicKey, "PUBLIC KEY", "CERTIFICATE")
	}), field: "client_public_key"},
	{name: "key with PEM headers", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = strings.Replace(r.ClientPublicKey, "-----\n", "-----\nComment: anything\n\n", 1)
	}), field: "client_public_key"},
	{name: "valid key with line breaks of another platform", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = strings.ReplaceAll(r.ClientPublicKey, "\n", "\r\n")
	})},
	{name: "valid key on one line", change: keyed(func(r *managedclient.Resource) {
		body := strings.NewReplacer("-----BEGIN PUBLIC KEY-----", "", "-----END PUBLIC KEY-----", "", "\n", "").Replace(r.ClientPublicKey)
		r.ClientPublicKey = "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----"
	})},
	{name: "key in a loose base64 form", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = withLooseEncoding(clientKeys().ed25519)
		r.ClientPublicKeyAlgorithm = signing.AlgorithmEdDSA
	}), field: "client_public_key"},
	{name: "key with bytes behind it in its encoding", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = clientKeys().paddedRSA
	}), field: "client_public_key"},
	{name: "key behind white space no PEM file has", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey = "\u00a0\u2028\n" + r.ClientPublicKey
	}), field: "client_public_key"},
	{name: "key beyond the size bound", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKey += strings.Repeat("\n", 8192)
	}), field: "client_public_key"},
	{name: "algorithm the server does not verify", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKeyAlgorithm = "ES256"
	}), field: "client_public_key_algorithm"},
	{name: "algorithm in another spelling", change: keyed(func(r *managedclient.Resource) {
		r.ClientPublicKeyAlgorithm = "rs256"
	}), field: "client_public_key_algorithm"},
	{name: "secret based client with a key", change: func(r *managedclient.Resource) {
		r.ClientPublicKey = clientKeys().rsa
	}, field: "client_public_key"},
	{name: "public client with a key algorithm", change: func(r *managedclient.Resource) {
		makePublic(r)
		r.ClientPublicKeyAlgorithm = signing.AlgorithmRS256
	}, field: "client_public_key_algorithm"},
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
	resource.ClientPublicKey = marker
	resource.ClientPublicKeyAlgorithm = marker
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
