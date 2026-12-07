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

package identityproxye2e

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
)

const (
	// containerMaterialDir is the mount point of the generated certificates and keys inside the E2E containers.
	containerMaterialDir = "/etc/nauthilus/e2e/"
	// containerTemplateDir and containerResourceDir are the frontend asset paths of the E2E image.
	containerTemplateDir = "/usr/app/static/templates"
	containerResourceDir = "/usr/app/server/resources"
	// containerPluginDir holds the bundled native plugins of the E2E image.
	containerPluginDir = "/usr/local/lib/nauthilus/plugins"
	tenantBName        = "tenant-b"
	tenantBHost        = "tenant-b.example.test"
	tenantBIssuer      = "https://tenant-b.example.test:38080"
)

// containerMaterialPattern finds every generated material path a stack configuration references.
var containerMaterialPattern = regexp.MustCompile(regexp.QuoteMeta(containerMaterialDir) + `[A-Za-z0-9._/-]+`)

// containerPluginPattern finds every native plugin artifact a stack configuration references.
var containerPluginPattern = regexp.MustCompile(regexp.QuoteMeta(containerPluginDir) + `/[A-Za-z0-9._-]+`)

// TestStackConfigsPassServerValidation loads every Nauthilus configuration of the stack through the production
// config preparation, so listener, tenant and identity validation errors surface before a Compose run.
func TestStackConfigsPassServerValidation(t *testing.T) {
	for _, name := range []string{authorityConfig, edgeAConfig, edgeBConfig} {
		t.Run(name, func(t *testing.T) {
			prepareStackConfig(t, name)
		})
	}
}

// TestEdgeAServesNamedListenersAndTenant checks the effective listener and tenant topology of edge-a as the server
// materializes it.
func TestEdgeAServesNamedListenersAndTenant(t *testing.T) {
	cfg := prepareStackConfig(t, edgeAConfig)
	listeners := effectiveListenerRoles(cfg)

	assertListenerRoles(t, listeners, "public", "0.0.0.0:38080", []string{"idp", "auth", "health", "pprof"}, true)
	assertListenerRoles(t, listeners, "internal", "0.0.0.0:38084", []string{"metrics", "health"}, false)

	tenant, ok := config.TenantsOf(cfg).ForHost(tenantBHost + ":38080")
	if !ok || tenant.Name() != tenantBName {
		t.Fatalf("edge-a host %s resolves to %v, want tenant %s", tenantBHost, tenant, tenantBName)
	}

	identity := tenant.IDP()
	if identity.OIDC.Issuer != tenantBIssuer || identity.WebAuthn.RPID != tenantBHost {
		t.Fatalf("tenant-b issuer/rp_id = %q/%q", identity.OIDC.Issuer, identity.WebAuthn.RPID)
	}

	if len(identity.OIDC.Clients) != 1 || identity.OIDC.Clients[0].ClientID != "tenant-b-browser" {
		t.Fatalf("tenant-b clients = %v, want only tenant-b-browser", identity.OIDC.Clients)
	}

	if cfg.GetIDP().OIDC.Issuer == tenantBIssuer {
		t.Fatal("tenant-b must not change the default issuer")
	}
}

// TestLegacyEdgeAndAuthorityTopology checks that edge-b keeps the implicit single listener and that the authority
// knows the tenant edge-a forwards.
func TestLegacyEdgeAndAuthorityTopology(t *testing.T) {
	edgeB := prepareStackConfig(t, edgeBConfig)
	listeners := effectiveListenerRoles(edgeB)

	assertListenerRoles(t, listeners, config.DefaultHTTPListenerName, "0.0.0.0:38082",
		[]string{"idp", "auth", "metrics", "health", "pprof"}, true)

	if config.TenantsOf(edgeB).Len() != 0 {
		t.Fatal("edge-b must keep the default tenant only")
	}

	authority := prepareStackConfig(t, authorityConfig)

	tenant, ok := config.TenantsOf(authority).Lookup(tenantBName)
	if !ok {
		t.Fatalf("authority does not know tenant %s", tenantBName)
	}

	if backends := tenant.Backends(); len(backends) != 1 || backends[0].String() != "test" {
		t.Fatalf("authority tenant-b backends = %v, want [test]", backends)
	}
}

// effectiveListenerRoles indexes the effective HTTP listeners of a configuration by name.
func effectiveListenerRoles(cfg config.File) map[string]*config.HTTPListener {
	listeners := make(map[string]*config.HTTPListener)

	for _, listener := range cfg.GetServer().GetHTTPListeners() {
		listeners[listener.Name()] = listener
	}

	return listeners
}

// assertListenerRoles verifies the address, roles and TLS termination of one effective listener.
func assertListenerRoles(t *testing.T, listeners map[string]*config.HTTPListener, name string, address string,
	roles []string, tls bool,
) {
	t.Helper()

	listener, ok := listeners[name]
	if !ok {
		t.Fatalf("listener %q missing; got %d listeners", name, len(listeners))
	}

	if listener.Address() != address || listener.TLS().IsEnabled() != tls {
		t.Fatalf("listener %s = %s tls=%v, want %s tls=%v", name, listener.Address(), listener.TLS().IsEnabled(), address, tls)
	}

	if got := strings.Join(listener.Roles(), ","); got != strings.Join(roles, ",") {
		t.Fatalf("listener %s roles = %s, want %s", name, got, strings.Join(roles, ","))
	}
}

// prepareStackConfig rewrites the container paths of one stack configuration to local test material and runs the
// production config preparation on it.
func prepareStackConfig(t *testing.T, name string) config.File {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join(fixtureRoot(t), configDir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}

	materialDir := t.TempDir()
	pluginDir := t.TempDir()
	content := string(raw)

	writeStackMaterial(t, materialDir, containerMaterialPattern.FindAllString(content, -1))
	writePluginPlaceholders(t, pluginDir, containerPluginPattern.FindAllString(content, -1))

	repoRoot := filepath.Join(fixtureRoot(t), "..", "..")
	content = strings.NewReplacer(
		containerMaterialDir, materialDir+string(filepath.Separator),
		containerPluginDir, pluginDir,
		containerTemplateDir, filepath.Join(repoRoot, "static", "templates"),
		containerResourceDir, filepath.Join(repoRoot, "server", "resources"),
	).Replace(content)

	path := filepath.Join(t.TempDir(), name)
	if err = os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}

	previousPath, previousType := config.ConfigFilePath, config.ConfigFileType
	config.ConfigFilePath, config.ConfigFileType = path, "yaml"

	t.Cleanup(func() {
		config.ConfigFilePath, config.ConfigFileType = previousPath, previousType
	})

	cfg, err := config.PrepareFile()
	if err != nil {
		t.Fatalf("%s fails server validation: %v", name, err)
	}

	return cfg
}

// writePluginPlaceholders creates an empty file for every referenced plugin artifact. Config preparation only
// inspects artifacts; the loader that opens them runs at server start.
func writePluginPlaceholders(t *testing.T, pluginDir string, references []string) {
	t.Helper()

	for _, reference := range references {
		path := filepath.Join(pluginDir, filepath.Base(reference))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
}

// writeStackMaterial creates one RSA key and a matching self-signed certificate and stores them under every
// referenced material path: keys as PKCS#1, public keys as PKIX and certificates as X.509 PEM.
func writeStackMaterial(t *testing.T, materialDir string, references []string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	blocks := stackMaterialBlocks(t, key)

	for _, reference := range references {
		block, ok := blocks[filepath.Ext(reference)]
		if !ok {
			t.Fatalf("no test material for %s", reference)
		}

		path := filepath.Join(materialDir, strings.TrimPrefix(reference, containerMaterialDir))
		if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("create %s: %v", filepath.Dir(path), err)
		}

		if err = os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
}

// stackMaterialBlocks returns the PEM block of every material file extension for one key.
func stackMaterialBlocks(t *testing.T, key *rsa.PrivateKey) map[string]*pem.Block {
	t.Helper()

	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "split.example.test"},
		DNSNames:              []string{"split.example.test", tenantBHost, authorityName, "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	return map[string]*pem.Block{
		".key": {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)},
		".pub": {Type: "PUBLIC KEY", Bytes: public},
		".crt": {Type: "CERTIFICATE", Bytes: certificate},
	}
}
