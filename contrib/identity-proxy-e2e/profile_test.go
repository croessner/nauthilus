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
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	configDir                 = "config"
	authorityConfig           = "authority.yml"
	edgeAConfig               = "edge-a.yml"
	edgeBConfig               = "edge-b.yml"
	prometheusConfig          = "prometheus.yml"
	prometheusService         = "prometheus"
	prometheusJob             = "nauthilus"
	composeFile               = "docker-compose.yml"
	browserScript             = "scripts/browser-e2e.js"
	runScript                 = "scripts/run.sh"
	materialsScript           = "scripts/prepare-materials.sh"
	smokePlanFile             = "smoke-plan.yml"
	authorityName             = "authority"
	authorityData             = "authority-data"
	authorityGRPC             = "authority-grpc"
	authorityRedisAddr        = "authority-redis:6379"
	edgeData                  = "edge-data"
	edgeConfig                = "edge-config"
	edgeEtcdService           = "edge-etcd"
	edgeEtcdAddr              = "edge-etcd:2379"
	pluginReloadConfig        = "plugin-reload.yml"
	edgeRedisAddr             = "edge-redis:6379"
	edgeClusterID             = "edge-e2e"
	samlSPPublic              = "saml-sp-public"
	samlSPService             = "saml-sp"
	defaultSAMLLoginURL       = "https://localhost:39095/saml/login"
	samlSSOMalformedScenario  = "saml-sso-malformed-request-rejected"
	samlSLOAmbiguousScenario  = "saml-slo-ambiguous-payload-rejected"
	privateKeyJWT             = "private_key_jwt"
	redisBackend              = "redis"
	storageSection            = "storage"
	identitySection           = "identity"
	tls13Version              = "TLS1.3"
	openAPIManagementScenario = "openapi-management-cache-flush-async-status"
)

var requiredAuthorityScopes = []string{
	"nauthilus:authenticate",
	"nauthilus:security",
	"nauthilus:lookup_identity",
	"nauthilus:list_accounts",
	"nauthilus:mfa_read",
	"nauthilus:mfa_verify",
	"nauthilus:mfa_write",
	"nauthilus:webauthn_read",
	"nauthilus:webauthn_write",
	"nauthilus:app_password_read",
	"nauthilus:app_password_write",
	"nauthilus:attribute_read",
}

var requiredRemoteOperations = []string{
	"auth",
	"lookup_identity",
	"list_accounts",
	"mfa_read",
	"mfa_verify",
	"mfa_write",
	"webauthn_read",
	"webauthn_write",
	"app_password_read",
	"app_password_write",
	"attribute_read",
}

func TestSplitDeploymentProfileKeepsAuthorityAndEdgeSeparated(t *testing.T) {
	root := fixtureRoot(t)
	authority := loadYAML(t, filepath.Join(root, configDir, authorityConfig))
	edgeA := loadYAML(t, filepath.Join(root, configDir, edgeAConfig))
	edgeB := loadYAML(t, filepath.Join(root, configDir, edgeBConfig))

	assertRedisEndpoint(t, authority, authorityRedisAddr)
	assertRedisEndpoint(t, edgeA, edgeRedisAddr)
	assertRedisEndpoint(t, edgeB, edgeRedisAddr)
	assertEdgeRemoteOnly(t, edgeA, "edge-a")
	assertEdgeRemoteOnly(t, edgeB, "edge-b")
	assertAuthorityLocalOnly(t, authority)
	assertAuthorityBackendRefs(t, authority)
	assertAuthorityCallerTokenProfile(t, authority)
	assertEdgeBackchannelAuth(t, edgeA, "edge-a")
	assertEdgeBackchannelAuth(t, edgeB, "edge-b")
	assertEdgeHTTPProfile(t, edgeA, "edge-a")
	assertEdgeHTTPProfile(t, edgeB, "edge-b")
	assertEdgeAuthorityClient(t, edgeA, "edge-a")
	assertEdgeAuthorityClient(t, edgeB, "edge-b")
	assertWebAuthnProfile(t, authority, "authority", "authority.example.test")
	assertWebAuthnProfile(t, edgeA, "edge-a", "split.example.test")
	assertWebAuthnProfile(t, edgeB, "edge-b", "split.example.test")
	assertEdgeWebAuthnOrigins(t, edgeA, "edge-a")
	assertEdgeWebAuthnOrigins(t, edgeB, "edge-b")
	assertSharedEdgeState(t, edgeA, edgeB)
	assertOIDCTokenLifetimes(t, authority, "authority")
	assertOIDCTokenLifetimes(t, edgeA, "edge-a")
	assertOIDCTokenLifetimes(t, edgeB, "edge-b")
	assertEdgeNegativeOIDCClients(t, edgeA, "edge-a")
	assertEdgeNegativeOIDCClients(t, edgeB, "edge-b")
	assertRequiredMFAJourneyClient(t, edgeA, "edge-a")
	assertRequiredMFAJourneyClient(t, edgeB, "edge-b")
}

// assertAuthorityBackendRefs verifies that the split authority explicitly enables backend references.
func assertAuthorityBackendRefs(t *testing.T, cfg map[string]any) {
	t.Helper()

	backendRefs := mapping(cfg, "runtime", "servers", "grpc", "authority", "backend_refs")
	if !boolValue(backendRefs, "enabled") {
		t.Fatal("split authority must explicitly enable backend refs")
	}
}

func TestComposeNetworksPreventDirectCrossRedisAccess(t *testing.T) {
	root := fixtureRoot(t)
	compose := loadYAML(t, filepath.Join(root, composeFile))

	assertServiceNetworks(t, compose, "authority-redis", []string{authorityData})
	assertServiceNetworks(t, compose, "edge-redis", []string{edgeData})
	assertServiceNetworks(t, compose, "authority", []string{authorityData, authorityGRPC})
	assertServiceNetworks(t, compose, "edge-a", []string{edgeData, edgeConfig, authorityGRPC})
	assertServiceNetworks(t, compose, "edge-b", []string{edgeData, edgeConfig, authorityGRPC})
	assertServiceNetworks(t, compose, samlSPService, []string{edgeData, samlSPPublic})
	assertServicePorts(t, compose, "authority", []string{"127.0.0.1:38081:38081", "127.0.0.1:39444:39444"})
	assertServicePorts(t, compose, samlSPService, []string{"127.0.0.1:39095:39095"})
	assertServiceNetworks(t, compose, "plugin-reload-redis", []string{"plugin-reload-data"})
	assertServiceNetworks(t, compose, "plugin-reload", []string{"plugin-reload-data", "plugin-reload-public"})
	assertServicePorts(t, compose, "plugin-reload", []string{"127.0.0.1:38083:38083"})
	assertServiceNetworks(t, compose, prometheusService, []string{edgeData, authorityGRPC})
	assertServicePorts(t, compose, prometheusService, []string{"127.0.0.1:39090:9090"})
}

// TestManagedStoreBelongsToTheEdgesOnly pins the topology of the managed resource store: its etcd sits on a
// network of its own that only the two edges join, publishes no host port, and is configured on both edges and
// on no other instance, so every run also proves that an instance without the section needs no etcd.
func TestManagedStoreBelongsToTheEdgesOnly(t *testing.T) {
	root := fixtureRoot(t)
	compose := loadYAML(t, filepath.Join(root, composeFile))

	assertServiceNetworks(t, compose, edgeEtcdService, []string{edgeConfig})

	if ports := sequence(compose, "services", edgeEtcdService, "ports"); len(ports) != 0 {
		t.Errorf("%s publishes %v, want no host port", edgeEtcdService, ports)
	}

	if !boolValue(mapping(compose, "networks", edgeConfig), "internal") {
		t.Errorf("network %s must be internal", edgeConfig)
	}

	for name := range mapping(compose, "services") {
		joins := slices.Contains(serviceNetworks(compose, name), edgeConfig)
		if want := name == "edge-a" || name == "edge-b" || name == edgeEtcdService; joins != want {
			t.Errorf("service %s on network %s = %v, want %v", name, edgeConfig, joins, want)
		}
	}

	for _, name := range []string{edgeAConfig, edgeBConfig} {
		etcd := mapping(loadYAML(t, filepath.Join(root, configDir, name)), storageSection, "etcd")
		if endpoints := sequence(etcd, "endpoints"); !slices.Equal(endpoints, []string{edgeEtcdAddr}) {
			t.Errorf("%s storage.etcd.endpoints = %v, want [%s]", name, endpoints, edgeEtcdAddr)
		}
	}

	for _, name := range []string{authorityConfig, pluginReloadConfig} {
		storage := mapping(loadYAML(t, filepath.Join(root, configDir, name)), storageSection)
		if _, configured := storage["etcd"]; configured {
			t.Errorf("%s configures storage.etcd, want an instance without managed resources", name)
		}
	}
}

// TestManagedKindsHaveOneSetOfBoundsOnBothEdges pins what the checks of managed resources rely on. Both edges
// read one store, so a resource that one edge accepts must be valid on the other: every managed kind is on with
// the same bounds on both.
func TestManagedKindsHaveOneSetOfBoundsOnBothEdges(t *testing.T) {
	root := fixtureRoot(t)

	for kind, path := range map[string][]string{
		"managed clients":           {"identity", "oidc", "managed_clients"},
		"managed service providers": {"identity", "saml", "managed_service_providers"},
		"managed lists":             {"auth", "controls", "managed_lists"},
	} {
		t.Run(kind, func(t *testing.T) {
			bounds := map[string]map[string]any{}

			for _, name := range []string{edgeAConfig, edgeBConfig} {
				bounds[name] = mapping(loadYAML(t, filepath.Join(root, configDir, name)), path...)

				if !boolValue(bounds[name], "enabled") {
					t.Errorf("%s has %s off", name, kind)
				}
			}

			if !reflect.DeepEqual(bounds[edgeAConfig], bounds[edgeBConfig]) {
				t.Errorf("%s bounds differ: %v on edge-a, %v on edge-b", kind, bounds[edgeAConfig], bounds[edgeBConfig])
			}
		})
	}
}

// TestBothEdgesKnowTheManagedClientOperator pins that both edges know the synthetic operator with JWT service
// tokens, so that either can issue the service token the checks carry to the other edge; that form is the one
// the validity rule of managed clients must not touch.
func TestBothEdgesKnowTheManagedClientOperator(t *testing.T) {
	const operator = "split-e2e-config"

	root := fixtureRoot(t)

	for _, name := range []string{edgeAConfig, edgeBConfig} {
		oidc := mapping(loadYAML(t, filepath.Join(root, configDir, name)), "identity", "oidc")

		if !slices.ContainsFunc(sequenceMaps(oidc, "clients"), func(client map[string]any) bool {
			return client["client_id"] == operator && client["access_token_type"] == "jwt"
		}) {
			t.Errorf("%s lacks the operator client %s with JWT access tokens", name, operator)
		}
	}
}

// TestPrometheusDiagnosticsSourceIsWired pins the metrics half of the operational diagnostics check: Prometheus scrapes
// the authority and both edges under the one job the edge-a diagnostics selector names, and the synthetic support
// console may read the diagnostics.
func TestPrometheusDiagnosticsSourceIsWired(t *testing.T) {
	root := fixtureRoot(t)
	edgeA := loadYAML(t, filepath.Join(root, configDir, edgeAConfig))
	scrape := loadYAML(t, filepath.Join(root, configDir, prometheusConfig))

	source := mapping(edgeA, "observability", "diagnostics", "operations", "sources", "prometheus")
	operations := mapping(edgeA, "observability", "diagnostics", "operations")

	if !boolValue(operations, "enabled") || !boolValue(source, "enabled") || scalar(source, "url") != "http://prometheus:9090" ||
		scalar(source, "instance_label") != "instance" || scalar(mapping(source, "selector"), "job") != prometheusJob {
		t.Fatalf("edge-a diagnostics prometheus source = %v", source)
	}

	targets := map[string]bool{}

	jobs, _ := scrape["scrape_configs"].([]any)
	for _, raw := range jobs {
		job, _ := raw.(map[string]any)
		if job["job_name"] != prometheusJob {
			t.Fatalf("scrape job = %v, want only %s", job["job_name"], prometheusJob)
		}

		groups, _ := job["static_configs"].([]any)
		for _, rawGroup := range groups {
			group, _ := rawGroup.(map[string]any)
			labels, _ := group["labels"].(map[string]any)
			targets[scalar(labels, "instance")] = true
		}
	}

	for _, instance := range []string{authorityName, "edge-a", "edge-b"} {
		if !targets[instance] {
			t.Errorf("prometheus does not scrape %s: %v", instance, targets)
		}
	}

	if !slices.Contains(clientScopes(t, edgeA, "split-e2e-support"), "nauthilus:operations_read") {
		t.Error("the synthetic support console must carry nauthilus:operations_read")
	}
}

// TestSupportConsoleCarriesItsSecretAsADigest pins the client behind the oidc-client-secret-digest scenario and
// every history and diagnostics check: its configuration holds the digest form only, so each of them proves that
// a client authenticates with the secret behind a digest.
func TestSupportConsoleCarriesItsSecretAsADigest(t *testing.T) {
	root := fixtureRoot(t)
	client := oidcClient(t, loadYAML(t, filepath.Join(root, configDir, edgeAConfig)), "split-e2e-support")

	if digest, _ := client["client_secret_digest"].(string); !strings.HasPrefix(digest, "sha256:") {
		t.Errorf("client_secret_digest = %q, want a sha256 digest", digest)
	}

	if _, plain := client["client_secret"]; plain {
		t.Error("the synthetic support console must not carry client_secret next to its digest")
	}
}

// clientScopes returns the scopes of one configured OIDC client.
func clientScopes(t *testing.T, cfg map[string]any, clientID string) []string {
	t.Helper()

	return sequence(oidcClient(t, cfg, clientID), "scopes")
}

// oidcClient returns one configured OIDC client.
func oidcClient(t *testing.T, cfg map[string]any, clientID string) map[string]any {
	t.Helper()

	clients, _ := mapping(cfg, identitySection, "oidc")["clients"].([]any)
	for _, raw := range clients {
		client, _ := raw.(map[string]any)
		if client["client_id"] == clientID {
			return client
		}
	}

	t.Fatalf("no OIDC client %q", clientID)

	return nil
}

// TestEdgeListenerAndTenantProfile pins the listener and tenant topology of the stack: edge-a splits its public and
// internal listeners and serves the named tenant tenant-b, the authority knows that tenant, and edge-b keeps the
// legacy single listener without tenants.
func TestEdgeListenerAndTenantProfile(t *testing.T) {
	root := fixtureRoot(t)
	edgeA := loadYAML(t, filepath.Join(root, configDir, edgeAConfig))
	edgeB := loadYAML(t, filepath.Join(root, configDir, edgeBConfig))
	authority := loadYAML(t, filepath.Join(root, configDir, authorityConfig))

	assertEdgeAListeners(t, edgeA)
	assertEdgeATenant(t, edgeA)
	assertAuthorityTenant(t, authority)

	if mapping(edgeB, "runtime", "servers", "http", "listeners") != nil || mapping(edgeB, "tenants") != nil {
		t.Fatal("edge-b must keep the legacy single listener without tenants")
	}

	if scalar(edgeB, "runtime", "servers", "http", "address") != "0.0.0.0:38082" {
		t.Fatalf("edge-b address = %q", scalar(edgeB, "runtime", "servers", "http", "address"))
	}

	assertEdgeAMetricsScrape(t, loadYAML(t, filepath.Join(root, configDir, prometheusConfig)))
	assertServicePorts(t, loadYAML(t, filepath.Join(root, composeFile)), "edge-a",
		[]string{"127.0.0.1:38080:38080", "127.0.0.1:38084:38084"})
	assertFileMarkers(t, filepath.Join(root, browserScript), "browser script", []string{
		"'tenant-b.example.test'", "runTenantIsolationChecks", "runListenerRoleChecks", "loopbackFetch", tenantBIssuer,
	})
	assertFileMarkers(t, filepath.Join(root, runScript), "run script", []string{"http://127.0.0.1:38084/ping"})
	assertFileMarkers(t, filepath.Join(root, materialsScript), "material script", []string{
		`TENANT_B_HOST="tenant-b.example.test"`, "DNS.2 = ${TENANT_B_HOST}", "edge-tenant-b-oidc-signing.key",
	})
}

// assertEdgeAListeners verifies the public TLS listener and the plain internal metrics listener of edge-a.
func assertEdgeAListeners(t *testing.T, cfg map[string]any) {
	t.Helper()

	httpServer := mapping(cfg, "runtime", "servers", "http")
	if _, exists := httpServer["address"]; exists || mapping(httpServer, "tls") != nil {
		t.Fatal("edge-a must not set the top-level HTTP address or TLS next to named listeners")
	}

	listeners := mapping(httpServer, "listeners")
	if !reflect.DeepEqual(sortedMapKeys(listeners), []string{"internal", "public"}) {
		t.Fatalf("edge-a listeners = %v, want internal and public", sortedMapKeys(listeners))
	}

	for name, want := range map[string]struct {
		address string
		roles   []string
		tls     bool
	}{
		"public":   {address: "0.0.0.0:38080", roles: []string{"idp", "auth", "health", "pprof"}, tls: true},
		"internal": {address: "0.0.0.0:38084", roles: []string{"metrics", "health"}},
	} {
		listener := mapping(listeners, name)
		if scalar(listener, "address") != want.address || !reflect.DeepEqual(sequence(listener, "roles"), want.roles) ||
			boolValue(mapping(listener, "tls"), "enabled") != want.tls {
			t.Fatalf("edge-a listener %s = %v, want %+v", name, listener, want)
		}
	}
}

// assertEdgeATenant verifies the identity and auth settings of tenant-b on edge-a and that its client stays out of
// the default tenant.
func assertEdgeATenant(t *testing.T, cfg map[string]any) {
	t.Helper()

	tenant := mapping(cfg, "tenants", tenantBName)
	if !reflect.DeepEqual(sequence(tenant, "domains"), []string{tenantBHost}) {
		t.Fatalf("edge-a tenant-b domains = %v", sequence(tenant, "domains"))
	}

	oidc := mapping(tenant, identitySection, "oidc")
	if scalar(oidc, "issuer") != tenantBIssuer {
		t.Fatalf("edge-a tenant-b issuer = %q, want %s", scalar(oidc, "issuer"), tenantBIssuer)
	}

	keys := sequenceMaps(oidc, "signing_keys")
	if len(keys) != 1 || scalar(keys[0], "key_file") != "/etc/nauthilus/e2e/keys/edge-tenant-b-oidc-signing.key" {
		t.Fatalf("edge-a tenant-b signing keys = %v", keys)
	}

	findClient(t, sequenceMaps(oidc, "clients"), "tenant-b-browser")

	if scalar(tenant, identitySection, "webauthn", "rp_id") != tenantBHost || scalar(tenant, identitySection, "totp_issuer") == "" {
		t.Fatalf("edge-a tenant-b needs its own WebAuthn relying party and TOTP issuer: %v", mapping(tenant, identitySection))
	}

	if !reflect.DeepEqual(sequence(tenant, "auth", "backends", "order"), []string{"remote"}) {
		t.Fatalf("edge-a tenant-b backend order = %v, want [remote]", sequence(tenant, "auth", "backends", "order"))
	}

	for _, client := range sequenceMaps(cfg, identitySection, "oidc", "clients") {
		if scalar(client, "client_id") == "tenant-b-browser" {
			t.Fatal("the tenant-b client must not be a default-tenant client")
		}
	}
}

// assertAuthorityTenant verifies that the authority knows tenant-b with its local backend and the edge client.
func assertAuthorityTenant(t *testing.T, cfg map[string]any) {
	t.Helper()

	tenant := mapping(cfg, "tenants", tenantBName)
	if !reflect.DeepEqual(sequence(tenant, "auth", "backends", "order"), []string{"test"}) {
		t.Fatalf("authority tenant-b backend order = %v, want [test]", sequence(tenant, "auth", "backends", "order"))
	}

	findClient(t, sequenceMaps(tenant, identitySection, "oidc", "clients"), "tenant-b-browser")
}

// assertEdgeAMetricsScrape verifies that Prometheus scrapes edge-a on its plain internal listener.
func assertEdgeAMetricsScrape(t *testing.T, scrape map[string]any) {
	t.Helper()

	jobs, _ := scrape["scrape_configs"].([]any)
	for _, raw := range jobs {
		job, _ := raw.(map[string]any)
		for _, group := range sequenceMaps(job, "static_configs") {
			if scalar(group, "labels", "instance") != "edge-a" {
				continue
			}

			if !reflect.DeepEqual(sequence(group, "targets"), []string{"edge-a:38084"}) ||
				scalar(group, "labels", "__scheme__") != "http" {
				t.Fatalf("edge-a scrape target = %v", group)
			}

			return
		}
	}

	t.Fatal("prometheus does not scrape edge-a")
}

func TestSmokePlanCoversPositiveNegativeAndContinuityChecks(t *testing.T) {
	root := fixtureRoot(t)
	plan := loadYAML(t, filepath.Join(root, smokePlanFile))

	got := stringSet(sequence(plan, "scenarios"))
	assertSmokePlanScenarios(t, got, requiredSmokePlanScenarios())
}

// assertSmokePlanScenarios verifies that all required smoke scenarios are present.
func assertSmokePlanScenarios(t *testing.T, got map[string]bool, required []string) {
	t.Helper()

	for _, scenario := range required {
		if !got[scenario] {
			t.Fatalf("smoke plan missing scenario %q; got %v", scenario, sortedKeys(got))
		}
	}
}

// requiredSmokePlanScenarios returns all smoke scenarios that must stay covered.
func requiredSmokePlanScenarios() []string {
	return slices.Concat(
		grpcSmokePlanScenarios(),
		oidcAuthorizationSmokePlanScenarios(),
		oidcTokenSmokePlanScenarios(),
		oidcDeviceSmokePlanScenarios(),
		mfaSmokePlanScenarios(),
		masterUserSmokePlanScenarios(),
		samlSmokePlanScenarios(),
		continuitySmokePlanScenarios(),
		failureSmokePlanScenarios(),
		managedClientSmokePlanScenarios(),
		managedStoreSmokePlanScenarios(),
		managedTransferSmokePlanScenarios(),
		pluginReloadSmokePlanScenarios(),
		configControlSmokePlanScenarios(),
		secretReferenceSmokePlanScenarios(),
		vaultReferenceSmokePlanScenarios(),
		tenancySmokePlanScenarios(),
		suiteGuardSmokePlanScenarios(),
		routeCoverageSmokePlanScenarios(),
	)
}

// routeCoverageSmokePlanScenarios returns the checks that reach routes no other scenario reached before the route
// coverage gate existed.
func routeCoverageSmokePlanScenarios() []string {
	return []string{
		"idp-site-root-opens-portal-login",
		"idp-public-metadata-documents",
		"oidc-required-mfa-registration-cancel-denies-client",
		"oidc-required-mfa-registration-cancel-keeps-sign-on",
		"saml-metadata-published",
		"saml-slo-post-malformed-request-rejected",
		"mfa-self-service-webauthn-device-rename-step-up",
	}
}

// suiteGuardSmokePlanScenarios returns the checks that hold for every browser scenario at once.
func suiteGuardSmokePlanScenarios() []string {
	return []string{
		"browser-page-answers-are-html-pages",
		"idp-route-coverage-complete",
	}
}

// grpcSmokePlanScenarios returns required gRPC and management checks.
func grpcSmokePlanScenarios() []string {
	return []string{
		"grpc-authenticate",
		"grpc-lookup-identity",
		"grpc-list-accounts",
		"grpc-resolve-user",
		"grpc-authenticate-empty-credentials",
		openAPIManagementScenario,
	}
}

// oidcAuthorizationSmokePlanScenarios returns authorization endpoint checks.
func oidcAuthorizationSmokePlanScenarios() []string {
	return []string{
		"oidc-authorization-code",
		"oidc-authorize-invalid-response-type",
		"oidc-authorize-invalid-client",
		"oidc-authorize-invalid-redirect-uri",
		"oidc-authorize-protocol-relative-redirect-uri",
		"oidc-authorize-encoded-redirect-smuggling-rejected",
		"oidc-authorize-double-encoded-redirect-rejected",
		"oidc-authorize-backslash-redirect-rejected",
		"oidc-authorize-mixed-case-host-redirect-rejected",
		"oidc-authorize-trailing-dot-host-redirect-rejected",
		"oidc-authorize-userinfo-redirect-rejected",
		"oidc-authorize-dot-segment-redirect-rejected",
		"oidc-authorize-duplicate-redirect-uri-rejected",
		"oidc-authorize-response-type-mix-rejected",
		"oidc-authorize-response-type-none-rejected",
		"oidc-authorize-response-type-id-token-rejected",
		"oidc-authorize-pkce-plain-rejected",
		"oidc-authorize-prompt-none-login-required",
		"idp-lost-login-step-expired",
		"oidc-login-direct-access-rejected",
		"oidc-login-invalid-password",
		"oidc-consent-denied",
		"oidc-login-csrf-missing-rejected",
		"oidc-login-csrf-foreign-token-rejected",
		"oidc-consent-csrf-missing-rejected",
		"oidc-consent-csrf-foreign-token-rejected",
		"oidc-session-tampered-cookie-rejected",
		"oidc-session-fixation-cookie-ignored",
		"oidc-flow-replay-after-callback-rejected",
		"oidc-cross-edge-flow-replay-after-callback-rejected",
	}
}

// oidcTokenSmokePlanScenarios returns token, introspection, and userinfo checks.
func oidcTokenSmokePlanScenarios() []string {
	return []string{
		"oidc-token-invalid-client-secret",
		"oidc-client-secret-digest",
		"oidc-token-invalid-code",
		"oidc-token-unsupported-grant",
		"oidc-token-json-body-rejected",
		"oidc-token-duplicate-client-id-rejected",
		"oidc-token-duplicate-code-rejected",
		"oidc-token-duplicate-redirect-uri-rejected",
		"oidc-token-combined-client-auth-rejected",
		"oidc-token-redirect-mismatch-rejected",
		"oidc-token-pkce-missing-verifier-rejected",
		"oidc-token-pkce-wrong-verifier-rejected",
		"oidc-token-code-client-confusion-rejected",
		"oidc-token-code-reuse-rejected",
		"oidc-token-refresh-client-mismatch-rejected",
		"oidc-token-refresh-reuse-rejected",
		"oidc-token-refresh-after-logout-rejected",
		"oidc-introspect-invalid-client-secret",
		"oidc-introspect-alg-none-token-inactive",
		"oidc-introspect-unknown-kid-token-inactive",
		"oidc-revoke-endpoint-not-exposed",
		"oidc-discovery-metadata-consistent",
		"oidc-userinfo-missing-token",
		"oidc-userinfo-invalid-token",
	}
}

// oidcDeviceSmokePlanScenarios returns device authorization checks.
func oidcDeviceSmokePlanScenarios() []string {
	return []string{
		"oidc-device-code",
		"oidc-device-missing-client",
		"oidc-device-invalid-client",
		"oidc-device-unsupported-client",
		"oidc-device-token-authorization-pending",
		"oidc-device-token-slow-down",
		"oidc-device-token-expired-code",
		"oidc-device-token-client-mismatch-rejected",
		"oidc-device-invalid-user-code",
		"oidc-device-unicode-user-code-rejected",
		"oidc-device-user-code-bruteforce-rejected",
		"oidc-device-token-consent-denied",
		"oidc-device-consent-denied",
		"oidc-device-token-reuse-rejected",
		"oidc-device-required-mfa-registration-authorizes",
		"oidc-device-totp-step-up-authorizes",
		"oidc-device-required-mfa-registration-cancel-denies-device",
	}
}

// masterUserSmokePlanScenarios returns the master-user checks beyond the MFA logins: the backchannel, the password and
// factor ownership rules, the issued identity on every OIDC surface, and the surfaces that refuse impersonation.
func masterUserSmokePlanScenarios() []string {
	return []string{
		"grpc-authenticate-master-user-own-account",
		"grpc-authenticate-master-user",
		"grpc-authenticate-master-user-target-password-rejected",
		"grpc-authenticate-master-user-wrong-password-rejected",
		"grpc-authenticate-master-password-on-target-rejected",
		"grpc-authenticate-master-user-after-failures",
		"oidc-master-user-wrong-password-rejected",
		"oidc-master-user-own-account-login",
		"oidc-master-user-target-password-rejected",
		"oidc-master-user-password-on-target-rejected",
		"oidc-master-user-master-password-login",
		"oidc-master-user-userinfo-target",
		"oidc-device-code-master-user-login",
		"oidc-master-user-target-totp-rejected",
		"oidc-master-user-target-recovery-code-rejected",
		"oidc-master-user-target-webauthn-not-offered",
		"oidc-passwordless-master-user-refused",
		"mfa-self-service-master-user-login-refused",
		"mfa-self-service-master-user-session-refused",
		"mfa-self-service-master-user-passwordless-refused",
		"mfa-self-service-master-user-own-account",
		"saml-master-user-login",
		"saml-master-user-wrong-password-rejected",
	}
}

// mfaSmokePlanScenarios returns MFA and recovery-code checks.
func mfaSmokePlanScenarios() []string {
	return []string{
		"oidc-required-mfa-delayed-response-wrong-password-before-enrollment-rejected",
		"oidc-required-mfa-pending-authorize-resume",
		"oidc-required-mfa-parallel-authorize-bound",
		"oidc-required-mfa-optional-webauthn-skipped",
		"oidc-required-mfa-original-callback-bound",
		"oidc-required-mfa-delayed-response-chain",
		"oidc-required-mfa-code-replay-rejected",
		"oidc-required-mfa-logout-login-step-up",
		"oidc-totp-invalid-code",
		"oidc-recovery-invalid-code",
		"oidc-delayed-response-recovery-invalid-code",
		"oidc-master-user-recovery-invalid-code",
		"oidc-delayed-response-master-user-recovery-invalid-code",
		"oidc-recovery-code-reuse-rejected",
		"oidc-master-user-recovery-code-reuse-rejected",
		"oidc-webauthn-missing-credential",
		"oidc-webauthn-tampered-assertion",
		"oidc-webauthn-wrong-challenge",
		"oidc-webauthn-wrong-origin",
		"oidc-webauthn-unknown-credential",
		"oidc-webauthn-replay-assertion",
		"oidc-webauthn-sign-count-rollback",
		"oidc-delayed-response-recovery-wrong-password-rejected",
		"oidc-delayed-response-master-user-recovery-wrong-password-rejected",
		"totp-registration-login",
		"recovery-code-generation-consumption",
		"oidc-recovery-code-login",
		"oidc-delayed-response-recovery-code-login",
		"oidc-required-enrollment-webauthn-login",
		"webauthn-registration-login",
		"authority-webauthn-sign-count",
		"mfa-self-service-missing-step-up-rejected",
		"mfa-self-service-recovery-regeneration-step-up",
		"mfa-self-service-totp-delete-step-up",
		"mfa-self-service-totp-enrollment",
		"app-password-needs-second-factor",
		"app-password-self-service-create-step-up",
		"app-password-login-both-edges",
		"app-password-area-restricted",
		"app-password-browser-login-refused",
		"app-password-self-service-delete",
		"app-password-management-api",
		"app-password-expires",
		"mfa-self-service-webauthn-delete-step-up",
		"oidc-master-user-recovery-code-login",
		"oidc-delayed-response-master-user-recovery-code-login",
		"oidc-master-user-without-mfa-login",
		"oidc-master-user-without-mfa-require-mfa-rejected",
		"oidc-delayed-response-master-user-without-mfa-require-mfa-rejected",
	}
}

// samlSmokePlanScenarios returns SAML SSO and SLO checks.
func samlSmokePlanScenarios() []string {
	return []string{
		"saml-sso",
		"saml-sp-initiated-slo",
		samlSSOMalformedScenario,
		"saml-slo-missing-payload-rejected",
		samlSLOAmbiguousScenario,
		"saml-slo-duplicate-request-rejected",
	}
}

// continuitySmokePlanScenarios returns multi-edge continuity checks.
func continuitySmokePlanScenarios() []string {
	return []string{
		"multi-edge-oidc-continuity",
		"multi-edge-webauthn-continuity",
	}
}

// failureSmokePlanScenarios returns operational failure and isolation checks.
func failureSmokePlanScenarios() []string {
	return []string{
		"edge-no-local-credentials",
		"redis-network-separation",
		"missing-caller-auth",
		"missing-scope",
		"expired-backend-ref",
		"authority-unavailable",
		"idempotency-replay",
	}
}

// tenancySmokePlanScenarios returns the listener-role and named-tenant checks of the browser smoke.
func tenancySmokePlanScenarios() []string {
	return []string{
		"tenant-discovery-issuer-per-host",
		"tenant-webauthn-related-origins",
		"tenant-client-unknown-on-default-host",
		"tenant-default-client-unknown-on-tenant-host",
		"tenant-authorization-code-issuer",
		"tenant-token-inactive-on-default-introspection",
		"tenant-token-rejected-by-default-userinfo",
		"listener-metrics-internal-only",
		"legacy-edge-tenant-client-unknown",
		"legacy-edge-single-listener-unchanged",
	}
}

// managedClientSmokePlanScenarios returns the required checks of managed OIDC clients: the browser part
// creates and uses them on both edges, the runner drives the owner Python client and the outage.
func managedClientSmokePlanScenarios() []string {
	return []string{
		"managed-client-login-across-edges",
		"managed-client-introspection-by-switch",
		"managed-client-stale-revision-refused",
		"managed-client-file-collision-refused",
		"managed-client-bounds-enforced",
		"managed-client-unknown-in-other-tenant",
		"managed-client-api-scoped-to-tenant",
		"managed-client-secrets-authenticate",
		"managed-client-unlisted-grant-refused",
		"managed-client-scope-authority",
		"managed-client-service-token",
		"managed-client-service-token-either-method",
		"managed-client-key-service-token",
		"managed-client-service-token-ends-with-client",
		"managed-client-device-authorization",
		"managed-client-native-loopback-login",
		"managed-client-form-action-follows-store",
		"managed-client-private-key-jwt-login",
		"managed-client-key-ends-with-client",
		"managed-client-delete-revokes-tokens",
		"managed-client-identifier-kept-after-delete",
		"managed-client-rollback-keeps-secret",
		"managed-client-python-round-trip",
		"managed-service-provider-python-round-trip",
		"managed-client-reaches-authority",
		"managed-client-grpc-backchannel",
		"managed-client-grpc-backchannel-opaque",
		"managed-client-grpc-token-ends-with-client",
		"managed-client-resource-claim",
		"managed-client-outage-keeps-serving-clients",
		"managed-client-outage-refuses-writes",
	}
}

// managedStoreSmokePlanScenarios returns the required checks of the managed resource store on both edges.
func managedStoreSmokePlanScenarios() []string {
	return []string{
		"managed-store-edges-synchronized",
		"managed-store-network-separation",
		"managed-store-invalid-record-reported",
		"managed-store-reasons-need-write-scope",
		"managed-store-outage-keeps-serving",
		"managed-store-start-gate",
		"managed-store-follows-after-outage",
	}
}

// managedTransferSmokePlanScenarios returns the required checks of the export and the import of managed OIDC
// clients, which empty the store and therefore run after every other check of managed clients.
func managedTransferSmokePlanScenarios() []string {
	return []string{
		"managed-client-export-carries-digests",
		"managed-client-import-restores-after-reset",
		"managed-client-import-prune-reconciles",
	}
}

// pluginReloadSmokePlanScenarios returns required native plugin reload checks.
func pluginReloadSmokePlanScenarios() []string {
	return []string{
		"plugin-config-reload-applied",
		"plugin-artifact-change-restart-required",
		"plugin-reload-without-restart",
	}
}

// configControlSmokePlanScenarios returns required configuration status, validation, and reload checks.
func configControlSmokePlanScenarios() []string {
	return []string{
		"config-validate-publishes-nothing",
		"config-control-needs-write-scope",
		"config-reload-through-api-applied",
		"config-reload-reports-every-restart-class",
		"config-status-reasons-need-write-scope",
		"config-validate-rejects-broken-document",
		"config-control-without-restart",
		"config-routes-refuse-security-scope",
	}
}

// secretReferenceSmokePlanScenarios returns the checks of the file secret references of the plugin reload instance.
func secretReferenceSmokePlanScenarios() []string {
	return []string{
		"secret-references-counted-by-origin",
		"secret-reference-unresolvable-fails-validate",
		"secret-strict-mode-refuses-inline",
		"secret-rotation-refused-until-restart",
		"secret-rotation-applies-after-restart",
	}
}

// vaultReferenceSmokePlanScenarios returns the checks of the Vault secret references of the plugin reload instance
// against the OpenBao dev server.
func vaultReferenceSmokePlanScenarios() []string {
	return []string{
		"vault-reference-resolved-at-start",
		"vault-token-revoked-after-load",
		"vault-reference-refused-for-bootstrap",
		"vault-login-refused-fails-validate",
	}
}

func TestSmokeRunnerUsesGeneratedOpenAPIManagementClient(t *testing.T) {
	assertFileMarkers(t, filepath.Join(fixtureRoot(t), "cmd", "smoke", "main.go"), "smoke runner", []string{
		`openapiclient "github.com/croessner/nauthilus/v4/server/openapi/client"`,
		`openapiclient.NewManagementClient`,
		`management.EnqueueUserCacheFlushJSONRequestBody`,
		`GetAsyncJobStatus`,
		`GetConfigStatus`,
		`ReloadConfig`,
		openAPIManagementScenario,
	})
}

// TestBrowserContextsRunUnderSuiteWideGuards keeps every browser context of the smoke behind newBrowserContext, the
// one place that attaches the page answer guard and the route coverage, and keeps both checks at the end of the run.
func TestBrowserContextsRunUnderSuiteWideGuards(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixtureRoot(t), browserScript))
	if err != nil {
		t.Fatalf("read browser script: %v", err)
	}

	if count := strings.Count(string(raw), "browser.newContext("); count != 1 {
		t.Fatalf("browser script opens %d contexts directly, want only the one inside newBrowserContext", count)
	}

	assertFileMarkers(t, filepath.Join(fixtureRoot(t), browserScript), "browser script", []string{
		"pageAnswerGuard.attach(context)",
		"routeCoverage.attach(context)",
		"routeCoverage.record(init.method || 'GET', url, response.status)",
		"await guardSelfTest",
		"await assertSuiteWideGuards()",
	})
}

// TestSuiteWideGuardsSelfTest runs the offline checks of the suite-wide guards, so the route matching and the page
// answer guard are verified without the browser stack. It skips when Node.js is not installed.
func TestSuiteWideGuardsSelfTest(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}

	output, err := exec.CommandContext(
		t.Context(), node, filepath.Join(fixtureRoot(t), "scripts", "e2e-guards-test.js"),
	).CombinedOutput()
	if err != nil {
		t.Fatalf("suite-wide guard self-test failed: %v\n%s", err, output)
	}
}

func TestBrowserAutomationUsesCDPVirtualAuthenticator(t *testing.T) {
	assertFileMarkers(t, filepath.Join(fixtureRoot(t), browserScript), "browser script", []string{
		"WebAuthn.enable",
		"WebAuthn.addVirtualAuthenticator",
		"WebAuthn.getCredentials",
		"ctap2",
		"hasUserVerification",
		"const beforeCredential = await snapshotCredential()",
		"const loginResult = await successfulLogin()",
		"const afterCredential = await snapshotCredential()",
		"afterCredential.signCount > beforeCredential.signCount",
		"const webAuthnLogin = await assertVirtualCredentialSignCountIncreased(",
		"completeRecoveryRegistration",
		"completeRecoveryLogin",
		"runNegativeIDPChecks",
		"runNegativeMFAChecks",
		"runCSRFAndSessionAttackFailures",
		"deviceAttackerClient",
		"duplicateTokenForm",
		"pkceChallenge",
		defaultSAMLLoginURL,
		"runSAMLAttackFailures",
		samlSSOMalformedScenario,
		samlSLOAmbiguousScenario,
		"runWebAuthnTamperedAssertion",
		"runWebAuthnWrongChallenge",
		"runWebAuthnWrongOrigin",
		"runWebAuthnUnknownCredential",
		"runWebAuthnAssertionReplay",
		"runWebAuthnSignCountRollback",
		"runRecoveryCodeMatrix",
		"runDelayedResponseRecoveryFailure",
		"runRequiredMFAJourneyStateMachine",
		"requiredMFAJourneyEnrollmentKey",
		"assertRequiredMFAResumeResponse",
		"edge::browser-session:*:required_mfa_enrollment:*",
		"runRecoveryCodeReuseRejected",
		"runMFASelfServiceStepUpChecks",
		"submitSelfServiceMutation",
		"host-resolver-rules",
		"runMultiEdgeWebAuthnContinuity",
		"https://split.example.test",
		"OIDC callback timed out",
	})
}

func assertEdgeBackchannelAuth(t *testing.T, cfg map[string]any, edgeName string) {
	t.Helper()

	bearer := mapping(cfg, "auth", "backchannel", "oidc_bearer")
	if !boolValue(bearer, "enabled") {
		t.Fatalf("%s backchannel OIDC bearer auth must be enabled", edgeName)
	}
}

func assertEdgeHTTPProfile(t *testing.T, cfg map[string]any, edgeName string) {
	t.Helper()

	tls := publicHTTPTLS(cfg)
	if !boolValue(tls, "enabled") {
		t.Fatalf("%s HTTP TLS must be enabled for secure browser WebAuthn flows", edgeName)
	}

	if scalar(tls, "cert") == "" || scalar(tls, "key") == "" {
		t.Fatalf("%s HTTP TLS certificate material is incomplete", edgeName)
	}

	if scalar(tls, "min_tls_version") != tls13Version {
		t.Fatalf("%s HTTP TLS min_tls_version = %q, want %s", edgeName, scalar(tls, "min_tls_version"), tls13Version)
	}
}

// publicHTTPTLS returns the TLS block of the listener that serves the browser IdP: the idp listener of a named
// listener set, otherwise the top-level HTTP TLS block of the legacy single listener.
func publicHTTPTLS(cfg map[string]any) map[string]any {
	listeners := mapping(cfg, "runtime", "servers", "http", "listeners")
	for _, name := range sortedMapKeys(listeners) {
		if contains(sequence(listeners, name, "roles"), "idp") {
			return mapping(listeners, name, "tls")
		}
	}

	return mapping(cfg, "runtime", "servers", "http", "tls")
}

func assertWebAuthnProfile(t *testing.T, cfg map[string]any, label string, wantRPID string) {
	t.Helper()

	webauthn := mapping(cfg, "identity", "mfa", "webauthn")
	if scalar(webauthn, "rp_id") != wantRPID {
		t.Fatalf("%s WebAuthn rp_id = %q, want %q", label, scalar(webauthn, "rp_id"), wantRPID)
	}
}

func assertEdgeWebAuthnOrigins(t *testing.T, cfg map[string]any, label string) {
	t.Helper()

	origins := sequence(cfg, "identity", "mfa", "webauthn", "rp_origins")
	want := []string{
		"https://split.example.test:38080",
		"https://split.example.test:38082",
	}

	sort.Strings(origins)
	sort.Strings(want)

	if !reflect.DeepEqual(origins, want) {
		t.Fatalf("%s WebAuthn rp_origins = %v, want %v", label, origins, want)
	}
}

func TestRunScriptIncludesExecutablePositiveNegativeAndTopologyChecks(t *testing.T) {
	assertFileMarkers(t, filepath.Join(fixtureRoot(t), runScript), "run script", []string{
		"go run ./contrib/identity-proxy-e2e/cmd/smoke --mode pre-browser",
		"go run ./contrib/identity-proxy-e2e/cmd/smoke --mode post-browser",
		`up -d authority edge-a edge-b`,
		`up -d saml-sp`,
		"redis-cli -h edge-redis",
		"redis-cli -h authority-redis",
		"NAUTHILUS_E2E_SAML_URL",
		"kill -s HUP plugin-reload",
		`--token-cache off --output json config "${command}"`,
		"compgen -e | grep '^NAUTHILUS_'", "--client-secret-file", "curl -ksS -K -",
		"expect_config_outcome reload 6 restart_required",
		"expect_config_reader_refused reload",
		`up -d prometheus`,
		"/api/v1/support/operations/diagnostics",
	})
}

// TestAdminClientDropsTheOperatorEnvironment runs admin_client against a stand-in for python3: no NAUTHILUS_
// setting of the environment reaches the Python client, also none set in front of the call, while the options
// of the call pass unchanged. Since such an assignment would be dropped, no call may make one, and no curl call
// may carry Basic credentials in its arguments.
func TestAdminClientDropsTheOperatorEnvironment(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixtureRoot(t), runScript))
	if err != nil {
		t.Fatalf("read run script: %v", err)
	}

	script := string(raw)
	if found := regexp.MustCompile(`NAUTHILUS_[A-Z_]+=\S+\s+admin_client|curl[^|\n]*\s-u\s`).FindString(script); found != "" {
		t.Fatalf("run script passes settings past the isolation: %q", found)
	}

	bin := t.TempDir()
	stand := "#!/bin/sh\nprintf 'settings=%s args=%s\\n' \"$(env | grep -c '^NAUTHILUS_')\" \"$*\"\n"

	if err = os.WriteFile(filepath.Join(bin, "python3"), []byte(stand), 0o700); err != nil {
		t.Fatal(err)
	}

	command := exec.CommandContext(t.Context(), "bash", "-c", "set -euo pipefail\nREPO_DIR=/repo\n"+
		shellFunction(t, script, "admin_client")+"\nNAUTHILUS_URL=https://ignored admin_client --url https://edge status")

	command.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"NAUTHILUS_CLIENT_SECRET=operator", "NAUTHILUS_TOKEN_URL=https://operator.example")

	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("admin_client failed: %v\n%s", err, output)
	}

	want := "settings=0 args=/repo/contrib/client/nauthilus-admin.py --url https://edge status\n"
	if string(output) != want {
		t.Fatalf("admin_client gave the Python client %q, want %q", output, want)
	}
}

// shellFunction returns the definition of a function of a shell script, from its name to the closing brace at
// the start of a line.
func shellFunction(t *testing.T, script, name string) string {
	t.Helper()

	_, body, found := strings.Cut(script, "\n"+name+"() {\n")
	if !found {
		t.Fatalf("run script has no %s function", name)
	}

	body, _, found = strings.Cut(body, "\n}\n")
	if !found {
		t.Fatalf("the %s function does not end", name)
	}

	return name + "() {\n" + body + "\n}"
}

// TestSmokeSequenceKeepsErrexitActiveInEveryStep guards the smoke sequence against swallowed failures: bash
// ignores errexit inside a function called on the left of ||, so a failed check in such a step would not stop it.
func TestSmokeSequenceKeepsErrexitActiveInEveryStep(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixtureRoot(t), runScript))
	if err != nil {
		t.Fatalf("read run script: %v", err)
	}

	_, body, found := strings.Cut(string(raw), "\nsmoke() {\n")
	if !found {
		t.Fatal("run script has no smoke function")
	}

	body, _, _ = strings.Cut(body, "\n}\n")
	steps := strings.Fields(body)

	for _, step := range []string{
		"rpc_pre_browser", "redis_check", "browser", "clickhouse_events_check", "clickhouse_history_check",
		"diagnostics_check", "rpc_post_browser", "plugin_reload", "config_control", "pgo_workload",
	} {
		if !slices.Contains(steps, step) {
			t.Fatalf("smoke sequence lacks step %q", step)
		}
	}

	for line := range strings.SplitSeq(body, "\n") {
		if len(strings.Fields(line)) > 1 {
			t.Fatalf("smoke sequence must be plain calls, one per line, so errexit stays active; got %q", line)
		}
	}
}

// assertFileMarkers fails when the file at path lacks one of the markers; label names the file in failures.
func assertFileMarkers(t *testing.T, path string, label string, markers []string) {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", label, err)
	}

	for _, marker := range markers {
		if !strings.Contains(string(raw), marker) {
			t.Fatalf("%s missing %q marker", label, marker)
		}
	}
}

func fixtureRoot(t *testing.T) string {
	t.Helper()

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}

	return wd
}

func loadYAML(t *testing.T, path string) map[string]any {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var value map[string]any
	if err = yaml.Unmarshal(raw, &value); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	return value
}

func assertRedisEndpoint(t *testing.T, cfg map[string]any, want string) {
	t.Helper()

	got := scalar(cfg, storageSection, redisBackend, "primary", "address")
	if got != want {
		t.Fatalf("redis endpoint = %q, want %q", got, want)
	}
}

func assertEdgeRemoteOnly(t *testing.T, cfg map[string]any, edgeName string) {
	t.Helper()

	order := sequence(cfg, "auth", "backends", "order")
	if !reflect.DeepEqual(order, []string{"remote"}) {
		t.Fatalf("%s backend order = %v, want [remote]", edgeName, order)
	}

	backends := mapping(cfg, "auth", "backends")
	for _, forbidden := range []string{"ldap", "lua"} {
		if _, exists := backends[forbidden]; exists {
			t.Fatalf("%s contains forbidden local %s backend config", edgeName, forbidden)
		}
	}
}

func assertAuthorityLocalOnly(t *testing.T, cfg map[string]any) {
	t.Helper()

	order := sequence(cfg, "auth", "backends", "order")
	if !reflect.DeepEqual(order, []string{"test"}) {
		t.Fatalf("authority backend order = %v, want [test]", order)
	}

	if _, exists := mapping(cfg, "auth", "backends")["remote"]; exists {
		t.Fatal("authority must not configure an outbound remote backend")
	}

	grpc := mapping(cfg, "runtime", "servers", "grpc", "authority")
	if !boolValue(grpc, "enabled") {
		t.Fatal("authority gRPC listener is not enabled")
	}

	tls := mapping(cfg, "runtime", "servers", "grpc", "authority", "tls")
	if !boolValue(tls, "enabled") || !boolValue(tls, "require_client_cert") {
		t.Fatal("authority gRPC listener must enable TLS and require client certs")
	}

	if scalar(tls, "min_tls_version") != tls13Version {
		t.Fatalf("authority gRPC min_tls_version = %q, want %s", scalar(tls, "min_tls_version"), tls13Version)
	}
}

// assertAuthorityCallerTokenProfile verifies that the authority issues opaque caller tokens to the edge service
// client, which signs in with its key alone and holds the scopes the edges need.
func assertAuthorityCallerTokenProfile(t *testing.T, cfg map[string]any) {
	t.Helper()

	bearer := mapping(cfg, "auth", "backchannel", "oidc_bearer")
	if !boolValue(bearer, "enabled") {
		t.Fatal("authority backchannel OIDC bearer auth must be enabled")
	}

	oidc := mapping(cfg, "identity", "oidc")
	if !boolValue(oidc, "enabled") {
		t.Fatal("authority OIDC must be enabled to issue caller tokens")
	}

	if scalar(oidc, "access_token_type") != "opaque" {
		t.Fatalf("authority OIDC access_token_type = %q, want opaque", scalar(oidc, "access_token_type"))
	}

	client := findClient(t, sequenceMaps(oidc, "clients"), "nauthilus-edge-e2e")
	if scalar(client, "token_endpoint_auth_method") != privateKeyJWT {
		t.Fatalf("authority caller client auth method = %q, want %s", scalar(client, "token_endpoint_auth_method"), privateKeyJWT)
	}

	// The client signs in with its key alone (RFC 7523); a secret beside it would hide a refusal of key based
	// service clients.
	if scalar(client, "client_secret") != "" || scalar(client, "client_secret_digest") != "" {
		t.Fatal("authority caller client must sign in with its key alone, without a secret")
	}

	if !containsAll(sequence(client, "scopes"), requiredAuthorityScopes) {
		t.Fatalf("authority caller client scopes = %v, want at least %v", sequence(client, "scopes"), requiredAuthorityScopes)
	}
}

func assertEdgeAuthorityClient(t *testing.T, cfg map[string]any, edgeName string) {
	t.Helper()

	client := mapping(cfg, "runtime", "clients", "grpc", "nauthilus_authorities", authorityName)
	if scalar(client, "edge_cluster_id") != edgeClusterID {
		t.Fatalf("%s edge_cluster_id = %q, want %q", edgeName, scalar(client, "edge_cluster_id"), edgeClusterID)
	}

	if scalar(client, "edge_instance_id") != edgeName {
		t.Fatalf("%s edge_instance_id = %q", edgeName, scalar(client, "edge_instance_id"))
	}

	assertAuthorityClientTLS(t, client, edgeName)
	assertAuthorityClientBearer(t, client, edgeName)
	assertRemoteBackendOperations(t, cfg, edgeName)
}

func assertAuthorityClientTLS(t *testing.T, client map[string]any, edgeName string) {
	t.Helper()

	tls := mapping(client, "tls")
	if !boolValue(tls, "enabled") || scalar(tls, "min_tls_version") != tls13Version {
		t.Fatalf("%s authority client TLS profile is incomplete: %v", edgeName, tls)
	}

	for _, key := range []string{"ca", "cert", "key"} {
		if scalar(tls, key) == "" {
			t.Fatalf("%s authority client TLS missing %s", edgeName, key)
		}
	}
}

func assertAuthorityClientBearer(t *testing.T, client map[string]any, edgeName string) {
	t.Helper()

	bearer := mapping(client, "caller_auth", "oidc_bearer")
	if !boolValue(bearer, "enabled") {
		t.Fatalf("%s authority bearer auth is not enabled", edgeName)
	}

	if scalar(bearer, "token_endpoint_auth_method") != privateKeyJWT {
		t.Fatalf("%s token endpoint auth method = %q, want %s", edgeName, scalar(bearer, "token_endpoint_auth_method"), privateKeyJWT)
	}

	if scalar(mapping(bearer, "token_cache"), "backend") != redisBackend {
		t.Fatalf("%s authority token cache must use edge Redis", edgeName)
	}

	if !containsAll(sequence(bearer, "scopes"), requiredAuthorityScopes) {
		t.Fatalf("%s caller scopes = %v, want at least %v", edgeName, sequence(bearer, "scopes"), requiredAuthorityScopes)
	}
}

func assertRemoteBackendOperations(t *testing.T, cfg map[string]any, edgeName string) {
	t.Helper()

	remote := mapping(cfg, "auth", "backends", "remote", "default")
	if scalar(remote, "authority") != authorityName {
		t.Fatalf("%s remote authority = %q, want %q", edgeName, scalar(remote, "authority"), authorityName)
	}

	if !containsAll(sequence(remote, "allowed_operations"), requiredRemoteOperations) {
		t.Fatalf("%s remote operations = %v, want at least %v", edgeName, sequence(remote, "allowed_operations"), requiredRemoteOperations)
	}
}

func assertSharedEdgeState(t *testing.T, edgeA map[string]any, edgeB map[string]any) {
	t.Helper()

	sharedScalars := [][]string{
		{storageSection, redisBackend, "primary", "address"},
		{storageSection, redisBackend, "prefix"},
		{identitySection, "frontend", "encryption_secret"},
		{identitySection, "oidc", "issuer"},
	}
	for _, path := range sharedScalars {
		gotA, gotB := sharedScalarValues(edgeA, edgeB, path)

		if gotA == "" || gotA != gotB {
			t.Fatalf("edge shared scalar %s differs: %q != %q", strings.Join(path, "."), gotA, gotB)
		}
	}
}

func sharedScalarValues(edgeA map[string]any, edgeB map[string]any, path []string) (string, string) {
	return scalar(edgeA, path...), scalar(edgeB, path...)
}

func assertOIDCTokenLifetimes(t *testing.T, cfg map[string]any, label string) {
	t.Helper()

	tokens := mapping(cfg, "identity", "oidc", "tokens")
	if scalar(tokens, "default_access_token_lifetime") == "" {
		t.Fatalf("%s OIDC tokens.default_access_token_lifetime is missing", label)
	}

	if scalar(tokens, "default_refresh_token_lifetime") == "" {
		t.Fatalf("%s OIDC tokens.default_refresh_token_lifetime is missing", label)
	}
}

func assertEdgeNegativeOIDCClients(t *testing.T, cfg map[string]any, label string) {
	t.Helper()

	clients := sequenceMaps(cfg, "identity", "oidc", "clients")

	consentClient := findClient(t, clients, "split-e2e-consent")
	if !contains(sequence(consentClient, "grant_types"), "urn:ietf:params:oauth:grant-type:device_code") {
		t.Fatalf("%s consent client must support device-code flow for consent-denial checks", label)
	}

	attackerClient := findClient(t, clients, "split-e2e-device-attacker")
	if !contains(sequence(attackerClient, "grant_types"), "urn:ietf:params:oauth:grant-type:device_code") {
		t.Fatalf("%s attacker client must support device-code flow for client-mismatch checks", label)
	}

	if len(sequence(attackerClient, "redirect_uris")) != 0 {
		t.Fatalf("%s attacker client must not have authorization-code redirect URIs", label)
	}
}

// assertRequiredMFAJourneyClient keeps the full browser regression bound to
// mandatory enrollment, optional enrollment, step-up, and delayed response.
func assertRequiredMFAJourneyClient(t *testing.T, cfg map[string]any, label string) {
	t.Helper()

	client := findClient(t, sequenceMaps(cfg, "identity", "oidc", "clients"), "split-e2e-required-mfa-journey")
	if !boolValue(client, "delayed_response") {
		t.Fatalf("%s required-MFA journey client must enable delayed_response", label)
	}

	if !reflect.DeepEqual(sequence(client, "require_mfa"), []string{"totp", "recovery_codes"}) {
		t.Fatalf("%s required-MFA journey client has an unexpected mandatory chain", label)
	}

	if !contains(sequence(client, "supported_mfa"), "webauthn") || contains(sequence(client, "require_mfa"), "webauthn") {
		t.Fatalf("%s required-MFA journey client must keep WebAuthn optional", label)
	}

	if intValue(client, "required_mfa_level") != 2 {
		t.Fatalf("%s required-MFA journey client must require assurance level 2", label)
	}
}

// serviceNetworks returns the sorted networks of a Compose service, whether it lists or maps them.
func serviceNetworks(compose map[string]any, service string) []string {
	networks := sequence(compose, "services", service, "networks")
	if len(networks) == 0 {
		networks = sortedMapKeys(mapping(compose, "services", service, "networks"))
	}

	sort.Strings(networks)

	return networks
}

// assertServiceNetworks verifies that a Compose service joins exactly the given networks.
func assertServiceNetworks(t *testing.T, compose map[string]any, service string, want []string) {
	t.Helper()

	got := serviceNetworks(compose, service)

	sort.Strings(want)

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("service %s networks = %v, want %v", service, got, want)
	}
}

func assertServicePorts(t *testing.T, compose map[string]any, service string, want []string) {
	t.Helper()

	got := sequence(compose, "services", service, "ports")
	sort.Strings(got)
	sort.Strings(want)

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("service %s ports = %v, want %v", service, got, want)
	}
}

func mapping(root map[string]any, path ...string) map[string]any {
	var current any = root
	for _, part := range path {
		node, ok := current.(map[string]any)
		if !ok {
			return nil
		}

		current = node[part]
	}

	result, _ := current.(map[string]any)

	return result
}

func scalar(root map[string]any, path ...string) string {
	var current any = root
	for _, part := range path {
		node, ok := current.(map[string]any)
		if !ok {
			return ""
		}

		current = node[part]
	}

	switch value := current.(type) {
	case string:
		return value
	default:
		return ""
	}
}

func sequence(root map[string]any, path ...string) []string {
	var current any = root
	for _, part := range path {
		node, ok := current.(map[string]any)
		if !ok {
			return nil
		}

		current = node[part]
	}

	values, ok := current.([]any)
	if !ok {
		return nil
	}

	result := make([]string, 0, len(values))
	for _, value := range values {
		if text, ok := value.(string); ok {
			result = append(result, text)
		}
	}

	return result
}

func sequenceMaps(root map[string]any, path ...string) []map[string]any {
	var current any = root
	for _, part := range path {
		node, ok := current.(map[string]any)
		if !ok {
			return nil
		}

		current = node[part]
	}

	values, ok := current.([]any)
	if !ok {
		return nil
	}

	result := make([]map[string]any, 0, len(values))
	for _, value := range values {
		if node, ok := value.(map[string]any); ok {
			result = append(result, node)
		}
	}

	return result
}

func boolValue(root map[string]any, key string) bool {
	if root == nil {
		return false
	}

	value, _ := root[key].(bool)

	return value
}

func intValue(root map[string]any, key string) int {
	if root == nil {
		return 0
	}

	value, _ := root[key].(int)

	return value
}

func findClient(t *testing.T, clients []map[string]any, clientID string) map[string]any {
	t.Helper()

	for _, client := range clients {
		if scalar(client, "client_id") == clientID {
			return client
		}
	}

	t.Fatalf("client %q not found", clientID)

	return nil
}

func containsAll(got []string, want []string) bool {
	index := stringSet(got)
	for _, value := range want {
		if !index[value] {
			return false
		}
	}

	return true
}

func contains(values []string, want string) bool {
	return slices.Contains(values, want)
}

func stringSet(values []string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}

	return result
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	return keys
}

func sortedMapKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	return keys
}
