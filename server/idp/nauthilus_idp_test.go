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

package idp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	"github.com/croessner/nauthilus/v4/server/idp/idptest"
	"github.com/croessner/nauthilus/v4/server/idp/oidckeys"
	"github.com/croessner/nauthilus/v4/server/idp/signing"
	"github.com/croessner/nauthilus/v4/server/pluginloader"
	"github.com/croessner/nauthilus/v4/server/pluginregistry"
	"github.com/croessner/nauthilus/v4/server/pluginruntime"
	"github.com/croessner/nauthilus/v4/server/policy/callerauth"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redismock/v9"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const (
	idpLookupModuleName        = "idp_lookup"
	idpLookupBackendName       = "identity"
	idpLookupAccount           = "canonical@example.test"
	idpLookupUniqueID          = "idp-user-123"
	idpLookupDisplayName       = "IDP Lookup User"
	idpLookupUniqueIDField     = "entryUUID"
	idpLookupDisplayNameField  = "displayName"
	idpLookupTOTPSecretField   = "totpSecret"
	idpLookupTOTPRecoveryField = "totpRecovery"
)

func TestNauthilusIDPCanonicalOIDCUserLookupUsesExplicitNativeBackendWithoutLegacySubjectBridge(t *testing.T) {
	const (
		username = "lookup@example.test"
		clientID = "lookup-client"
	)

	pluginBackend := &idpLookupPluginBackend{}
	legacySubjectCanary := &idpLegacySubjectSourceCanary{}

	runner := installIDPLookupPluginRunner(t, pluginBackend, legacySubjectCanary)
	idp, ctx, mock := newIDPLookupTestIDP(t, username, runner)

	user, err := idp.GetUserByUsernameForOIDCClaimsCanonical(
		ctx,
		username,
		&config.OIDCClient{ClientID: clientID},
		[]string{"openid"},
		core.RemoteBackendRef{},
		core.IDPRequestContext{
			GrantType:       definitions.OIDCFlowAuthorizationCode,
			RequestedScopes: []string{"openid"},
		},
	)
	if err != nil {
		t.Fatalf("GetUserByUsernameForOIDCClaimsCanonical() error = %v", err)
	}

	if !pluginBackend.called || !pluginBackend.sawNoAuth {
		t.Fatalf("native backend call = called:%t no_auth:%t, want true/true", pluginBackend.called, pluginBackend.sawNoAuth)
	}

	if legacySubjectCanary.called || legacySubjectCanary.sawIdentity {
		t.Fatalf(
			"legacy subject bridge = called:%t identity:%t, want false/false",
			legacySubjectCanary.called,
			legacySubjectCanary.sawIdentity,
		)
	}

	assertIDPLookupUser(t, user)
	assert.NoError(t, mock.ExpectationsWereMet())
}

// installIDPLookupPluginRunner installs a credential-free native lookup plugin for the test.
func installIDPLookupPluginRunner(t *testing.T, backend pluginapi.Backend, subjectSource pluginapi.SubjectSource) *pluginruntime.Runner {
	t.Helper()

	runner := newIDPLookupPluginRunner(t, backend, subjectSource)
	t.Cleanup(func() {
		if err := runner.Stop(context.Background()); err != nil {
			t.Errorf("plugin runner Stop() error = %v", err)
		}
	})

	if len(runner.ModuleCapabilities(idpLookupModuleName)) != 0 {
		t.Fatal("IdP lookup plugin unexpectedly received credential capability")
	}

	return runner
}

// newIDPLookupTestIDP builds the IdP request context and Redis expectations for the lookup path.
func newIDPLookupTestIDP(
	t *testing.T,
	username string,
	runner *pluginruntime.Runner,
) (*NauthilusIDP, *gin.Context, redismock.ClientMock) {
	t.Helper()

	backendSelector := &config.Backend{}

	if err := backendSelector.Set("plugin(" + idpLookupModuleName + "." + idpLookupBackendName + ")"); err != nil {
		t.Fatalf("backend selector error = %v", err)
	}

	cfg := &config.FileSettings{Server: &config.ServerSection{
		Redis:    config.Redis{Prefix: testRedisPrefix},
		Backends: []*config.Backend{backendSelector},
	}}
	db, mock := redismock.NewClientMock()
	redisClient := rediscli.NewTestClient(db)

	result, err := runner.VerifyPassword(context.Background(), idpLookupModuleName+"."+idpLookupBackendName, pluginapi.BackendAuthRequest{
		Username: username,
		Snapshot: pluginapi.RequestSnapshot{
			Username: username,
			Protocol: definitions.ProtoOIDC,
			Runtime:  pluginapi.RuntimeFlags{NoAuth: true},
		},
	})
	if err != nil {
		t.Fatalf("explicit native backend lookup: %v", err)
	}

	application := newIDPLookupAuthApplication(result)

	d := &deps.Deps{
		Cfg: cfg, Env: config.NewTestEnvironmentConfig(), Redis: redisClient,
		PluginRunner: runner, AuthApplication: application,
	}
	idp := NewNauthilusIDP(d)
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())

	ctx.Request = httptest.NewRequest("GET", "/idp/user", nil)
	setupMockContext(ctx, "idp-plugin-lookup-guid", definitions.ServIDP)

	return idp, ctx, mock
}

// newIDPLookupAuthApplication converts one native result into the canonical application outcome.
func newIDPLookupAuthApplication(result pluginapi.BackendResult) *recordingIDPAuthApplication {
	attributes := make(bktype.AttributeMapping, len(result.Attributes))
	for name, values := range result.Attributes {
		attributes[name] = make([]any, len(values))
		for index, value := range values {
			attributes[name][index] = value
		}
	}

	// The application boundary returns the canonical group sets installed by AuthState.SetResolvedGroups.
	canonicalIdentity := &core.AuthState{}
	canonicalIdentity.SetResolvedGroups(result.Identity.Groups, result.Identity.GroupDistinguishedNames)

	return &recordingIDPAuthApplication{lookupResults: []applicationBoundaryResult{{outcome: &core.AuthOutcome{
		Attributes:              attributes,
		Decision:                core.AuthDecisionOK,
		Account:                 result.Account,
		AccountField:            result.AccountField,
		DisplayName:             idpLookupDisplayName,
		UniqueUserID:            idpLookupUniqueID,
		TOTPSecretField:         result.Identity.TOTPSecretField,
		TOTPRecoveryField:       result.Identity.TOTPRecoveryField,
		UniqueUserIDField:       result.Identity.UniqueUserIDField,
		DisplayNameField:        result.Identity.DisplayNameField,
		Groups:                  canonicalIdentity.GetGroups(),
		GroupDistinguishedNames: canonicalIdentity.GetGroupDistinguishedNames(),
		Protocol:                definitions.ProtoOIDC,
		Backend:                 definitions.BackendPlugin,
		HTTPStatus:              200,
		PolicyTerminal:          true,
	}}}}
}

// newIDPLookupPluginRunner starts one explicit native backend with an inactive legacy-source canary.
func newIDPLookupPluginRunner(
	t *testing.T,
	backend pluginapi.Backend,
	subjectSource pluginapi.SubjectSource,
) *pluginruntime.Runner {
	t.Helper()

	module := config.PluginModule{Name: idpLookupModuleName, Type: config.PluginModuleTypeGo, Path: "/plugins/idp-lookup.so"}
	registry := pluginregistry.NewRegistry()
	registrar := registry.NewRegistrar(module)
	plugin := &idpLookupPlugin{backend: backend, subjectSource: subjectSource}

	if err := plugin.Register(registrar); err != nil {
		t.Fatalf("plugin Register() error = %v", err)
	}

	if err := registrar.Commit(); err != nil {
		t.Fatalf("registrar Commit() error = %v", err)
	}

	runner := pluginruntime.NewRunnerFromInstances(registry, []pluginloader.ModuleInstance{{
		Plugin:       plugin,
		Module:       module,
		ModuleName:   module.Name,
		Status:       pluginloader.ModuleStatusRegistered,
		Capabilities: registrar.Capabilities(),
		ArtifactPath: module.Path,
	}})
	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("plugin runner Start() error = %v", err)
	}

	return runner
}

// assertIDPLookupUser verifies every safe identity value survives the native backend lookup path.
func assertIDPLookupUser(t *testing.T, user *backend.User) {
	t.Helper()

	if user == nil {
		t.Fatal("canonical OIDC user lookup returned nil")
	}

	assert.Equal(t, idpLookupAccount, user.Name)
	assert.Equal(t, idpLookupUniqueID, user.ID)
	assert.Equal(t, idpLookupDisplayName, user.DisplayName)
	assert.Equal(t, []string{"group-a", "group-b"}, user.Groups)
	assert.Equal(t, []string{"cn=group-a,dc=example,dc=test", "cn=group-b,dc=example,dc=test"}, user.GroupDistinguishedNames)
	assert.Equal(t, idpLookupTOTPSecretField, user.TOTPSecretField)
	assert.Equal(t, idpLookupTOTPRecoveryField, user.TOTPRecoveryField)
	assert.Equal(t, []any{"lookup@example.test"}, user.Attributes["mail"])
}

type idpLookupPlugin struct {
	backend       pluginapi.Backend
	subjectSource pluginapi.SubjectSource
}

// Metadata describes the synthetic native IdP lookup plugin.
func (p *idpLookupPlugin) Metadata() pluginapi.Metadata {
	return pluginapi.Metadata{Name: idpLookupModuleName, Version: "test", APIVersion: pluginapi.APIVersion}
}

// Register exposes the explicit backend and a canary that must not receive ambient dispatch.
func (p *idpLookupPlugin) Register(registrar pluginapi.Registrar) error {
	if err := registrar.RegisterBackend(p.backend); err != nil {
		return err
	}

	return registrar.RegisterSubjectSource(p.subjectSource)
}

type idpLegacySubjectSourceCanary struct {
	called      bool
	sawIdentity bool
}

// Descriptor identifies the legacy source that must remain inactive outside the generation catalog.
func (s *idpLegacySubjectSourceCanary) Descriptor() pluginapi.SourceDescriptor {
	return pluginapi.SourceDescriptor{Name: "identity_readback", AbortPolicy: pluginapi.AbortPolicyNone}
}

// Evaluate records any forbidden ambient legacy-source dispatch.
func (s *idpLegacySubjectSourceCanary) Evaluate(_ context.Context, request pluginapi.SubjectRequest) (pluginapi.SubjectResult, error) {
	s.called = true
	identity := request.BackendResult.Identity
	s.sawIdentity = identity.UniqueUserIDField == idpLookupUniqueIDField &&
		identity.DisplayNameField == idpLookupDisplayNameField &&
		identity.TOTPSecretField == idpLookupTOTPSecretField &&
		identity.TOTPRecoveryField == idpLookupTOTPRecoveryField &&
		len(identity.Groups) == 2 && len(identity.GroupDistinguishedNames) == 2

	return pluginapi.SubjectResult{Rejected: !s.sawIdentity}, nil
}

type idpLookupPluginBackend struct {
	called    bool
	sawNoAuth bool
}

// Name returns the plugin-local backend name.
func (b *idpLookupPluginBackend) Name() string {
	return idpLookupBackendName
}

// VerifyPassword returns identity metadata without accessing the credential provider.
func (b *idpLookupPluginBackend) VerifyPassword(_ context.Context, request pluginapi.BackendAuthRequest) (pluginapi.BackendResult, error) {
	b.called = true
	b.sawNoAuth = request.Snapshot.Runtime.NoAuth

	return pluginapi.BackendResult{
		Attributes: map[string][]string{
			"uid":                     {idpLookupAccount},
			"mail":                    {request.Username},
			idpLookupUniqueIDField:    {idpLookupUniqueID},
			idpLookupDisplayNameField: {idpLookupDisplayName},
		},
		Identity: pluginapi.BackendIdentityResult{
			UniqueUserIDField:       idpLookupUniqueIDField,
			DisplayNameField:        idpLookupDisplayNameField,
			TOTPSecretField:         idpLookupTOTPSecretField,
			TOTPRecoveryField:       idpLookupTOTPRecoveryField,
			Groups:                  []string{"group-b", "group-a"},
			GroupDistinguishedNames: []string{"cn=group-b,dc=example,dc=test", "cn=group-a,dc=example,dc=test"},
		},
		Account:      idpLookupAccount,
		AccountField: "uid",
		UserFound:    true,
	}, nil
}

// ListAccounts is unused by the NoAuth identity lookup path.
func (b *idpLookupPluginBackend) ListAccounts(context.Context, pluginapi.AccountListRequest) (pluginapi.AccountListResult, error) {
	return pluginapi.AccountListResult{}, nil
}

const (
	testRedisPrefix = "test:"
	testIssuer      = "https://issuer.example.com"
	testClientID    = "client1"
	testUserID      = "user123"
	testScopeClaim  = "openid profile"

	claimIssuer   = "iss"
	claimSubject  = "sub"
	claimAudience = "aud"
	claimIssuedAt = "iat"
	claimExpires  = "exp"
	claimScope    = "scope"
	claimClientID = "client_id"

	fixedClientCredentialsTokenBody = "fixed-client-credentials-token"
)

var errUnexpectedRedisActivity = errors.New("unexpected Redis activity")

func generateTestKey() string {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemData := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})

	return string(pemData)
}

type mockIdpConfig struct {
	*config.FileSettings
	oidc     config.OIDCConfig
	saml     config.SAML2Config
	webAuthn config.WebAuthn
}

type mockTokenGenerator struct {
	token string
	err   error
	calls int
}

func (m *mockTokenGenerator) GenerateToken(prefix string) (string, error) {
	m.calls++

	if m.err != nil {
		return "", m.err
	}

	return prefix + m.token, nil
}

type blockingTokenGenerator struct {
	token   string
	entered chan struct{}
	release chan struct{}
}

// GenerateToken pauses issuance so tests can mutate the caller-owned scope slice safely.
func (g *blockingTokenGenerator) GenerateToken(prefix string) (string, error) {
	close(g.entered)
	<-g.release

	return prefix + g.token, nil
}

type redisActivityCounter struct {
	commands atomic.Int64
}

// DialHook leaves connection setup unchanged because only command activity matters here.
func (c *redisActivityCounter) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

// ProcessHook counts and rejects every Redis command attempted through the guarded client.
func (c *redisActivityCounter) ProcessHook(_ redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, _ redis.Cmder) error {
		c.commands.Add(1)

		return errUnexpectedRedisActivity
	}
}

// ProcessPipelineHook counts and rejects every Redis pipeline command attempt.
func (c *redisActivityCounter) ProcessPipelineHook(_ redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(_ context.Context, cmds []redis.Cmder) error {
		c.commands.Add(int64(len(cmds)))

		return errUnexpectedRedisActivity
	}
}

// Count returns the number of Redis commands observed by the guard.
func (c *redisActivityCounter) Count() int64 {
	return c.commands.Load()
}

type redisSessionValueCapture struct {
	value string
	mu    sync.Mutex
}

// Match validates a Redis expectation while capturing its serialized session value.
func (c *redisSessionValueCapture) Match(expected, actual []interface{}) error {
	for index := range expected {
		if expected[index] == "captured-session" {
			value, ok := actual[index].(string)
			if !ok {
				return fmt.Errorf("captured Redis session value has type %T", actual[index])
			}

			c.mu.Lock()
			c.value = value
			c.mu.Unlock()

			continue
		}

		if !reflect.DeepEqual(expected[index], actual[index]) {
			return fmt.Errorf("Redis SET argument %d = %#v, want %#v", index, actual[index], expected[index])
		}
	}

	return nil
}

// Value returns the last serialized session written to the selected key.
func (c *redisSessionValueCapture) Value() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.value
}

func (m *mockIdpConfig) GetIDP() *config.IDPSection {
	return &config.IDPSection{
		OIDC:     m.oidc,
		SAML2:    m.saml,
		WebAuthn: m.webAuthn,
	}
}

func (m *mockIdpConfig) GetServer() *config.ServerSection {
	return m.FileSettings.GetServer()
}

// testSubjectEpochFloor is the independently pinned baseline epoch of a subject without an epoch key.
const testSubjectEpochFloor = idptest.SubjectEpochFloor

// testSubjectSlot independently derives the subject hash tag that groups one subject's token state.
func testSubjectSlot(subject string) string {
	return idptest.SubjectSlot(subject)
}

// testSubjectKey returns one key inside the Redis Cluster slot of a subject.
func testSubjectKey(subject string, suffix string) string {
	return idptest.SubjectKey(testRedisPrefix, subject, suffix)
}

// testTokenLocatorKey returns the single-key locator of a bearer reference.
func testTokenLocatorKey(reference string) string {
	return idptest.TokenLocatorKey(testRedisPrefix, reference)
}

// testTokenLocatorPattern returns a regular expression for locators whose reference matches referencePattern.
func testTokenLocatorPattern(referencePattern string) string {
	return idptest.TokenLocatorPattern(testRedisPrefix, referencePattern)
}

// testAccessTokenKey returns the subject-slot record key of an opaque access token.
func testAccessTokenKey(subject string, token string) string {
	return testSubjectKey(subject, "access_token:"+testAccessTokenReference(token))
}

// expectAccessTokenLookup expects the locator read followed by the same-slot record and epoch read.
func expectAccessTokenLookup(mock redismock.ClientMock, subject string, token string, sessionData string) {
	expectAccessTokenState(mock, subject, token).SetVal([]any{sessionData, nil})
}

// expectAccessTokenState expects the locator read and returns the pending same-slot record and epoch read.
func expectAccessTokenState(mock redismock.ClientMock, subject string, token string) *redismock.ExpectedSlice {
	mock.ExpectGet(testTokenLocatorKey(testAccessTokenReference(token))).SetVal(testSubjectSlot(subject))

	return mock.ExpectMGet(testAccessTokenKey(subject, token), testUserTokenEpochKey(subject))
}

// expectMissingAccessToken expects a bearer lookup that finds no locator.
func expectMissingAccessToken(mock redismock.ClientMock, token string) {
	mock.ExpectGet(testTokenLocatorKey(testAccessTokenReference(token))).RedisNil()
}

// expectAccessTokenLocatorError expects a bearer lookup whose locator read fails at the backend.
func expectAccessTokenLocatorError(mock redismock.ClientMock, token string, err error) {
	mock.ExpectGet(testTokenLocatorKey(testAccessTokenReference(token))).SetErr(err)
}

// expectAccessTokenDelete expects the locator read and the atomic subject-slot delete with locator cleanup.
func expectAccessTokenDelete(mock redismock.ClientMock, subject string, token string) {
	reference := testAccessTokenReference(token)
	mock.ExpectGet(testTokenLocatorKey(reference)).SetVal(testSubjectSlot(subject))
	mock.ExpectEval(trackedTokenDeleteScript, []string{testAccessTokenKey(subject, token), testUserAccessTokensKey(subject)}, reference).SetVal(int64(1))
	mock.ExpectDel(testTokenLocatorKey(reference)).SetVal(1)
}

func testDeniedAccessTokenKey(token string) string {
	sum := sha256.Sum256([]byte(oidcDeniedAccessTokenDigestDomain + token))

	return testRedisPrefix + "oidc:denied_access_token:" + oidcDeniedAccessTokenDigestMarker + hex.EncodeToString(sum[:])
}

// testLegacyDeniedAccessTokenKey returns the pre-digest denylist key that embedded the raw token.
func testLegacyDeniedAccessTokenKey(token string) string {
	return testRedisPrefix + "oidc:denied_access_token:" + token
}

// expectDeniedAccessTokenLookup registers the pipelined digest and legacy denylist reads.
func expectDeniedAccessTokenLookup(mock redismock.ClientMock, token string, denied bool) {
	entries := int64(0)
	if denied {
		entries = 1
	}

	mock.ExpectExists(testDeniedAccessTokenKey(token)).SetVal(entries)
	mock.ExpectExists(testLegacyDeniedAccessTokenKey(token)).SetVal(0)
}

// expectDeniedAccessTokenWrite registers the pipelined digest and legacy denylist writes of one release.
func expectDeniedAccessTokenWrite(mock redismock.ClientMock, token string, ttl time.Duration) {
	mock.ExpectSet(testDeniedAccessTokenKey(token), "1", ttl).SetVal("OK")
	mock.ExpectSet(testLegacyDeniedAccessTokenKey(token), "1", ttl).SetVal("OK")
}

// expectDeniedAccessTokenLookupError registers a pipelined denylist read that fails at the backend.
// The mock stops a pipeline at its first failing command, so only the digest read is expected.
func expectDeniedAccessTokenLookupError(mock redismock.ClientMock, token string, err error) {
	mock.ExpectExists(testDeniedAccessTokenKey(token)).SetErr(err)
}

func testUserAccessTokensKey(userID string) string {
	return testSubjectKey(userID, "access_tokens")
}

// testAccessTokenReference returns the bounded Redis reference for an opaque bearer token.
func testAccessTokenReference(token string) string {
	domain := "oidc-static-access"
	if strings.HasPrefix(token, definitions.OIDCTokenPrefixAccessToken+dcr.ClientIDPrefix) {
		domain = "oidc-dynamic-access"
	}

	return rediscli.NewSecurityManager(secret.Value{}).IndexDigest(domain, token)
}

// testStaticRefreshTokenReference returns the bounded Redis reference for a static bearer token.
func testStaticRefreshTokenReference(token string) string {
	return rediscli.NewSecurityManager(secret.Value{}).IndexDigest("oidc-static-refresh", token)
}

// testStaticRefreshTokenKey returns the subject-slot storage key for a static refresh token.
func testStaticRefreshTokenKey(subject string, token string) string {
	return testSubjectKey(subject, "static_refresh_token:"+testStaticRefreshTokenReference(token))
}

// testStaticUserRefreshTokensKey returns the subject-slot static refresh-token index key.
func testStaticUserRefreshTokensKey(userID string) string {
	return testSubjectKey(userID, "static_refresh_tokens")
}

// testUserTokenEpochKey returns the authoritative subject-wide token epoch key.
func testUserTokenEpochKey(userID string) string {
	return testSubjectKey(userID, "epoch")
}

func testOIDCKeysHashKey() string {
	return testRedisPrefix + oidckeys.RedisKeyOIDCKeys
}

type idpTraceSpanCollector struct {
	mu    sync.Mutex
	spans []sdktrace.ReadOnlySpan
}

func (c *idpTraceSpanCollector) ExportSpans(_ context.Context, spans []sdktrace.ReadOnlySpan) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.spans = append(c.spans, spans...)

	return nil
}

func (c *idpTraceSpanCollector) Shutdown(context.Context) error {
	return nil
}

func (c *idpTraceSpanCollector) findSpan(name string) (sdktrace.ReadOnlySpan, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, span := range c.spans {
		if span.Name() == name {
			return span, true
		}
	}

	return nil, false
}

func installIDPTraceTestProvider(tp *sdktrace.TracerProvider) func() {
	previousProvider := otel.GetTracerProvider()

	otel.SetTracerProvider(tp)

	return func() {
		otel.SetTracerProvider(previousProvider)

		_ = tp.Shutdown(context.Background())
	}
}

func assertIDPSpanRecorded(t *testing.T, collector *idpTraceSpanCollector, name string) sdktrace.ReadOnlySpan {
	t.Helper()

	span, found := collector.findSpan(name)
	if !found {
		t.Fatalf("span %q was not recorded", name)
	}

	return span
}

func newTestIDPWithMock(t *testing.T, oidcCfg config.OIDCConfig) (*NauthilusIDP, redismock.ClientMock, rediscli.Client) {
	t.Helper()

	cfg := &mockIdpConfig{
		FileSettings: &config.FileSettings{
			Server: &config.ServerSection{
				Redis: config.Redis{
					Prefix: testRedisPrefix,
				},
			},
		},
		oidc: oidcCfg,
	}
	db, mock := redismock.NewClientMock()
	redisClient := rediscli.NewTestClient(db)

	return NewNauthilusIDP(&deps.Deps{Cfg: cfg, Redis: redisClient}), mock, redisClient
}

func signedTestAccessToken(t *testing.T, kid string, pemData string) string {
	t.Helper()

	return signedTestTokenWithClaims(t, kid, pemData, jwt.MapClaims{
		claimIssuer:                     testIssuer,
		claimSubject:                    testUserID,
		claimAudience:                   testClientID,
		claimIssuedAt:                   time.Now().Add(-time.Minute).Unix(),
		claimExpires:                    time.Now().Add(time.Hour).Unix(),
		claimScope:                      testScopeClaim,
		definitions.ClaimTokenType:      definitions.TokenTypeAccessToken,
		definitions.ClaimUserTokenEpoch: testSubjectEpochFloor,
	})
}

func signedTestTokenWithClaims(t *testing.T, kid string, pemData string, claims jwt.MapClaims) string {
	t.Helper()

	signer, err := signing.NewRS256SignerFromPEM(pemData, kid)
	assert.NoError(t, err)

	tokenString, err := signer.Sign(claims)
	assert.NoError(t, err)

	return tokenString
}

func redisKeyMetadataJSON(t *testing.T, kid string, pemData string) string {
	t.Helper()

	raw, err := json.Marshal(oidckeys.KeyMetadata{
		ID:        kid,
		PEM:       pemData,
		Algorithm: signing.AlgorithmRS256,
		CreatedAt: time.Now().Add(-time.Minute),
		ExpiresAt: time.Now().Add(time.Hour),
	})
	assert.NoError(t, err)

	return string(raw)
}

func TestNauthilusIDP_Tokens(t *testing.T) {
	fixture := newIDPTokenTestFixture(t)

	t.Run("FindClient", func(t *testing.T) {
		assertIDPFindClient(t, fixture)
	})

	t.Run("IsDelayedResponse", func(t *testing.T) {
		assertIDPDelayedResponse(t, fixture)
	})

	t.Run("IssueAndValidateToken", func(t *testing.T) {
		assertIssueAndValidateToken(t, fixture)
	})

	t.Run("IssueWithoutOpenIDScope", func(t *testing.T) {
		assertIssueWithoutOpenIDScope(t, fixture)
	})

	t.Run("IssueWithOfflineAccess", func(t *testing.T) {
		assertIssueWithOfflineAccess(t, fixture)
	})

	t.Run("ExchangeRefreshToken_WithJWTAccessToken", func(t *testing.T) {
		assertExchangeRefreshTokenWithJWTAccessToken(t, fixture)
	})

	t.Run("ExchangeRefreshToken_WithOpaqueAccessToken", func(t *testing.T) {
		assertExchangeRefreshTokenWithOpaqueAccessToken(t, fixture)
	})

	t.Run("ExchangeRefreshToken_WithoutRotation_ReusesRefreshToken", func(t *testing.T) {
		assertExchangeRefreshTokenWithoutRotation(t, fixture)
	})

	t.Run("GetClaimsWithScopes", func(t *testing.T) {
		assertGetClaimsWithScopes(t, fixture)
	})

	t.Run("FilterScopes", func(t *testing.T) {
		assertFilterScopes(t, fixture)
	})

	t.Run("IssueWithImpliedOfflineAccess", func(t *testing.T) {
		assertIssueWithImpliedOfflineAccess(t, fixture)
	})

	t.Run("ValidateToken_Heuristic", func(t *testing.T) {
		assertValidateTokenHeuristic(t, fixture)
	})
}

type idpTokenTestFixture struct {
	cfg       *mockIdpConfig
	idp       *NauthilusIDP
	mock      redismock.ClientMock
	ctx       context.Context
	fixedTime time.Time
}

// newIDPTokenTestFixture builds the shared IDP token test fixture.
func newIDPTokenTestFixture(t *testing.T) idpTokenTestFixture {
	t.Helper()

	cfg := idpTokenTestConfig()
	db, mock := redismock.NewClientMock()
	redisClient := rediscli.NewTestClient(db)
	idp := NewNauthilusIDP(&deps.Deps{Cfg: cfg, Redis: redisClient})
	idp.tokenGen = &mockTokenGenerator{token: "fixed-token"}

	return idpTokenTestFixture{
		cfg:       cfg,
		idp:       idp,
		mock:      mock,
		ctx:       t.Context(),
		fixedTime: time.Date(2026, 1, 26, 8, 0, 0, 0, time.UTC),
	}
}

// idpTokenTestConfig returns the OIDC configuration for token tests.
func idpTokenTestConfig() *mockIdpConfig {
	return &mockIdpConfig{
		FileSettings: &config.FileSettings{
			Server: &config.ServerSection{
				Redis: config.Redis{
					Prefix: testRedisPrefix,
				},
			},
		},
		oidc: idpTokenOIDCConfig(),
	}
}

// idpTokenOIDCConfig returns the OIDC client and scope fixture.
func idpTokenOIDCConfig() config.OIDCConfig {
	return config.OIDCConfig{
		Issuer:       testIssuer,
		SigningKeys:  []config.OIDCKey{{ID: "default", Key: secret.New(generateTestKey()), Active: true}},
		CustomScopes: idpTokenCustomScopes(),
		Clients: []config.OIDCClient{
			{
				ClientID:             testClientID,
				RedirectURIs:         []string{"http://localhost/cb"},
				DelayedResponse:      true,
				AccessTokenLifetime:  2 * time.Hour,
				RefreshTokenLifetime: 7 * 24 * time.Hour,
			},
		},
	}
}

// idpTokenCustomScopes returns custom scope metadata for token tests.
func idpTokenCustomScopes() []config.Oauth2CustomScope {
	return []config.Oauth2CustomScope{
		{
			Name:        "resource",
			Description: "Resource scope for access claims",
			Claims: []config.OIDCCustomClaim{
				{Name: "resource.role", Type: definitions.ClaimTypeStringArray},
			},
		},
		{
			Name:        "roles",
			Description: "Role scope for compatibility mappings",
			Claims: []config.OIDCCustomClaim{
				{Name: "roles", Type: definitions.ClaimTypeStringArray},
			},
		},
	}
}

// assertIDPFindClient verifies client lookup behavior.
func assertIDPFindClient(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	client, found := fixture.idp.FindClient(testClientID)
	assert.True(t, found)
	assert.Equal(t, testClientID, client.ClientID)

	_, found = fixture.idp.FindClient("nonexistent")
	assert.False(t, found)
}

// assertIDPDelayedResponse verifies delayed-response client lookup behavior.
func assertIDPDelayedResponse(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	assert.True(t, fixture.idp.IsDelayedResponse(t.Context(), testClientID, ""))
	assert.False(t, fixture.idp.IsDelayedResponse(t.Context(), "nonexistent", ""))
}

// assertIssueAndValidateToken verifies ID token issuance and validation.
func assertIssueAndValidateToken(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	session := testOIDCSession([]string{"openid", "profile"}, fixture.fixedTime)
	session.Nonce = "test-nonce"
	expectUserTokenEpoch(fixture.mock, session.UserID)

	idToken, accessToken, refreshToken, expiresIn, err := fixture.idp.IssueTokens(fixture.ctx, session)
	assert.NoError(t, err)
	assert.NotEmpty(t, idToken)
	assert.NotEmpty(t, accessToken)
	assert.Empty(t, refreshToken)
	assert.Equal(t, 2*time.Hour, expiresIn)

	claims, err := fixture.idp.ValidateToken(fixture.ctx, idToken)
	assert.NoError(t, err)
	assert.Equal(t, testUserID, claims[claimSubject])
	assert.Equal(t, testIssuer, claims[claimIssuer])
	assert.Equal(t, "test-nonce", claims["nonce"])
}

// assertIssueWithoutOpenIDScope verifies that non-OIDC OAuth scopes do not emit an ID token.
func assertIssueWithoutOpenIDScope(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	session := testOIDCSession([]string{"profile"}, fixture.fixedTime)
	session.Nonce = "test-nonce"
	expectUserTokenEpoch(fixture.mock, session.UserID)

	idToken, accessToken, refreshToken, expiresIn, err := fixture.idp.IssueTokens(fixture.ctx, session)
	assert.NoError(t, err)
	assert.Empty(t, idToken, "id_token must be empty when openid scope is not requested")
	assert.NotEmpty(t, accessToken)
	assert.Empty(t, refreshToken)
	assert.Equal(t, 2*time.Hour, expiresIn)
}

// assertIssueWithOfflineAccess verifies refresh-token issuance for offline access.
func assertIssueWithOfflineAccess(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	session := testOIDCSession([]string{"openid", "offline_access"}, fixture.fixedTime)
	expectUserTokenEpoch(fixture.mock, session.UserID)
	expectFixedRefreshTokenStore(fixture.mock)

	idToken, accessToken, refreshToken, _, err := fixture.idp.IssueTokens(fixture.ctx, session)
	assert.NoError(t, err)
	assert.NotEmpty(t, idToken)
	assert.NotEmpty(t, accessToken)
	assert.Equal(t, "na_rt_fixed-token", refreshToken)
	assert.Equal(t, accessToken, session.AccessToken, "session must track access token")
	assert.NoError(t, fixture.mock.ExpectationsWereMet())
}

// assertExchangeRefreshTokenWithJWTAccessToken verifies refresh exchange with JWT access-token revocation.
func assertExchangeRefreshTokenWithJWTAccessToken(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	session := testRefreshOIDCSession("header.payload.signature", fixture.fixedTime)
	refreshToken := "old-rt"
	sessionData, _ := json.Marshal(session)
	expectJWTRefreshTokenExchange(fixture.mock, refreshToken, session.AccessToken, string(sessionData))

	assertRefreshTokenExchange(t, fixture, session, refreshToken, "na_rt_fixed-token")
}

// assertExchangeRefreshTokenWithOpaqueAccessToken verifies refresh exchange with opaque access-token revocation.
func assertExchangeRefreshTokenWithOpaqueAccessToken(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	session := testRefreshOIDCSession("na_at_old-opaque-token", fixture.fixedTime)
	refreshToken := "old-rt-opaque"
	sessionData, _ := json.Marshal(session)
	expectOpaqueRefreshTokenExchange(fixture.mock, refreshToken, session.AccessToken, string(sessionData))

	assertRefreshTokenExchange(t, fixture, session, refreshToken, "na_rt_fixed-token")
}

// assertExchangeRefreshTokenWithoutRotation verifies stable refresh-token reuse when rotation is disabled.
func assertExchangeRefreshTokenWithoutRotation(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	session := testRefreshOIDCSession("header.payload.signature", fixture.fixedTime)
	refreshToken := "stable-rt"

	restore := disableRefreshTokenRotation(&fixture.cfg.oidc.Clients[0])
	defer restore()

	sessionData, _ := json.Marshal(session)
	expectStableRefreshTokenExchange(fixture.mock, refreshToken, session.AccessToken, string(sessionData))

	_, idToken, accessToken, newRefreshToken, _, err := fixture.idp.ExchangeRefreshToken(fixture.ctx, refreshToken, testClientID)
	assert.NoError(t, err)
	assert.NotEmpty(t, idToken)
	assert.NotEmpty(t, accessToken)
	assert.Empty(t, newRefreshToken)

	updatedSession := *session
	updatedSession.AccessToken = accessToken
	updatedSessionData, _ := json.Marshal(&updatedSession)
	expectStableRefreshTokenExchange(fixture.mock, refreshToken, accessToken, string(updatedSessionData))

	_, _, secondAccessToken, secondRefreshToken, _, err := fixture.idp.ExchangeRefreshToken(fixture.ctx, refreshToken, testClientID)
	assert.NoError(t, err)
	assert.NotEmpty(t, secondAccessToken)
	assert.Empty(t, secondRefreshToken)
	assert.NoError(t, fixture.mock.ExpectationsWereMet())
}

// testOIDCSession builds a basic user session for token issuance tests.
func testOIDCSession(scopes []string, authTime time.Time) *OIDCSession {
	return &OIDCSession{
		ClientID: testClientID,
		UserID:   testUserID,
		Scopes:   scopes,
		AuthTime: authTime,
	}
}

// testRefreshOIDCSession builds a refresh-token session with an existing access token.
func testRefreshOIDCSession(accessToken string, authTime time.Time) *OIDCSession {
	session := testOIDCSession([]string{"openid", "offline_access"}, authTime)
	session.AccessToken = accessToken
	session.DynamicUserEpoch = testSubjectEpochFloor

	return session
}

// expectFixedRefreshTokenStore expects persistence of the deterministic mock refresh token.
func expectFixedRefreshTokenStore(mock redismock.ClientMock) {
	expectStaticRefreshTokenStore(mock, "na_rt_fixed-token")
}

// expectUserTokenEpoch expects an absent epoch to resolve to the baseline value.
// testDynamicClientKey returns the authoritative record key of a dynamic client in its own slot.
func testDynamicClientKey(clientID string) string {
	return idptest.DynamicClientKey(testRedisPrefix, clientID)
}

// expectDynamicClientRecord serves an active public-native dynamic client with the given registered scope.
func expectDynamicClientRecord(t *testing.T, mock redismock.ClientMock, clientID string, scope string) {
	t.Helper()

	record := &dcr.DynamicClientRecord{
		EffectiveMetadata: dcr.EffectiveMetadata{
			RedirectURIs:             []string{"http://127.0.0.1/callback"},
			GrantTypes:               []string{dcr.GrantAuthorizationCode},
			ResponseTypes:            []string{dcr.ResponseTypeCode},
			Scope:                    scope,
			TokenEndpointAuthMethod:  dcr.TokenEndpointAuthMethodNone,
			ApplicationType:          dcr.ApplicationTypeNative,
			SubjectType:              dcr.SubjectTypePublic,
			IDTokenSignedResponseAlg: dcr.IDTokenSigningAlgorithm,
		},
		ClientID:        clientID,
		Profile:         dcr.ProfileMailClientV1,
		ProfileVersion:  1,
		CreatedAt:       time.Now(),
		AccessTokenTTL:  5 * time.Minute,
		RefreshTokenTTL: time.Hour,
	}

	recordData, err := json.Marshal(record)
	assert.NoError(t, err)

	mock.ExpectGet(testDynamicClientKey(clientID)).SetVal(string(recordData))
}

func expectUserTokenEpoch(mock redismock.ClientMock, userID string) {
	mock.ExpectGet(testUserTokenEpochKey(userID)).RedisNil()
}

// expectStaticRefreshTokenStore expects the locator write and the epoch-guarded subject-slot storage script.
func expectStaticRefreshTokenStore(mock redismock.ClientMock, refreshToken string) {
	reference := testStaticRefreshTokenReference(refreshToken)
	keys := []string{
		regexp.QuoteMeta(testStaticRefreshTokenKey(testUserID, refreshToken)),
		regexp.QuoteMeta(testStaticUserRefreshTokensKey(testUserID)),
		regexp.QuoteMeta(testUserTokenEpochKey(testUserID)),
	}
	mock.ExpectSet(testTokenLocatorKey(reference), testSubjectSlot(testUserID), 7*24*time.Hour).SetVal("OK")
	mock.Regexp().ExpectEval(
		regexp.QuoteMeta(dynamicTrackedStoreScript),
		keys,
		".*",
		int64((7 * 24 * time.Hour).Milliseconds()),
		regexp.QuoteMeta(reference),
		testSubjectEpochFloor,
	).SetVal(int64(1))
}

// expectStaticRefreshTokenLoad expects the authoritative load of a static refresh token.
func expectStaticRefreshTokenLoad(mock redismock.ClientMock, refreshToken string, sessionData string) {
	reference := testStaticRefreshTokenReference(refreshToken)
	mock.ExpectGet(testTokenLocatorKey(reference)).SetVal(testSubjectSlot(testUserID))
	mock.ExpectMGet(testStaticRefreshTokenKey(testUserID, refreshToken), testUserTokenEpochKey(testUserID)).SetVal([]any{sessionData, nil})
}

// expectStaticRefreshTokenConsume expects an authoritative load followed by one atomic claim.
func expectStaticRefreshTokenConsume(mock redismock.ClientMock, refreshToken string, sessionData string) {
	reference := testStaticRefreshTokenReference(refreshToken)
	keys := []string{
		testStaticRefreshTokenKey(testUserID, refreshToken),
		testStaticUserRefreshTokensKey(testUserID),
		testUserTokenEpochKey(testUserID),
	}
	expectStaticRefreshTokenLoad(mock, refreshToken, sessionData)
	mock.ExpectEval(staticRefreshConsumeScript, keys, reference, testSubjectEpochFloor, sessionData).SetVal([]any{int64(1), sessionData})
	mock.ExpectDel(testTokenLocatorKey(reference)).SetVal(1)
}

// expectJWTRefreshTokenExchange expects JWT access-token denial and refresh-token rotation.
func expectJWTRefreshTokenExchange(mock redismock.ClientMock, refreshToken string, accessToken string, sessionData string) {
	expectStaticRefreshTokenConsume(mock, refreshToken, sessionData)
	expectDeniedAccessTokenWrite(mock, accessToken, 2*time.Hour)
	expectFixedRefreshTokenStore(mock)
}

// expectOpaqueRefreshTokenExchange expects opaque access-token deletion and refresh-token rotation.
func expectOpaqueRefreshTokenExchange(mock redismock.ClientMock, refreshToken string, accessToken string, sessionData string) {
	expectStaticRefreshTokenConsume(mock, refreshToken, sessionData)
	expectAccessTokenDelete(mock, testUserID, accessToken)
	expectFixedRefreshTokenStore(mock)
}

// expectStableRefreshTokenExchange expects refresh-token reuse without rotation.
func expectStableRefreshTokenExchange(mock redismock.ClientMock, refreshToken string, accessToken string, sessionData string) {
	expectStaticRefreshTokenConsume(mock, refreshToken, sessionData)
	expectDeniedAccessTokenWrite(mock, accessToken, 2*time.Hour)
	expectStaticRefreshTokenStore(mock, refreshToken)
}

// assertRefreshTokenExchange verifies the common rotated refresh-token exchange result.
func assertRefreshTokenExchange(t *testing.T, fixture idpTokenTestFixture, session *OIDCSession, refreshToken string, wantRefreshToken string) {
	t.Helper()

	exchangedSession, idToken, accessToken, newRefreshToken, _, err := fixture.idp.ExchangeRefreshToken(fixture.ctx, refreshToken, testClientID)
	if !assert.NoError(t, err) || !assert.NotNil(t, exchangedSession) {
		return
	}

	assert.Equal(t, session.UserID, exchangedSession.UserID)
	assert.NotEmpty(t, idToken)
	assert.NotEmpty(t, accessToken)
	assert.Equal(t, wantRefreshToken, newRefreshToken)
	assert.NoError(t, fixture.mock.ExpectationsWereMet())
}

// disableRefreshTokenRotation disables rotation for one client and returns a restore function.
func disableRefreshTokenRotation(client *config.OIDCClient) func() {
	originalClient := *client
	disabled := false
	client.RevokeRefreshToken = &disabled

	return func() {
		*client = originalClient
	}
}

// assertGetClaimsWithScopes verifies scope-gated ID and access token claims.
func assertGetClaimsWithScopes(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	user := testClaimsUser()
	client := testClaimsClient()
	ctx, _ := gin.CreateTestContext(nil)

	assertOpenIDClaimsOnly(t, fixture, ctx, user, client)
	assertEmailClaims(t, fixture, ctx, user, client)
	assertGroupResourceClaims(t, fixture, ctx, user, client)
	assertImpliedRoleClaims(t, fixture, ctx, user, client)
}

// testClaimsUser returns the user fixture for claim materialization tests.
func testClaimsUser() *backend.User {
	return &backend.User{
		ID:          testUserID,
		Name:        "jdoe",
		DisplayName: "John Doe",
		Attributes: bktype.AttributeMapping{
			"mail":     {"jdoe@example.com"},
			"memberOf": {"group1"},
		},
	}
}

// testClaimsClient returns the OIDC client fixture for claim materialization tests.
func testClaimsClient() *config.OIDCClient {
	return &config.OIDCClient{
		ClientID: testClientID,
		IDTokenClaims: config.IDTokenClaims{
			Mappings: []config.OIDCClaimMapping{
				{Claim: definitions.ClaimEmail, Attribute: "mail", Type: definitions.ClaimTypeString},
				{Claim: definitions.ClaimGroups, Attribute: "memberOf", Type: definitions.ClaimTypeStringArray},
				{Claim: "roles", Attribute: "memberOf", Type: definitions.ClaimTypeStringArray},
			},
		},
		AccessTokenClaims: config.AccessTokenClaims{
			Mappings: []config.OIDCClaimMapping{
				{Claim: "resource.role", Attribute: "memberOf", Type: definitions.ClaimTypeStringArray},
				{Claim: "roles", Attribute: "memberOf", Type: definitions.ClaimTypeStringArray},
			},
		},
	}
}

// assertOpenIDClaimsOnly verifies defaults without optional scope claims.
func assertOpenIDClaimsOnly(t *testing.T, fixture idpTokenTestFixture, ctx *gin.Context, user *backend.User, client *config.OIDCClient) {
	t.Helper()

	idClaims, accessClaims, err := fixture.idp.GetClaims(ctx, user, client, []string{"openid"})
	assert.NoError(t, err)
	assert.Equal(t, testUserID, idClaims[claimSubject])
	assert.Equal(t, "John Doe", idClaims["name"])
	assert.Nil(t, idClaims["email"])
	assert.Nil(t, idClaims["groups"])
	assert.Nil(t, idClaims["roles"])
	assert.Nil(t, accessClaims["roles"])
	assert.Nil(t, accessClaims["resource.role"])
}

// assertEmailClaims verifies email scope materialization.
func assertEmailClaims(t *testing.T, fixture idpTokenTestFixture, ctx *gin.Context, user *backend.User, client *config.OIDCClient) {
	t.Helper()

	idClaims, accessClaims, err := fixture.idp.GetClaims(ctx, user, client, []string{"openid", "email"})
	assert.NoError(t, err)
	assert.Equal(t, "jdoe@example.com", idClaims["email"])
	assert.Nil(t, idClaims["groups"])
	assert.Nil(t, accessClaims["resource.role"])
}

// assertGroupResourceClaims verifies group and custom resource claim materialization.
func assertGroupResourceClaims(t *testing.T, fixture idpTokenTestFixture, ctx *gin.Context, user *backend.User, client *config.OIDCClient) {
	t.Helper()

	idClaims, accessClaims, err := fixture.idp.GetClaims(ctx, user, client, []string{"openid", "groups", "resource"})
	assert.NoError(t, err)
	assert.Nil(t, idClaims["email"])
	assert.Equal(t, []string{"group1"}, idClaims["groups"])
	assert.Nil(t, idClaims["roles"])
	assert.Equal(t, []string{"group1"}, accessClaims["resource.role"])
	assert.Nil(t, accessClaims["roles"])
}

// assertImpliedRoleClaims verifies compatibility role claims from implied scopes.
func assertImpliedRoleClaims(t *testing.T, fixture idpTokenTestFixture, ctx *gin.Context, user *backend.User, client *config.OIDCClient) {
	t.Helper()

	clientWithImpliedRoles := &config.OIDCClient{
		ClientID:          testClientID,
		Scopes:            []string{"openid", "roles"},
		ImpliedScopes:     []string{"roles"},
		IDTokenClaims:     client.IDTokenClaims,
		AccessTokenClaims: client.AccessTokenClaims,
	}
	filteredScopes := fixture.idp.FilterScopes(clientWithImpliedRoles, []string{"openid"})
	assert.Equal(t, []string{"openid", "roles"}, filteredScopes)

	idClaims, accessClaims, err := fixture.idp.GetClaims(ctx, user, clientWithImpliedRoles, filteredScopes)
	assert.NoError(t, err)
	assert.Equal(t, []string{"group1"}, idClaims["roles"])
	assert.Equal(t, []string{"group1"}, accessClaims["roles"])
}

// assertFilterScopes verifies requested and implied scope filtering.
func assertFilterScopes(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	for _, tc := range filterScopeCases() {
		t.Run(tc.name, func(t *testing.T) {
			filtered := fixture.idp.FilterScopes(tc.client, tc.requested)
			assert.Equal(t, tc.want, filtered)
		})
	}
}

type filterScopeCase struct {
	name      string
	client    *config.OIDCClient
	requested []string
	want      []string
}

// filterScopeCases returns scope filtering scenarios.
func filterScopeCases() []filterScopeCase {
	return []filterScopeCase{
		{
			name:      "requested allowed scopes",
			client:    &config.OIDCClient{ClientID: testClientID, Scopes: []string{"openid", "profile"}},
			requested: []string{"openid", "profile"},
			want:      []string{"openid", "profile"},
		},
		{
			name:      "requested mixed scopes",
			client:    &config.OIDCClient{ClientID: testClientID, Scopes: []string{"openid", "profile"}},
			requested: []string{"openid", "profile", "email", "invalid"},
			want:      []string{"openid", "profile"},
		},
		{
			name:      "default scopes when none configured",
			client:    &config.OIDCClient{ClientID: "client2"},
			requested: []string{"openid", "profile", "email", "groups", "offline_access", "invalid"},
			want:      []string{"openid", "profile", "email", "groups", "offline_access"},
		},
		{
			name:      "adds implied scopes when allowed",
			client:    &config.OIDCClient{ClientID: "client3", Scopes: []string{"openid", "profile", "offline_access", "roles"}, ImpliedScopes: []string{"offline_access", "roles"}},
			requested: []string{"openid", "profile"},
			want:      []string{"openid", "profile", "offline_access", "roles"},
		},
		{
			name:      "keeps stable order and deduplicates implied scopes",
			client:    &config.OIDCClient{ClientID: "client4", Scopes: []string{"openid", "profile", "offline_access"}, ImpliedScopes: []string{"offline_access", "offline_access"}},
			requested: []string{"openid", "offline_access"},
			want:      []string{"openid", "offline_access"},
		},
		{
			name:      "ignores implied scopes that are not allowed",
			client:    &config.OIDCClient{ClientID: "client5", Scopes: []string{"openid", "profile"}, ImpliedScopes: []string{"offline_access"}},
			requested: []string{"openid"},
			want:      []string{"openid"},
		},
	}
}

// assertIssueWithImpliedOfflineAccess verifies implied offline_access refresh issuance.
func assertIssueWithImpliedOfflineAccess(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	client := &config.OIDCClient{
		ClientID:             testClientID,
		Scopes:               []string{"openid", "profile", "offline_access"},
		ImpliedScopes:        []string{"offline_access"},
		RefreshTokenLifetime: 7 * 24 * time.Hour,
	}
	filteredScopes := fixture.idp.FilterScopes(client, []string{"openid", "profile"})
	assert.Equal(t, []string{"openid", "profile", "offline_access"}, filteredScopes)

	session := testOIDCSession(filteredScopes, fixture.fixedTime)
	expectUserTokenEpoch(fixture.mock, session.UserID)
	expectFixedRefreshTokenStore(fixture.mock)

	_, _, refreshToken, _, err := fixture.idp.IssueTokens(fixture.ctx, session)
	assert.NoError(t, err)
	assert.Equal(t, "na_rt_fixed-token", refreshToken)
	assert.NoError(t, fixture.mock.ExpectationsWereMet())
}

// assertValidateTokenHeuristic verifies JWT and opaque token Redis lookup routing.
func assertValidateTokenHeuristic(t *testing.T, fixture idpTokenTestFixture) {
	t.Helper()

	_, err := fixture.idp.ValidateToken(fixture.ctx, "header.payload.signature")
	assert.Error(t, err)
	assert.NoError(t, fixture.mock.ExpectationsWereMet(), "Redis should not have been hit for JWT-like token")

	opaqueToken := "na_at_someopaquevalue"
	expectMissingAccessToken(fixture.mock, opaqueToken)
	_, err = fixture.idp.ValidateToken(fixture.ctx, opaqueToken)
	assert.Error(t, err)
	assert.NoError(t, fixture.mock.ExpectationsWereMet(), "Redis should have been hit for opaque token")
}

func TestValidateTokenOpaqueUsesSingleSessionLookup(t *testing.T) {
	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
	})

	tokenString := "na_at_single-read"
	session := &OIDCSession{
		ClientID:          testClientID,
		UserID:            testUserID,
		Scopes:            []string{"openid", "profile"},
		AccessTokenClaims: map[string]any{"role": "reader"},
		DynamicUserEpoch:  testSubjectEpochFloor,
	}

	sessionData, err := json.Marshal(session)
	assert.NoError(t, err)

	expectAccessTokenLookup(mock, testUserID, tokenString, string(sessionData))

	claims, err := idp.ValidateToken(t.Context(), tokenString)
	assert.NoError(t, err)
	assert.Equal(t, testUserID, claims[claimSubject])
	assert.Equal(t, testClientID, claims[claimAudience])
	assert.Equal(t, testScopeClaim, claims[claimScope])
	assert.Equal(t, "reader", claims["role"])
	assert.NoError(t, mock.ExpectationsWereMet(), "opaque token validation must not reload the stored session")
}

func TestValidateTokenOpaqueRevalidatesDynamicClientAuthoritatively(t *testing.T) {
	const clientID = dcr.ClientIDPrefix + "opaque-policy-client"

	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
		DynamicClientRegistration: config.OIDCDynamicClientRegistrationConfig{
			Enabled:        true,
			RequiredScopes: []string{definitions.ScopeOpenID},
		},
	})
	tokenString := "na_at_dynamic-policy"
	issuedAt := time.Now().Add(-time.Minute)
	session := &OIDCSession{
		ClientID:             clientID,
		UserID:               testUserID,
		Scopes:               []string{definitions.ScopeOpenID},
		AccessTokenIssuedAt:  issuedAt,
		AccessTokenExpiresAt: issuedAt.Add(5 * time.Minute),
		DynamicUserEpoch:     testSubjectEpochFloor,
	}
	sessionData, err := json.Marshal(session)
	assert.NoError(t, err)

	expectAccessTokenLookup(mock, testUserID, tokenString, string(sessionData))
	expectDynamicClientRecord(t, mock, clientID, definitions.ScopeOpenID)

	claims, err := idp.ValidateToken(t.Context(), tokenString)
	assert.NoError(t, err)
	assert.Equal(t, clientID, claims[claimAudience])
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestIsDelayedResponseResolvesDynamicClientProfile(t *testing.T) {
	const clientID = dcr.ClientIDPrefix + "delayed-response-client"

	tests := []struct {
		expect  func(*testing.T, redismock.ClientMock)
		name    string
		delayed bool
		want    bool
	}{
		{
			name:    "profile enables delayed response",
			delayed: true,
			want:    true,
			expect: func(t *testing.T, mock redismock.ClientMock) {
				expectDynamicClientRecord(t, mock, clientID, definitions.ScopeOpenID)
			},
		},
		{
			name: "profile keeps delayed response disabled",
			expect: func(t *testing.T, mock redismock.ClientMock) {
				expectDynamicClientRecord(t, mock, clientID, definitions.ScopeOpenID)
			},
		},
		{
			name:    "unavailable dynamic client is not delayed",
			delayed: true,
			expect: func(_ *testing.T, mock redismock.ClientMock) {
				mock.ExpectGet(testDynamicClientKey(clientID)).SetErr(errors.New("redis unavailable"))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
				Issuer: testIssuer,
				DynamicClientRegistration: config.OIDCDynamicClientRegistrationConfig{
					Enabled:         true,
					RequiredScopes:  []string{definitions.ScopeOpenID},
					DelayedResponse: tt.delayed,
				},
			})

			tt.expect(t, mock)

			assert.Equal(t, tt.want, idp.IsDelayedResponse(t.Context(), clientID, ""))
			assert.NoError(t, mock.ExpectationsWereMet())
		})
	}
}

func TestValidateTokenJWTRevalidatesDynamicClientAuthoritatively(t *testing.T) {
	const clientID = dcr.ClientIDPrefix + "jwt-policy-client"

	tests := []struct {
		expect   func(*testing.T, redismock.ClientMock)
		name     string
		scope    string
		wantErr  string
		mfaLevel int
	}{
		{
			name:  "active client",
			scope: "openid profile",
			expect: func(t *testing.T, mock redismock.ClientMock) {
				expectDynamicClientRecord(t, mock, clientID, "openid profile")
			},
		},
		{
			// MFA is enforced at authorization; the JWT carries no MFA level to compare against.
			name:     "active client with required MFA",
			scope:    "openid profile",
			mfaLevel: 2,
			expect: func(t *testing.T, mock redismock.ClientMock) {
				expectDynamicClientRecord(t, mock, clientID, "openid profile")
			},
		},
		{
			name:    "revoked client",
			scope:   "openid",
			wantErr: "dynamic client is not active",
			expect: func(_ *testing.T, mock redismock.ClientMock) {
				mock.ExpectGet(testDynamicClientKey(clientID)).RedisNil()
			},
		},
		{
			name:    "scope narrowed by policy",
			scope:   "openid email",
			wantErr: "dynamic client policy changed",
			expect: func(t *testing.T, mock redismock.ClientMock) {
				expectDynamicClientRecord(t, mock, clientID, "openid email")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertDynamicJWTValidation(t, clientID, test.scope, test.mfaLevel, test.expect, test.wantErr)
		})
	}
}

// assertDynamicJWTValidation validates one signed dynamic-client JWT against a mocked registry state.
func assertDynamicJWTValidation(t *testing.T, clientID string, scope string, mfaLevel int, expect func(*testing.T, redismock.ClientMock), wantErr string) {
	t.Helper()

	assertDynamicJWTValidationWithIdentity(t, jwt.MapClaims{claimAudience: clientID}, scope, mfaLevel, expect, wantErr)
}

// assertDynamicJWTValidationWithIdentity validates one signed JWT whose client identity claims are given explicitly.
func assertDynamicJWTValidationWithIdentity(
	t *testing.T,
	identity jwt.MapClaims,
	scope string,
	mfaLevel int,
	expect func(*testing.T, redismock.ClientMock),
	wantErr string,
) {
	t.Helper()

	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
		DynamicClientRegistration: config.OIDCDynamicClientRegistrationConfig{
			Enabled:          true,
			RequiredScopes:   []string{definitions.ScopeOpenID},
			OptionalScopes:   []string{definitions.ScopeProfile},
			RequiredMFALevel: mfaLevel,
		},
	})
	mock.MatchExpectationsInOrder(false)

	kid := "dynamic-jwt-key"
	pemData := generateTestKey()
	claims := jwt.MapClaims{
		claimIssuer:                     testIssuer,
		claimSubject:                    testUserID,
		claimIssuedAt:                   time.Now().Add(-time.Minute).Unix(),
		claimExpires:                    time.Now().Add(4 * time.Minute).Unix(),
		claimScope:                      scope,
		definitions.ClaimTokenType:      definitions.TokenTypeAccessToken,
		definitions.ClaimUserTokenEpoch: testSubjectEpochFloor,
	}
	maps.Copy(claims, identity)
	tokenString := signedTestTokenWithClaims(t, kid, pemData, claims)

	mock.ExpectHGet(testOIDCKeysHashKey(), kid).SetVal(redisKeyMetadataJSON(t, kid, pemData))
	expectUserTokenEpoch(mock, testUserID)
	expect(t, mock)

	// Rejected dynamic clients fail before the denylist lookup.
	if wantErr == "" {
		expectDeniedAccessTokenLookup(mock, tokenString, false)
	}

	_, err := idp.ValidateToken(t.Context(), tokenString)
	if wantErr == "" {
		assert.NoError(t, err)
	} else if assert.Error(t, err) {
		assert.Contains(t, err.Error(), wantErr)
	}

	assert.NoError(t, mock.ExpectationsWereMet())
}

// TestValidateTokenJWTResolvesDynamicIssuerFromAuthorizedParty pins that a resource-bound JWT with an
// array audience still gets the dynamic-client checks instead of skipping them.
func TestValidateTokenJWTResolvesDynamicIssuerFromAuthorizedParty(t *testing.T) {
	const (
		clientID = dcr.ClientIDPrefix + "resource-client"
		resource = "https://mail.example.org/jmap"
	)

	tests := []struct {
		identity jwt.MapClaims
		expect   func(*testing.T, redismock.ClientMock)
		name     string
		wantErr  string
	}{
		{
			name:     "revoked client behind array audience",
			identity: jwt.MapClaims{claimAudience: []string{clientID, resource}, definitions.ClaimAuthorizedParty: clientID},
			wantErr:  "dynamic client is not active",
			expect: func(_ *testing.T, mock redismock.ClientMock) {
				mock.ExpectGet(testDynamicClientKey(clientID)).RedisNil()
			},
		},
		{
			name:     "active client behind array audience",
			identity: jwt.MapClaims{claimAudience: []string{clientID, resource}, definitions.ClaimAuthorizedParty: clientID},
			expect: func(t *testing.T, mock redismock.ClientMock) {
				expectDynamicClientRecord(t, mock, clientID, "openid profile")
			},
		},
		{
			name:     "array audience without authorized party",
			identity: jwt.MapClaims{claimAudience: []string{clientID, resource}},
			wantErr:  "no resolvable issuing client",
			expect:   func(*testing.T, redismock.ClientMock) {},
		},
		{
			name:     "malformed authorized party",
			identity: jwt.MapClaims{claimAudience: clientID, definitions.ClaimAuthorizedParty: 42},
			wantErr:  "no resolvable issuing client",
			expect:   func(*testing.T, redismock.ClientMock) {},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertDynamicJWTValidationWithIdentity(t, test.identity, "openid profile", 0, test.expect, test.wantErr)
		})
	}
}

func TestInvalidateOldAccessTokenDeniesDynamicJWTWithResolvedLifetime(t *testing.T) {
	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{Issuer: testIssuer})
	oldToken := "header.payload.signature"
	client := &config.OIDCClient{ClientID: dcr.ClientIDPrefix + "refresh-client", Source: config.OIDCClientSourceDCR, AccessTokenLifetime: 5 * time.Minute}

	// The dynamic client is not part of the static client list, so the resolved client must be used.
	expectDeniedAccessTokenWrite(mock, oldToken, 5*time.Minute)

	err := idp.invalidateOldAccessToken(t.Context(), &OIDCSession{ClientID: client.ClientID, AccessToken: oldToken}, client)
	assert.NoError(t, err)
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestValidateTokenOpaqueFailsClosedWhenDynamicClientUnavailable(t *testing.T) {
	const clientID = dcr.ClientIDPrefix + "opaque-unavailable-client"

	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
		DynamicClientRegistration: config.OIDCDynamicClientRegistrationConfig{
			Enabled:        true,
			RequiredScopes: []string{definitions.ScopeOpenID},
		},
	})
	tokenString := "na_at_dynamic-unavailable"
	sessionData, err := json.Marshal(&OIDCSession{ClientID: clientID, UserID: testUserID, Scopes: []string{definitions.ScopeOpenID}, DynamicUserEpoch: testSubjectEpochFloor})
	assert.NoError(t, err)

	expectAccessTokenLookup(mock, testUserID, tokenString, string(sessionData))
	mock.ExpectGet(testDynamicClientKey(clientID)).SetErr(errors.New("redis unavailable"))

	_, err = idp.ValidateToken(t.Context(), tokenString)
	assert.Error(t, err)
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestValidateDynamicAccessTokenLifetimeFailsClosed(t *testing.T) {
	now := time.Now()
	tests := []OIDCSession{
		{},
		{AccessTokenIssuedAt: now, AccessTokenExpiresAt: now},
		{AccessTokenIssuedAt: now.Add(-time.Minute), AccessTokenExpiresAt: now.Add(time.Hour)},
		{AccessTokenIssuedAt: now.Add(-time.Hour), AccessTokenExpiresAt: now.Add(-time.Minute)},
	}

	for index := range tests {
		if err := validateDynamicAccessTokenLifetime(&tests[index], 5*time.Minute, now); err == nil {
			t.Fatalf("case %d accepted invalid dynamic access-token lifetime", index)
		}
	}
}

func TestValidateTokenJWTResolvesRedisKeyByKID(t *testing.T) {
	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
	})
	mock.MatchExpectationsInOrder(false)

	kid := "redis-key-1"
	pemData := generateTestKey()
	tokenString := signedTestAccessToken(t, kid, pemData)

	mock.ExpectHGet(testOIDCKeysHashKey(), kid).SetVal(redisKeyMetadataJSON(t, kid, pemData))
	expectUserTokenEpoch(mock, testUserID)
	expectDeniedAccessTokenLookup(mock, tokenString, false)

	claims, err := idp.ValidateToken(t.Context(), tokenString)
	assert.NoError(t, err)
	assert.Equal(t, testUserID, claims[claimSubject])
	assert.NoError(t, mock.ExpectationsWereMet(), "JWT validation should resolve the public key by kid and still check the denylist")
}

func TestValidateTokenJWTRejectsDeniedTokenAfterSignatureValidation(t *testing.T) {
	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
	})
	mock.MatchExpectationsInOrder(false)

	kid := "denied-key-1"
	pemData := generateTestKey()
	tokenString := signedTestAccessToken(t, kid, pemData)

	mock.ExpectHGet(testOIDCKeysHashKey(), kid).SetVal(redisKeyMetadataJSON(t, kid, pemData))
	expectUserTokenEpoch(mock, testUserID)
	expectDeniedAccessTokenLookup(mock, tokenString, true)

	claims, err := idp.ValidateToken(t.Context(), tokenString)
	assert.Error(t, err)
	assert.Nil(t, claims)
	assert.Contains(t, err.Error(), "revoked")
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestValidateTokenJWTRejectsDenylistBackendFailure(t *testing.T) {
	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
	})
	mock.MatchExpectationsInOrder(false)

	kid := "denylist-error-key"
	pemData := generateTestKey()
	tokenString := signedTestAccessToken(t, kid, pemData)

	mock.ExpectHGet(testOIDCKeysHashKey(), kid).SetVal(redisKeyMetadataJSON(t, kid, pemData))
	expectUserTokenEpoch(mock, testUserID)
	expectDeniedAccessTokenLookupError(mock, tokenString, errors.New("redis unavailable"))

	claims, err := idp.ValidateToken(t.Context(), tokenString)
	assert.Error(t, err)
	assert.Nil(t, claims)
	assert.Contains(t, err.Error(), "revocation")
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestExchangeRefreshTokenRejectsDenylistWriteFailure(t *testing.T) {
	fixture := newIDPTokenTestFixture(t)
	session := testRefreshOIDCSession("header.payload.signature", fixture.fixedTime)
	refreshToken := "denylist-write-failure"
	sessionData, err := json.Marshal(session)
	assert.NoError(t, err)
	expectStaticRefreshTokenConsume(fixture.mock, refreshToken, string(sessionData))
	fixture.mock.ExpectSet(testDeniedAccessTokenKey(session.AccessToken), "1", 2*time.Hour).SetErr(errors.New("redis unavailable"))

	exchanged, _, accessToken, newRefreshToken, _, err := fixture.idp.ExchangeRefreshToken(fixture.ctx, refreshToken, testClientID)
	assert.Error(t, err)
	assert.Nil(t, exchanged)
	assert.Empty(t, accessToken)
	assert.Empty(t, newRefreshToken)
	assert.Contains(t, err.Error(), "invalidate previous access token")
	assert.NoError(t, fixture.mock.ExpectationsWereMet())
}

func TestIssueIDTokenReservedClaimsRemainCanonical(t *testing.T) {
	fixture := newIDPTokenTestFixture(t)
	session := testOIDCSession([]string{definitions.ScopeOpenID, definitions.ScopeProfile}, fixture.fixedTime)
	session.Nonce = "issuer-nonce"
	session.IDTokenClaims = map[string]any{
		"acr":                      "urn:evil:acr",
		"amr":                      []string{"pwd"},
		"aud":                      "evil-client",
		"custom_id":                "allowed",
		"exp":                      int64(1),
		"iat":                      int64(1),
		"iss":                      "https://evil.example.test",
		"nonce":                    "evil-nonce",
		"sub":                      "attacker",
		definitions.ClaimTokenType: definitions.TokenTypeAccessToken,
	}
	signer := &captureAccessTokenSigner{}

	_, err := fixture.idp.issueIDToken(session, signer, testIssuer, fixture.fixedTime, 2*time.Hour)
	assert.NoError(t, err)

	assert.Equal(t, testIssuer, signer.claims[claimIssuer])
	assert.Equal(t, testUserID, signer.claims[claimSubject])
	assert.Equal(t, testClientID, signer.claims[claimAudience])
	assert.Equal(t, fixture.fixedTime.Add(2*time.Hour).Unix(), signer.claims[claimExpires])
	assert.Equal(t, fixture.fixedTime.Unix(), signer.claims[claimIssuedAt])
	assert.Equal(t, "issuer-nonce", signer.claims["nonce"])
	assert.Nil(t, signer.claims["acr"])
	assert.Nil(t, signer.claims["amr"])
	assert.Nil(t, signer.claims[definitions.ClaimTokenType])
	assert.Equal(t, "allowed", signer.claims["custom_id"])
}

func TestValidateTokenForUserInfoRequiresOpenIDScope(t *testing.T) {
	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
	})
	mock.MatchExpectationsInOrder(false)

	kid := "userinfo-no-openid"
	pemData := generateTestKey()
	tokenString := signedTestTokenWithClaims(t, kid, pemData, jwt.MapClaims{
		claimIssuer:                     testIssuer,
		claimSubject:                    testUserID,
		claimAudience:                   testClientID,
		claimIssuedAt:                   time.Now().Add(-time.Minute).Unix(),
		claimExpires:                    time.Now().Add(time.Hour).Unix(),
		claimScope:                      definitions.ScopeProfile,
		definitions.ClaimTokenType:      definitions.TokenTypeAccessToken,
		definitions.ClaimUserTokenEpoch: testSubjectEpochFloor,
	})

	mock.ExpectHGet(testOIDCKeysHashKey(), kid).SetVal(redisKeyMetadataJSON(t, kid, pemData))
	expectUserTokenEpoch(mock, testUserID)
	expectDeniedAccessTokenLookup(mock, tokenString, false)

	claims, err := idp.ValidateTokenForUserInfo(t.Context(), tokenString)
	assert.Error(t, err)
	assert.Nil(t, claims)
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestValidateTokenForUserInfoAcceptsOpenIDScope(t *testing.T) {
	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
	})
	mock.MatchExpectationsInOrder(false)

	kid := "userinfo-openid"
	pemData := generateTestKey()
	tokenString := signedTestAccessToken(t, kid, pemData)

	mock.ExpectHGet(testOIDCKeysHashKey(), kid).SetVal(redisKeyMetadataJSON(t, kid, pemData))
	expectUserTokenEpoch(mock, testUserID)
	expectDeniedAccessTokenLookup(mock, tokenString, false)

	claims, err := idp.ValidateTokenForUserInfo(t.Context(), tokenString)
	assert.NoError(t, err)
	assert.Equal(t, testUserID, claims[claimSubject])
	assert.NoError(t, mock.ExpectationsWereMet())
}

func TestValidateTokenEmitsDiagnosticChildSpans(t *testing.T) {
	collector := &idpTraceSpanCollector{}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithSpanProcessor(sdktrace.NewSimpleSpanProcessor(collector)),
	)

	restore := installIDPTraceTestProvider(tp)
	defer restore()

	idp, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{
		Issuer: testIssuer,
	})
	mock.MatchExpectationsInOrder(false)

	kid := "trace-key-1"
	pemData := generateTestKey()
	tokenString := signedTestAccessToken(t, kid, pemData)

	mock.ExpectHGet(testOIDCKeysHashKey(), kid).SetVal(redisKeyMetadataJSON(t, kid, pemData))
	expectUserTokenEpoch(mock, testUserID)
	expectDeniedAccessTokenLookup(mock, tokenString, false)

	_, err := idp.ValidateToken(t.Context(), tokenString)
	assert.NoError(t, err)
	assert.NoError(t, mock.ExpectationsWereMet())

	assertIDPSpanRecorded(t, collector, "idp.validate_token")
	assertIDPSpanRecorded(t, collector, "idp.validate_token.jwt.verify")
	assertIDPSpanRecorded(t, collector, "idp.validate_token.jwt.key_resolve")
	assertIDPSpanRecorded(t, collector, "idp.validate_token.jwt.denylist")
}

func TestNauthilusIDP_FindSAMLServiceProvider_ReturnsSliceElement(t *testing.T) {
	cfg := &mockIdpConfig{
		FileSettings: &config.FileSettings{
			Server: &config.ServerSection{
				Redis: config.Redis{
					Prefix: testRedisPrefix,
				},
			},
		},
		saml: config.SAML2Config{
			ServiceProviders: []config.SAML2ServiceProvider{
				{
					Name:     "test-client",
					EntityID: "https://localhost:9095/saml/metadata",
					ACSURL:   "https://localhost:9095/saml/acs",
					SLOURL:   "https://localhost:9095/saml/slo",
				},
			},
		},
	}

	idp := NewNauthilusIDP(&deps.Deps{Cfg: cfg})

	sp, found := idp.FindSAMLServiceProvider("https://localhost:9095/saml/metadata")
	assert.True(t, found)

	if !assert.NotNil(t, sp) {
		return
	}

	sp.Name = "updated-client"

	assert.Equal(t, "updated-client", cfg.saml.ServiceProviders[0].Name)
}

func TestNauthilusIDP_ClientCredentials(t *testing.T) {
	idpInst := newClientCredentialsTestIDP()

	t.Run("IssueClientCredentialsToken_UnsupportedGrant", func(t *testing.T) {
		assertClientCredentialsTokenError(t, idpInst, "authcode-only", []string{"openid"}, "does not support client_credentials")
	})

	t.Run("IssueClientCredentialsToken_OpenIDScopeRejected", func(t *testing.T) {
		assertClientCredentialsTokenError(t, idpInst, "cc-client", []string{definitions.ScopeOpenID}, "openid scope is not allowed")
	})

	t.Run("IssueClientCredentialsToken_UnknownClient", func(t *testing.T) {
		assertClientCredentialsTokenError(t, idpInst, "nonexistent", nil, "client not found")
	})

	t.Run("IssueClientCredentialsToken_MixedScopesPersistNothing", func(t *testing.T) {
		assertMixedClientCredentialsScopesPersistNothing(t)
	})

	t.Run("SupportsGrantType", func(t *testing.T) {
		assertClientCredentialsGrantTypes(t, idpInst)
	})
}

func TestNauthilusIDP_ClientCredentialsResourceTokenParity(t *testing.T) {
	tokenTypes := []string{"jwt", accessTokenTypeOpaque}
	resources := []struct {
		name     string
		audience string
		scopes   []string
	}{
		{
			name:     "backchannel",
			audience: definitions.AudienceBackchannelAPI,
			scopes:   []string{"api.read"},
		},
		{
			name:     "policy",
			audience: definitions.AudiencePolicyAPI,
			scopes:   []string{definitions.ScopePolicyEvaluate},
		},
	}

	for _, tokenType := range tokenTypes {
		for _, resource := range resources {
			t.Run(tokenType+"_"+resource.name, func(t *testing.T) {
				idpInst, mock, capture := newClientCredentialsTokenTypeTestIDP(t, tokenType)
				expectUserTokenEpoch(mock, "cc-client")

				if tokenType == accessTokenTypeOpaque {
					expectOpaqueClientCredentialsTokenStore(mock, capture)
				}

				accessToken := issueClientCredentialsToken(t, idpInst, tokenType, resource.scopes)
				validationCount := 1

				if resource.audience == definitions.AudiencePolicyAPI {
					validationCount++
				}

				expectClientCredentialsTokenValidation(t, mock, capture, tokenType, accessToken, validationCount)
				assertClientCredentialsTokenClaims(t, idpInst, accessToken, resource.scopes, resource.audience)

				if resource.audience == definitions.AudiencePolicyAPI {
					assertPolicyClaimsAdapterAcceptsClientCredentialsToken(t, idpInst, accessToken, resource.scopes)
				}

				assert.NoError(t, mock.ExpectationsWereMet())
			})
		}
	}
}

func TestNauthilusIDP_ClientCredentialsScopesDetachedBeforeOpaquePersistence(t *testing.T) {
	idpInst, mock, capture := newClientCredentialsTokenTypeTestIDP(t, accessTokenTypeOpaque)
	expectUserTokenEpoch(mock, "cc-client")
	expectOpaqueClientCredentialsTokenStore(mock, capture)

	tokenGen := &blockingTokenGenerator{
		token:   fixedClientCredentialsTokenBody,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	idpInst.tokenGen = tokenGen

	scopes := []string{definitions.ScopePolicyEvaluate}
	result := make(chan error, 1)

	go func() {
		_, _, err := idpInst.IssueClientCredentialsToken(t.Context(), "cc-client", scopes)
		result <- err
	}()

	select {
	case <-tokenGen.entered:
	case <-time.After(time.Second):
		close(tokenGen.release)
		t.Fatal("client-credentials issuance did not reach token generation")
	}

	scopes[0] = definitions.ScopeAuthenticate

	close(tokenGen.release)

	assert.NoError(t, <-result)

	storedSession, err := idpInst.storage.decryptSession(capture.Value())
	if !assert.NoError(t, err) {
		return
	}

	assert.Equal(t, []string{definitions.ScopePolicyEvaluate}, storedSession.Scopes)
	assert.Equal(t, definitions.AudiencePolicyAPI, storedSession.AccessTokenAudience)
	assert.NoError(t, mock.ExpectationsWereMet())
}

// newClientCredentialsTestIDP builds the IDP fixture for client-credentials tests.
func newClientCredentialsTestIDP() *NauthilusIDP {
	cfg := &mockIdpConfig{
		FileSettings: &config.FileSettings{
			Server: &config.ServerSection{
				Redis: config.Redis{
					Prefix: testRedisPrefix,
				},
			},
		},
		oidc: clientCredentialsOIDCConfig(),
	}
	db, _ := redismock.NewClientMock()
	redisClient := rediscli.NewTestClient(db)

	return NewNauthilusIDP(&deps.Deps{Cfg: cfg, Redis: redisClient})
}

// newClientCredentialsTokenTypeTestIDP builds an IDP with observable Redis persistence.
func newClientCredentialsTokenTypeTestIDP(
	t *testing.T,
	tokenType string,
	extra ...config.OIDCClient,
) (*NauthilusIDP, redismock.ClientMock, *redisSessionValueCapture) {
	t.Helper()

	cfg := &mockIdpConfig{
		FileSettings: &config.FileSettings{
			Server: &config.ServerSection{
				Redis: config.Redis{Prefix: testRedisPrefix},
			},
		},
		oidc: clientCredentialsOIDCConfig(),
	}
	cfg.oidc.Clients[0].AccessTokenType = tokenType
	cfg.oidc.Clients = append(cfg.oidc.Clients, extra...)

	db, mock := redismock.NewClientMock()
	capture := &redisSessionValueCapture{}

	redisClient := rediscli.NewTestClient(db)
	idpInst := NewNauthilusIDP(&deps.Deps{Cfg: cfg, Redis: redisClient})
	idpInst.tokenGen = &mockTokenGenerator{token: fixedClientCredentialsTokenBody}

	return idpInst, mock, capture
}

// clientCredentialsOIDCConfig returns clients for client-credentials grant tests.
func clientCredentialsOIDCConfig() config.OIDCConfig {
	return config.OIDCConfig{
		Issuer:      testIssuer,
		SigningKeys: []config.OIDCKey{{ID: "default", Key: secret.New(generateTestKey()), Active: true}},
		Clients: []config.OIDCClient{
			{
				ClientID:     "cc-client",
				ClientSecret: secret.New("cc-secret"),
				GrantTypes:   []string{"client_credentials"},
				Scopes: []string{
					definitions.ScopeOpenID,
					definitions.ScopePolicyEvaluate,
					definitions.ScopePolicyDiagnostics,
					"api.read",
					"api.write",
				},
				AccessTokenLifetime: time.Hour,
			},
			{
				ClientID:     "authcode-only",
				ClientSecret: secret.New("secret"),
				RedirectURIs: []string{"http://localhost/cb"},
			},
		},
	}
}

// issueClientCredentialsToken issues one token and verifies its transport shape.
func issueClientCredentialsToken(t *testing.T, idpInst *NauthilusIDP, tokenType string, scopes []string) string {
	t.Helper()

	ctx := t.Context()
	accessToken, expiresIn, err := idpInst.IssueClientCredentialsToken(ctx, "cc-client", scopes)

	if !assert.NoError(t, err) {
		return ""
	}

	assert.NotEmpty(t, accessToken)
	assert.Equal(t, time.Hour, expiresIn)

	if tokenType == accessTokenTypeOpaque {
		assert.NotContains(t, accessToken, ".")
	} else {
		assert.Contains(t, accessToken, ".")
	}

	return accessToken
}

// assertClientCredentialsTokenClaims reloads and verifies exact issuer-owned claims.
func assertClientCredentialsTokenClaims(t *testing.T, idpInst *NauthilusIDP, accessToken string, scopes []string, audience string) {
	t.Helper()

	claims, err := idpInst.ValidateToken(t.Context(), accessToken)

	if !assert.NoError(t, err) {
		return
	}

	assert.NotEmpty(t, claims["exp"])
	assert.Equal(t, "cc-client", claims[claimSubject])
	assert.Equal(t, "cc-client", claims[claimClientID])
	assert.Equal(t, audience, claims[claimAudience])
	assert.Equal(t, testIssuer, claims[claimIssuer])
	assert.Equal(t, strings.Join(scopes, " "), claims[claimScope])
	assert.Equal(t, definitions.TokenTypeAccessToken, claims[definitions.ClaimTokenType])
}

// expectOpaqueClientCredentialsTokenStore requires and captures the complete token-session write pipeline.
func expectOpaqueClientCredentialsTokenStore(mock redismock.ClientMock, capture *redisSessionValueCapture) {
	accessToken := definitions.OIDCTokenPrefixAccessToken + fixedClientCredentialsTokenBody
	reference := testAccessTokenReference(accessToken)
	keys := []string{testAccessTokenKey("cc-client", accessToken), testUserAccessTokensKey("cc-client"), testUserTokenEpochKey("cc-client")}

	mock.ExpectSet(testTokenLocatorKey(reference), testSubjectSlot("cc-client"), time.Hour).SetVal("OK")

	mock.CustomMatch(capture.Match).ExpectEval(
		dynamicTrackedStoreScript,
		keys,
		"captured-session",
		time.Hour.Milliseconds(),
		reference,
		testSubjectEpochFloor,
	).SetVal(int64(1))
}

// expectClientCredentialsTokenValidation configures exact JWT denial or opaque reload reads.
func expectClientCredentialsTokenValidation(
	t *testing.T,
	mock redismock.ClientMock,
	capture *redisSessionValueCapture,
	tokenType string,
	accessToken string,
	count int,
) {
	t.Helper()

	if tokenType == accessTokenTypeOpaque {
		storedSession := capture.Value()

		if !assert.NotEmpty(t, storedSession) {
			return
		}

		for range count {
			expectAccessTokenLookup(mock, "cc-client", accessToken, storedSession)
		}

		return
	}

	for range count {
		expectUserTokenEpoch(mock, "cc-client")
		expectDeniedAccessTokenLookup(mock, accessToken, false)
	}
}

// assertPolicyClaimsAdapterAcceptsClientCredentialsToken verifies the real Policy claims boundary.
func assertPolicyClaimsAdapterAcceptsClientCredentialsToken(t *testing.T, idpInst *NauthilusIDP, accessToken string, scopes []string) {
	t.Helper()

	validator, err := callerauth.NewClaimsAccessTokenValidator(idpInst, testIssuer)

	if !assert.NoError(t, err) {
		return
	}

	validated, err := validator.ValidateAccessToken(t.Context(), []byte(accessToken))

	if !assert.NoError(t, err) {
		return
	}

	assert.Equal(t, "cc-client", validated.ClientID)
	assert.Equal(t, "cc-client", validated.Subject)
	assert.Equal(t, testIssuer, validated.Issuer)
	assert.Equal(t, definitions.TokenTypeAccessToken, validated.TokenType)
	assert.Equal(t, []string{definitions.AudiencePolicyAPI}, validated.Audiences)
	assert.Equal(t, scopes, validated.Scopes)
}

// assertMixedClientCredentialsScopesPersistNothing verifies rejection precedes token generation and Redis activity.
func assertMixedClientCredentialsScopesPersistNothing(t *testing.T) {
	t.Helper()

	cfg := &mockIdpConfig{
		FileSettings: &config.FileSettings{
			Server: &config.ServerSection{
				Redis: config.Redis{Prefix: testRedisPrefix},
			},
		},
		oidc: clientCredentialsOIDCConfig(),
	}
	cfg.oidc.Clients[0].AccessTokenType = accessTokenTypeOpaque

	db := redis.NewClient(&redis.Options{MaxRetries: -2})
	activity := &redisActivityCounter{}
	db.AddHook(activity)

	tokenGen := &mockTokenGenerator{token: "must-not-be-generated"}
	redisClient := rediscli.NewTestClient(db)
	idpInst := NewNauthilusIDP(&deps.Deps{Cfg: cfg, Redis: redisClient})
	idpInst.tokenGen = tokenGen

	_, _, err := idpInst.IssueClientCredentialsToken(
		t.Context(),
		"cc-client",
		[]string{definitions.ScopePolicyEvaluate, definitions.ScopeAuthenticate},
	)

	assert.ErrorIs(t, err, ErrClientCredentialsMixedResourceScopes)
	assert.Zero(t, tokenGen.calls)
	assert.Zero(t, activity.Count())
}

// assertClientCredentialsTokenError verifies a failing client-credentials token request.
func assertClientCredentialsTokenError(t *testing.T, idpInst *NauthilusIDP, clientID string, scopes []string, contains string) {
	t.Helper()

	_, _, err := idpInst.IssueClientCredentialsToken(t.Context(), clientID, scopes)
	if !assert.Error(t, err) {
		return
	}

	assert.Contains(t, err.Error(), contains)
}

// assertClientCredentialsGrantTypes verifies grant-type capability checks.
func assertClientCredentialsGrantTypes(t *testing.T, idpInst *NauthilusIDP) {
	t.Helper()

	ccClient, ok := idpInst.FindClient("cc-client")
	assert.True(t, ok)
	assert.True(t, ccClient.SupportsGrantType("client_credentials"))
	assert.False(t, ccClient.SupportsGrantType("authorization_code"))

	acClient, ok := idpInst.FindClient("authcode-only")
	assert.True(t, ok)
	assert.True(t, acClient.SupportsGrantType("authorization_code"))
	assert.False(t, acClient.SupportsGrantType("client_credentials"))
}

func TestResolveDynamicClientPreservesEnrollmentAndGlobalMFALevels(t *testing.T) {
	const clientID = dcr.ClientIDPrefix + "mfa-enrollment-client"

	registration := config.OIDCDynamicClientRegistrationConfig{
		Enabled: true, RequiredScopes: []string{definitions.ScopeOpenID},
		RequireMFA:       []string{definitions.MFAMethodTOTP, definitions.MFAMethodRecoveryCodes},
		SupportedMFA:     []string{definitions.MFAMethodTOTP, definitions.MFAMethodRecoveryCodes},
		RequiredMFALevel: 2,
	}
	instance, mock, _ := newTestIDPWithMock(t, config.OIDCConfig{Issuer: testIssuer, DynamicClientRegistration: registration})
	expectDynamicClientRecord(t, mock, clientID, definitions.ScopeOpenID)

	client, err := instance.ResolveClient(t.Context(), clientID)
	if assert.NoError(t, err) {
		assert.Equal(t, registration.RequireMFA, client.GetRequireMFA())
		assert.Equal(t, registration.SupportedMFA, client.GetSupportedMFA())
		assert.Equal(t, 2, client.GetRequiredMFALevel())
	}

	assert.NoError(t, mock.ExpectationsWereMet())
}

// TestNauthilusIDP_ClientCredentialsForAKeyClient pins RFC 7523 client authentication for service tokens: a client
// that signs in with private_key_jwt and holds no secret is confidential and receives a service token.
func TestNauthilusIDP_ClientCredentialsForAKeyClient(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}

	idpInst, mock, _ := newClientCredentialsTokenTypeTestIDP(t, "jwt", config.OIDCClient{
		ClientID:                "key-service",
		TokenEndpointAuthMethod: config.AuthorityPrivateKeyJWTAuth,
		ClientPublicKey:         testpki.PublicKeyPEM(&key.PublicKey),
		GrantTypes:              []string{definitions.OIDCFlowClientCredentials},
		Scopes:                  []string{"api.read"},
	})
	expectUserTokenEpoch(mock, "key-service")

	accessToken, _, err := idpInst.IssueClientCredentialsToken(t.Context(), "key-service", []string{"api.read"})
	if err != nil || accessToken == "" {
		t.Fatalf("a client that signs in with its key received no service token: %v", err)
	}
}
