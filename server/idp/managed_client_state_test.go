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
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/go-redis/redismock/v9"
	"github.com/golang-jwt/jwt/v5"
)

const (
	managedTestClientID = "managed-app"
	managedFileClientID = "portal"
)

// managedClientFixture is an identity provider whose tenant has managed clients, over a store in memory.
type managedClientFixture struct {
	idp     *NauthilusIDP
	mock    redismock.ClientMock
	service *managedclient.Service
	store   *managedclienttest.Store
	clock   *managedclienttest.Clock
}

// newManagedClientFixture builds the provider with the file client "portal" and one managed client.
func newManagedClientFixture(t *testing.T) *managedClientFixture {
	t.Helper()

	configured := &config.FileSettings{
		Server: &config.ServerSection{Redis: config.Redis{Prefix: testRedisPrefix}},
		IDP:    managedclienttest.Identity(config.OIDCClient{ClientID: managedFileClientID}),
	}
	clock := managedclienttest.NewClock()
	service, store := managedclienttest.Start(t, configured, clock)
	db, mock := redismock.NewClientMock()

	fixture := &managedClientFixture{
		idp:     NewNauthilusIDP(&deps.Deps{Cfg: configured, Redis: rediscli.NewTestClient(db), ManagedClients: service}),
		mock:    mock,
		service: service,
		store:   store,
		clock:   clock,
	}

	managedclienttest.Create(t, service, store, config.DefaultTenantName, managedTestClientID, managedclienttest.Confidential())

	return fixture
}

// remove deletes the managed client of the fixture.
func (f *managedClientFixture) remove(t *testing.T) {
	t.Helper()

	_, err := f.service.Delete(context.Background(), managedclient.Write{
		Tenant: config.DefaultTenantName, ID: managedTestClientID, Revision: managedstore.AnyRevision,
	})
	if err != nil {
		t.Fatalf("delete: %v", err)
	}

	f.store.Await(t)
}

// recreate lets the grace period pass and creates a new client under the identifier of the deleted one.
func (f *managedClientFixture) recreate(t *testing.T) {
	t.Helper()

	f.clock.Advance(16 * time.Minute)
	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, managedTestClientID, managedclienttest.Confidential())
}

// TestManagedClientResolvesBetweenFileAndRegistration pins the place of managed clients in the registry and
// what the protocol paths get for one.
func TestManagedClientResolvesBetweenFileAndRegistration(t *testing.T) {
	f := newManagedClientFixture(t)

	client, err := f.idp.ResolveClient(t.Context(), managedTestClientID)
	if err != nil || client.GetSource() != config.OIDCClientSourceManaged {
		t.Fatalf("resolve = %+v, %v", client, err)
	}

	if operator, found := f.idp.FindOperatorClient(managedTestClientID); !found || operator != client {
		t.Fatal("the operator lookup does not return the managed client")
	}

	if _, found := f.idp.FindClient(managedTestClientID); found {
		t.Fatal("the file lookup returns a managed client")
	}

	if _, err = f.idp.ResolveClient(t.Context(), "unknown"); !errors.Is(err, clientregistry.ErrNotFound) {
		t.Fatalf("resolve of an unknown client: %v", err)
	}

	if _, _, err = f.idp.IssueClientCredentialsToken(t.Context(), managedTestClientID, []string{definitions.ScopeProfile}); err == nil {
		t.Fatal("a managed client got a service token")
	}

	if err = f.mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("resolving a managed client asked Redis: %v", err)
	}
}

// TestStateOfAFormerManagedClientIsRefused covers the rule that replaces a sweep through the runtime state:
// what was issued to a managed client is accepted only while that very client resolves.
func TestStateOfAFormerManagedClientIsRefused(t *testing.T) {
	f := newManagedClientFixture(t)
	issuedAt := f.clock.Now().Add(time.Minute)

	accepted := func(clientID string, at time.Time) bool {
		t.Helper()

		err := f.idp.validateManagedClientState(t.Context(), clientID, at, true)
		if err != nil && !errors.Is(err, errStateOfFormerClient) {
			t.Fatalf("unexpected error: %v", err)
		}

		return err == nil
	}

	if !accepted(managedTestClientID, issuedAt) || !accepted(managedFileClientID, time.Time{}) {
		t.Fatal("state of a live client is refused")
	}

	if accepted(managedTestClientID, f.clock.Now().Add(-time.Hour)) || accepted(managedTestClientID, time.Time{}) {
		t.Fatal("state older than the client, or without a time, is accepted")
	}

	if accepted("removed-from-the-file", issuedAt) {
		t.Fatal("state of an identifier no owner knows is accepted")
	}

	f.remove(t)

	if accepted(managedTestClientID, issuedAt) {
		t.Fatal("state of a deleted client is accepted")
	}

	f.recreate(t)

	if accepted(managedTestClientID, issuedAt) {
		t.Fatal("state of the deleted client is accepted for its successor")
	}

	if !accepted(managedTestClientID, f.clock.Now()) {
		t.Fatal("state of the successor is refused")
	}

	plain, _, _ := newTestIDPWithMock(t, config.OIDCConfig{Issuer: testIssuer})
	if err := plain.validateManagedClientState(t.Context(), "anything", time.Time{}, false); err != nil {
		t.Fatalf("a provider without managed clients applies the rule: %v", err)
	}
}

// managedTestTokens holds what was issued to the managed test client: the claims of a JWT access token, and
// the stored sessions behind an opaque access token and a refresh token.
type managedTestTokens struct {
	jwtClaims jwt.MapClaims
	opaque    string
	refresh   string
}

// newManagedTestTokens returns tokens of the managed test client that were issued at the given time.
func newManagedTestTokens(t *testing.T, issuedAt time.Time) managedTestTokens {
	t.Helper()

	opaque, err := json.Marshal(&OIDCSession{
		ClientID: managedTestClientID, UserID: testUserID, Scopes: []string{"openid"},
		DynamicUserEpoch: testSubjectEpochFloor, AccessTokenIssuedAt: issuedAt, AccessTokenExpiresAt: issuedAt.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	session := testRefreshOIDCSession("header.payload.signature", issuedAt)
	session.ClientID = managedTestClientID
	session.GrantedAt = issuedAt

	refresh, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}

	return managedTestTokens{
		jwtClaims: jwt.MapClaims{
			definitions.ClaimAuthorizedParty: managedTestClientID,
			claimIssuedAt:                    float64(issuedAt.Unix()),
			claimExpires:                     float64(issuedAt.Add(time.Hour).Unix()),
		},
		opaque:  string(opaque),
		refresh: string(refresh),
	}
}

// TestAccessTokensOfADeletedManagedClientAreRefused sends an access token of each form through the paths that
// accept them: while the client lives, after it is deleted, and when a successor holds its identifier.
func TestAccessTokensOfADeletedManagedClientAreRefused(t *testing.T) {
	f := newManagedClientFixture(t)
	tokens := newManagedTestTokens(t, f.clock.Now().Add(time.Minute))

	if err := f.idp.validateDynamicJWTAccessToken(t.Context(), tokens.jwtClaims); err != nil {
		t.Fatalf("JWT of a live client: %v", err)
	}

	expectAccessTokenLookup(f.mock, testUserID, "na_at_managed", tokens.opaque)

	if _, err := f.idp.ValidateToken(t.Context(), "na_at_managed"); err != nil {
		t.Fatalf("opaque token of a live client: %v", err)
	}

	f.remove(t)

	if err := f.idp.validateDynamicJWTAccessToken(t.Context(), tokens.jwtClaims); !errors.Is(err, errStateOfFormerClient) {
		t.Fatalf("JWT of a deleted client: %v", err)
	}

	expectAccessTokenLookup(f.mock, testUserID, "na_at_managed", tokens.opaque)

	if _, err := f.idp.ValidateToken(t.Context(), "na_at_managed"); !errors.Is(err, errStateOfFormerClient) {
		t.Fatalf("opaque token of a deleted client: %v", err)
	}

	f.recreate(t)

	if err := f.idp.validateDynamicJWTAccessToken(t.Context(), tokens.jwtClaims); !errors.Is(err, errStateOfFormerClient) {
		t.Fatalf("JWT of the predecessor: %v", err)
	}

	if err := f.mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("Redis expectations: %v", err)
	}
}

// TestRefreshTokensOfADeletedManagedClientAreRefused presents a refresh token after its client is deleted and
// again when a successor holds the identifier.
func TestRefreshTokensOfADeletedManagedClientAreRefused(t *testing.T) {
	f := newManagedClientFixture(t)
	tokens := newManagedTestTokens(t, f.clock.Now().Add(time.Minute))

	f.remove(t)
	expectStaticRefreshTokenLoad(f.mock, "managed-rt", tokens.refresh)

	if _, _, _, _, _, err := f.idp.ExchangeRefreshToken(t.Context(), "managed-rt", managedTestClientID); err == nil {
		t.Fatal("a refresh token of a deleted client was exchanged")
	}

	f.recreate(t)

	// The successor resolves again; the refresh token of its predecessor is refused before it is consumed.
	expectStaticRefreshTokenLoad(f.mock, "managed-rt", tokens.refresh)

	_, _, _, _, _, err := f.idp.ExchangeRefreshToken(t.Context(), "managed-rt", managedTestClientID)
	if !errors.Is(err, ErrInvalidRefreshToken) || !errors.Is(err, errStateOfFormerClient) {
		t.Fatalf("refresh token of the predecessor: %v", err)
	}

	if err = f.mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("Redis expectations: %v", err)
	}
}

// TestServiceTokensStayValidBesideManagedClients pins that the validity rule of managed clients leaves service
// tokens alone. Such a token names no authorized party and its audience is a resource, not a client; only a
// client of the file can hold one. With managed clients on, it has to open the management API as before.
func TestServiceTokensStayValidBesideManagedClients(t *testing.T) {
	for _, tokenType := range []string{"jwt", accessTokenTypeOpaque} {
		t.Run(tokenType, func(t *testing.T) {
			oidc := clientCredentialsOIDCConfig()
			oidc.Enabled = true
			oidc.Clients[0].AccessTokenType = tokenType
			oidc.ManagedClients = managedclienttest.Settings()

			configured := &config.FileSettings{
				Server: &config.ServerSection{Redis: config.Redis{Prefix: testRedisPrefix}},
				IDP:    &config.IDPSection{OIDC: oidc},
			}

			service, _ := managedclienttest.Start(t, configured, nil)
			db, mock := redismock.NewClientMock()
			capture := &redisSessionValueCapture{}

			provider := NewNauthilusIDP(&deps.Deps{Cfg: configured, Redis: rediscli.NewTestClient(db), ManagedClients: service})
			provider.tokenGen = &mockTokenGenerator{token: fixedClientCredentialsTokenBody}

			expectUserTokenEpoch(mock, "cc-client")

			if tokenType == accessTokenTypeOpaque {
				expectOpaqueClientCredentialsTokenStore(mock, capture)
			}

			token := issueClientCredentialsToken(t, provider, tokenType, []string{"api.read"})
			expectClientCredentialsTokenValidation(t, mock, capture, tokenType, token, 1)

			if _, err := provider.ValidateToken(t.Context(), token); err != nil {
				t.Fatalf("a service token of a file client is refused beside managed clients: %v", err)
			}
		})
	}
}

// TestServiceTokensOfADeletedManagedClientAreRefused pins the rule for the service tokens a managed client gets
// through the client credentials grant: a JWT and an opaque token pass while the client lives and are refused
// once it is deleted, as the tokens of a user are.
func TestServiceTokensOfADeletedManagedClientAreRefused(t *testing.T) {
	f := newManagedClientFixture(t)
	issuedAt := f.clock.Now().Add(time.Minute)

	claims := jwt.MapClaims{
		definitions.ClaimClientID: managedTestClientID,
		"aud":                     definitions.ScopeConfigRead,
		claimIssuedAt:             float64(issuedAt.Unix()),
		claimExpires:              float64(issuedAt.Add(time.Hour).Unix()),
	}

	opaque, err := json.Marshal(&OIDCSession{
		ClientID: managedTestClientID, UserID: managedTestClientID, Scopes: []string{definitions.ScopeConfigRead},
		ServiceToken: true, DynamicUserEpoch: testSubjectEpochFloor, AccessTokenIssuedAt: issuedAt,
		AccessTokenExpiresAt: issuedAt.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err = f.idp.validateDynamicJWTAccessToken(t.Context(), claims); err != nil {
		t.Fatalf("service JWT of a live client: %v", err)
	}

	expectAccessTokenLookup(f.mock, managedTestClientID, "na_at_service", string(opaque))

	if _, err = f.idp.ValidateToken(t.Context(), "na_at_service"); err != nil {
		t.Fatalf("opaque service token of a live client: %v", err)
	}

	f.remove(t)

	if err = f.idp.validateDynamicJWTAccessToken(t.Context(), claims); !errors.Is(err, errStateOfFormerClient) {
		t.Fatalf("service JWT of a deleted client: %v", err)
	}

	expectAccessTokenLookup(f.mock, managedTestClientID, "na_at_service", string(opaque))

	if _, err = f.idp.ValidateToken(t.Context(), "na_at_service"); !errors.Is(err, errStateOfFormerClient) {
		t.Fatalf("opaque service token of a deleted client: %v", err)
	}

	if err = f.mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("Redis expectations: %v", err)
	}
}

// TestAnInstanceWithoutManagedClientsRefusesTheirTokens pins what keeps the tokens of a managed client from
// outliving the switch: an instance without managed clients cannot ask the store whether the client still lives,
// so it refuses every token marked as one of a managed client, a deleted client's included, and keeps accepting
// the tokens of its file clients.
func TestAnInstanceWithoutManagedClientsRefusesTheirTokens(t *testing.T) {
	configured := &config.FileSettings{
		Server: &config.ServerSection{Redis: config.Redis{Prefix: testRedisPrefix}},
		IDP:    managedclienttest.Identity(config.OIDCClient{ClientID: managedFileClientID}),
	}
	db, mock := redismock.NewClientMock()
	provider := NewNauthilusIDP(&deps.Deps{Cfg: configured, Redis: rediscli.NewTestClient(db)})
	issuedAt := time.Now()

	serviceClaims := func(clientID string, managed bool) jwt.MapClaims {
		session := &OIDCSession{ClientID: clientID, ServiceToken: true, ManagedClient: managed}
		claims := jwt.MapClaims{"aud": definitions.ScopeConfigRead, claimIssuedAt: float64(issuedAt.Unix())}

		copyClientIdentityClaims(claims, session)

		return claims
	}

	if err := provider.validateDynamicJWTAccessToken(t.Context(), serviceClaims(managedTestClientID, true)); !errors.Is(err, errStateOfFormerClient) {
		t.Fatalf("service JWT of a managed client: %v", err)
	}

	if err := provider.validateDynamicJWTAccessToken(t.Context(), serviceClaims(managedFileClientID, false)); err != nil {
		t.Fatalf("service JWT of a file client: %v", err)
	}

	opaque, err := json.Marshal(&OIDCSession{
		ClientID: managedTestClientID, UserID: "alice", Scopes: []string{definitions.ScopeOpenID}, ManagedClient: true,
		DynamicUserEpoch: testSubjectEpochFloor, AccessTokenIssuedAt: issuedAt, AccessTokenExpiresAt: issuedAt.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	expectAccessTokenLookup(mock, "alice", "na_at_managed", string(opaque))

	if _, err = provider.ValidateToken(t.Context(), "na_at_managed"); !errors.Is(err, errStateOfFormerClient) {
		t.Fatalf("opaque token of a managed client: %v", err)
	}
}

// TestTokensOfAManagedClientCarryTheirSource pins the mark the rule above reads: the issuer sets it on the
// session of a managed client alone, and a claim mapping cannot set it.
func TestTokensOfAManagedClientCarryTheirSource(t *testing.T) {
	for _, source := range []config.OIDCClientSource{config.OIDCClientSourceFile, config.OIDCClientSourceManaged, config.OIDCClientSourceDCR} {
		session := &OIDCSession{}

		markClientSource(session, &config.OIDCClient{Source: source})

		if session.ManagedClient != (source == config.OIDCClientSourceManaged) {
			t.Fatalf("source %q: managed mark = %v", source, session.ManagedClient)
		}
	}

	if !definitions.IsReservedAccessTokenClaim(definitions.ClaimClientSource) {
		t.Fatal("a claim mapping may set the source of a client")
	}
}
