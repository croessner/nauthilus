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
package idp

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/testing/redisslot"
)

const openTokenTestScope = "calendars"

// openTokenFixture is an identity provider with one registered client of the open profile on a slot-guarded Redis.
type openTokenFixture struct {
	idp      *NauthilusIDP
	redis    *miniredis.Miniredis
	clientID string
}

// newOpenTokenFixture registers a program of the open profile.
func newOpenTokenFixture(t *testing.T) *openTokenFixture {
	t.Helper()

	return newOpenTokenFixtureLasting(t, 0)
}

// newOpenTokenFixtureLasting sets the lifetime of the refresh tokens, 0 for the default.
func newOpenTokenFixtureLasting(t *testing.T, refreshLifetime time.Duration) *openTokenFixture {
	t.Helper()

	cfg := idpTokenTestConfig()
	cfg.oidc.DynamicClientRegistration = config.OIDCDynamicClientRegistrationConfig{
		Enabled: true, Profile: dcr.ProfileOpenClientV1, AllowRefreshTokens: true, AccessTokenLifetime: time.Hour, RefreshTokenLifetime: refreshLifetime,
		OptionalScopes: []string{openTokenTestScope, definitions.ScopeOfflineAccess},
		SourceHMACKey:  secret.New("0123456789abcdef0123456789abcdef"),
	}

	server, handle, _ := redisslot.NewGuardedMiniredis(t, testRedisPrefix)
	provider := NewNauthilusIDP(&deps.Deps{Cfg: cfg, Redis: rediscli.NewTestClient(handle)})

	response, err := dcr.NewRegistrationService(provider.dynamicClients, cfg.oidc.DynamicClientRegistration).Register(
		t.Context(), dcr.EffectiveMetadata{
			RedirectURIs: []string{"com.example:/cb"}, GrantTypes: []string{dcr.GrantAuthorizationCode, dcr.GrantRefreshToken},
			ResponseTypes: []string{dcr.ResponseTypeCode}, ClientName: "Calendar",
			Scope:                   openTokenTestScope + " " + definitions.ScopeOfflineAccess,
			TokenEndpointAuthMethod: dcr.TokenEndpointAuthMethodNone, ApplicationType: dcr.ApplicationTypeNative,
			SubjectType: dcr.SubjectTypePublic, IDTokenSignedResponseAlg: dcr.IDTokenSigningAlgorithm,
		}, "source",
	)
	requireNoError(t, err)

	return &openTokenFixture{idp: provider, redis: server, clientID: response.ClientID}
}

// login issues the first tokens.
func (f *openTokenFixture) login(t *testing.T) (access string, refresh string) {
	t.Helper()

	idToken, access, refresh, lifetime, err := f.idp.IssueTokens(t.Context(), &OIDCSession{
		ClientID: f.clientID, UserID: testUserID, Scopes: []string{openTokenTestScope, definitions.ScopeOfflineAccess},
	})
	requireNoError(t, err)

	if idToken != "" || access == "" || refresh == "" || lifetime != time.Hour {
		t.Fatalf("tokens = %q, %q, %q, %s", idToken, access, refresh, lifetime)
	}

	return access, refresh
}

// renew exchanges a refresh token that must be good.
func (f *openTokenFixture) renew(t *testing.T, refresh string) (access string, successor string) {
	t.Helper()

	_, _, access, successor, _, err := f.idp.ExchangeRefreshToken(t.Context(), refresh, f.clientID)
	requireNoError(t, err)

	return access, successor
}

// use presents an access token.
func (f *openTokenFixture) use(t *testing.T, access string) {
	t.Helper()

	_, err := f.idp.ValidateToken(t.Context(), access)
	requireNoError(t, err)
}

// requireEnded checks that a superseded token is refused and took every other token with it.
func (f *openTokenFixture) requireEnded(t *testing.T, superseded string, current string, accesses ...string) {
	t.Helper()

	for _, token := range []string{superseded, current} {
		if _, _, _, _, _, err := f.idp.ExchangeRefreshToken(t.Context(), token, f.clientID); !errors.Is(err, ErrInvalidRefreshToken) {
			t.Fatalf("refresh token of an ended authorization: %v", err)
		}
	}

	for _, access := range accesses {
		if _, err := f.idp.ValidateToken(t.Context(), access); err == nil {
			t.Fatal("an access token outlived its authorization")
		}
	}
}

func TestOpenClientRepeatsALostAnswer(t *testing.T) {
	f := newOpenTokenFixture(t)
	first, refresh := f.login(t)
	lostAccess, lost := f.renew(t, refresh)
	repeatedAccess, repeated := f.renew(t, refresh)

	if repeated != lost || repeated == refresh || repeatedAccess == lostAccess {
		t.Fatal("a repeated request must get the same refresh token and an access token of its own")
	}

	// The use of the first access token proves nothing about the answer that was lost.
	f.use(t, first)

	if _, again := f.renew(t, refresh); again != lost {
		t.Fatal("the successor changed")
	}

	if _, next := f.renew(t, lost); next == lost {
		t.Fatal("the successor was not rotated")
	}
}

func TestOpenClientEndsTheAuthorizationWhenASupersededTokenReturns(t *testing.T) {
	t.Run("successor was used", func(t *testing.T) {
		f := newOpenTokenFixture(t)
		first, refresh := f.login(t)
		access, successor := f.renew(t, refresh)
		lastAccess, last := f.renew(t, successor)

		f.requireEnded(t, refresh, last, first, access, lastAccess)
	})

	t.Run("access token was used", func(t *testing.T) {
		f := newOpenTokenFixture(t)
		first, refresh := f.login(t)
		access, successor := f.renew(t, refresh)
		f.use(t, access)

		f.requireEnded(t, refresh, successor, first, access)
	})

	t.Run("answer was lost too long ago", func(t *testing.T) {
		f := newOpenTokenFixture(t)
		_, refresh := f.login(t)
		_, successor := f.renew(t, refresh)
		f.redis.FastForward(openRefreshGrace + time.Second)

		f.requireEnded(t, refresh, successor)
	})

	t.Run("trace of the token has expired", func(t *testing.T) {
		f := newOpenTokenFixture(t)
		_, refresh := f.login(t)
		current := refresh

		for range 3 {
			_, current = f.renew(t, current)
			f.redis.FastForward(20 * 24 * time.Hour)
		}

		f.requireEnded(t, refresh, current)
	})
}

// TestOpenClientEndsAccessTokensAfterTheRefreshTokens recognizes a copy as long as an access token lives.
func TestOpenClientEndsAccessTokensAfterTheRefreshTokens(t *testing.T) {
	const lifetime = 10 * time.Minute

	f := newOpenTokenFixtureLasting(t, lifetime)
	_, refresh := f.login(t)
	access, successor := f.renew(t, refresh)
	f.use(t, access)
	f.redis.FastForward(lifetime + time.Minute)

	// The current token has only expired, which says nothing about the access token.
	if _, _, _, _, _, err := f.idp.ExchangeRefreshToken(t.Context(), successor, f.clientID); !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatalf("expired refresh token: %v", err)
	}

	f.use(t, access)
	f.requireEnded(t, refresh, successor, access)
}

// TestOpenClientSurvivesALostReference keeps a login whose token reference was not written, because it lives in another
// slot than the token.
func TestOpenClientSurvivesALostReference(t *testing.T) {
	f := newOpenTokenFixture(t)
	_, refresh := f.login(t)
	_, successor := f.renew(t, refresh)
	f.redis.Del(f.idp.storage.keys.locator(f.idp.storage.dynamicTokenReference(successor)))

	if _, next := f.renew(t, successor); next == successor {
		t.Fatal("the successor was not rotated")
	}
}

// TestOpenClientKeepsTheAuthorizationNameOutOfRedis leaves nothing in the keys that a refresh token contains.
func TestOpenClientKeepsTheAuthorizationNameOutOfRedis(t *testing.T) {
	f := newOpenTokenFixture(t)
	_, refresh := f.login(t)
	f.renew(t, refresh)

	for _, key := range f.redis.Keys() {
		if strings.Contains(key, refreshFamilyOf(refresh)) {
			t.Fatalf("key %q names the authorization", key)
		}
	}
}

// TestOpenClientEndsWithItsSession ends all tokens of a login when one of its sessions is deleted.
func TestOpenClientEndsWithItsSession(t *testing.T) {
	f := newOpenTokenFixture(t)
	first, refresh := f.login(t)
	f.use(t, first)

	session, err := f.idp.storage.GetAccessToken(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}

	second, successor := f.renew(t, refresh)
	f.use(t, second)

	sessions, err := f.idp.storage.ListUserSessions(t.Context(), session.UserID)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("sessions = %d, error = %v", len(sessions), err)
	}

	for id := range sessions {
		if err := f.idp.storage.DeleteUserSession(t.Context(), session.UserID, id); err != nil {
			t.Fatal(err)
		}

		break
	}

	f.requireEnded(t, refresh, successor, first, second)
}

func TestOpenClientRefusesAnInventedToken(t *testing.T) {
	f := newOpenTokenFixture(t)
	_, refresh := f.login(t)

	for _, token := range []string{"", "invented", "invented." + openRefreshFamilyPrefix + "invented"} {
		if _, _, _, _, _, err := f.idp.ExchangeRefreshToken(t.Context(), token, f.clientID); !errors.Is(err, ErrInvalidRefreshToken) {
			t.Fatalf("token %q: %v", token, err)
		}
	}

	f.renew(t, refresh)
}

func TestOpenClientGetsOneSuccessorForConcurrentRequests(t *testing.T) {
	f := newOpenTokenFixture(t)
	_, refresh := f.login(t)

	var (
		wait       sync.WaitGroup
		mu         sync.Mutex
		successors = map[string]int{}
	)

	for range 8 {
		wait.Go(func() {
			_, _, _, successor, _, err := f.idp.ExchangeRefreshToken(t.Context(), refresh, f.clientID)
			if err != nil {
				t.Errorf("ExchangeRefreshToken() error = %v", err)
			}

			mu.Lock()
			defer mu.Unlock()

			successors[successor]++
		})
	}

	wait.Wait()

	if len(successors) != 1 {
		t.Fatalf("%d successors for one refresh token", len(successors))
	}
}
