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
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/rediscli"

	"github.com/go-redis/redismock/v9"
	"github.com/redis/go-redis/v9"
)

// newTestTenantTokenStorages builds the composite over the default tenant and tenant acme with a Redis mock.
func newTestTenantTokenStorages(t *testing.T) (*TenantTokenStorages, redismock.ClientMock) {
	t.Helper()

	cfg := (&config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: testRedisPrefix}}}).
		WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{"acme": {"login.acme.test"}}))

	db, mock := redismock.NewClientMock()

	return NewTenantTokenStorages(rediscli.NewTestClient(db), cfg), mock
}

func TestTenantTokenStoragesUseOneIdentityPrefixPerTenant(t *testing.T) {
	storages, _ := newTestTenantTokenStorages(t)

	prefixes := make([]string, 0, len(storages.storages))
	for _, storage := range storages.storages {
		prefixes = append(prefixes, storage.prefix)
	}

	want := []string{testRedisPrefix, testRedisPrefix + "tenant:acme:"}
	if len(prefixes) != len(want) || prefixes[0] != want[0] || prefixes[1] != want[1] {
		t.Fatalf("prefixes = %v, want %v", prefixes, want)
	}
}

func TestTenantTokenStoragesDeleteReportsMissingSessionAfterAllTenants(t *testing.T) {
	storages, mock := newTestTenantTokenStorages(t)
	mock.MatchExpectationsInOrder(false)

	for _, storage := range storages.storages {
		owner := storage.keys.subject(testUserID)
		mock.ExpectSMembers(owner.index(oidcUserAccessTokensKeyKind)).SetVal(nil)
	}

	err := storages.DeleteTenantUserSession(t.Context(), "", testUserID, "unknown")
	if !errors.Is(err, redis.Nil) {
		t.Fatalf("DeleteTenantUserSession() error = %v, want redis.Nil", err)
	}
}

func TestTenantTokenStoragesFlushOneTenantOnly(t *testing.T) {
	storages, mock := newTestTenantTokenStorages(t)
	stop := errors.New("stop after the first read")

	// Only the acme storage may be read; the failing read ends the flush before any write.
	mock.ExpectSMembers(storages.storages[1].keys.accountSubjects("bob")).SetErr(stop)

	if err := storages.FlushTenantAccountTokens(t.Context(), "acme", "bob"); !errors.Is(err, stop) {
		t.Fatalf("FlushTenantAccountTokens() error = %v, want the acme read error", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected Redis use: %v", err)
	}

	if err := storages.FlushTenantAccountTokens(t.Context(), "other", "bob"); !errors.Is(err, ErrUnknownTokenTenant) {
		t.Fatalf("FlushTenantAccountTokens(other) error = %v, want ErrUnknownTokenTenant", err)
	}
}

// TestTenantTokenStoragesSessionsOfOneTenantOrAll stores a session of the same user in the default tenant and in
// tenant acme. The listing labels each session with its tenant, a tenant selection lists and deletes only that
// tenant's sessions, and an unknown tenant is refused.
func TestTenantTokenStoragesSessionsOfOneTenantOrAll(t *testing.T) {
	cfg := (&config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: testRedisPrefix}}}).
		WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{"acme": {"login.acme.test"}}))
	storages := NewTenantTokenStorages(rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})), cfg)

	for index, token := range []string{"na_at_default_session", "na_at_acme_session"} {
		session := &OIDCSession{ClientID: "client", UserID: testUserID, DynamicUserEpoch: testSubjectEpochFloor}
		requireNoError(t, storages.storages[index].StoreAccessToken(t.Context(), token, session, time.Hour))
	}

	all, err := storages.ListTenantUserSessions(t.Context(), "", testUserID)
	requireNoError(t, err)

	if tenants := sessionTenants(all); len(tenants) != 2 || tenants[config.DefaultTenantName] != 1 || tenants["acme"] != 1 {
		t.Fatalf("sessions of all tenants = %v, want one per tenant", tenants)
	}

	acme, err := storages.ListTenantUserSessions(t.Context(), "acme", testUserID)
	requireNoError(t, err)

	if tenants := sessionTenants(acme); len(tenants) != 1 || tenants["acme"] != 1 {
		t.Fatalf("sessions of acme = %v, want only the acme session", tenants)
	}

	requireNoError(t, storages.FlushTenantUserTokens(t.Context(), "acme", testUserID))

	remaining, err := storages.ListTenantUserSessions(t.Context(), "", testUserID)
	requireNoError(t, err)

	if tenants := sessionTenants(remaining); len(tenants) != 1 || tenants[config.DefaultTenantName] != 1 {
		t.Fatalf("sessions after the acme flush = %v, want only the default session", tenants)
	}

	if _, err = storages.ListTenantUserSessions(t.Context(), "ghost", testUserID); !errors.Is(err, ErrUnknownTokenTenant) {
		t.Fatalf("ListTenantUserSessions(ghost) error = %v, want ErrUnknownTokenTenant", err)
	}
}

// sessionTenants counts listed sessions per tenant.
func sessionTenants(sessions map[string]TenantOIDCSession) map[string]int {
	counts := make(map[string]int, len(sessions))

	for _, session := range sessions {
		counts[session.Tenant]++
	}

	return counts
}
