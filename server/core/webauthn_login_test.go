// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
)

func TestConfiguredWebAuthnUserVerificationReachesLoginOptions(t *testing.T) {
	idpCfg := &config.IDPSection{WebAuthn: config.WebAuthn{
		ResidentKey: "preferred", UserVerification: "required",
	}}
	useTestWebAuthnParties(t, idpCfg, map[string]string{config.DefaultTenantName: "login.example.test"})

	user := &backend.User{
		ID: "user-id", Name: "alice",
		Credentials: []mfa.PersistentCredential{{
			Credential: webauthn.Credential{ID: []byte("credential-id")},
		}},
	}
	for _, testCase := range []struct {
		name string
		user *backend.User
	}{
		{name: "user-bound", user: user},
		{name: "discoverable", user: nil},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			options, sessionData, beginErr := beginWebAuthnLoginOptions(context.Background(), testCase.user)
			if !assert.NoError(t, beginErr) {
				return
			}

			assert.Equal(t, protocol.VerificationRequired, options.Response.UserVerification)
			assert.Equal(t, protocol.VerificationRequired, sessionData.UserVerification)
		})
	}
}

func TestPersistWebAuthnLoginUpdateFailsClosedOnRejectedPersistence(t *testing.T) {
	persistenceErr := errors.New("authority rejected WebAuthn update")
	user := &backend.User{
		ID: "uid-123", Name: "testuser-closed",
		Credentials: []mfa.PersistentCredential{{
			Credential: webauthn.Credential{
				ID: []byte("device-a"), Authenticator: webauthn.Authenticator{SignCount: 3},
			},
			Name: "Security key",
		}},
	}
	oldCredential := user.Credentials[0]
	newCredential := oldCredential
	newCredential.Authenticator.SignCount = 4
	store := failingWebAuthnCredentialUpdater{err: persistenceErr}

	err := persistWebAuthnLoginUpdate(store, user, &oldCredential, &newCredential)
	if !errors.Is(err, persistenceErr) {
		t.Fatalf("persistWebAuthnLoginUpdate() error = %v, want %v", err, persistenceErr)
	}
	if got := user.Credentials[0].Authenticator.SignCount; got != 3 {
		t.Fatalf("cached credential sign count = %d, want unchanged 3", got)
	}
}

type failingWebAuthnCredentialUpdater struct{ err error }

func (u failingWebAuthnCredentialUpdater) UpdateWebAuthnCredential(
	*mfa.PersistentCredential,
	*mfa.PersistentCredential,
) error {
	return u.err
}

func TestUpdateWebAuthnCredentialAfterLoginKeepsDeviceData(t *testing.T) {
	now := time.Date(2026, time.January, 30, 12, 0, 0, 0, time.UTC)
	credentials := []mfa.PersistentCredential{
		{
			Credential: webauthn.Credential{
				ID: []byte("device-a"), Authenticator: webauthn.Authenticator{SignCount: 3},
			},
			Name: "TouchID", LastUsed: time.Date(2026, time.January, 29, 10, 0, 0, 0, time.UTC),
		},
		{
			Credential: webauthn.Credential{
				ID: []byte("device-b"), Authenticator: webauthn.Authenticator{SignCount: 0},
			},
			Name: "YubiKey", LastUsed: time.Date(2026, time.January, 28, 11, 0, 0, 0, time.UTC),
		},
	}
	loginCredential := &webauthn.Credential{
		ID: []byte("device-b"), Authenticator: webauthn.Authenticator{SignCount: 6},
	}

	oldCredential, updatedCredential := updateWebAuthnCredentialAfterLogin(credentials, loginCredential, "", now)
	if assert.NotNil(t, oldCredential) && assert.NotNil(t, updatedCredential) {
		assert.Equal(t, "YubiKey", oldCredential.Name)
		assert.Equal(t, "YubiKey", updatedCredential.Name)
		assert.Equal(t, uint32(6), updatedCredential.Authenticator.SignCount)
		assert.Equal(t, now, updatedCredential.LastUsed)
		assert.Equal(t, []byte("device-b"), updatedCredential.ID)
	}
}

func TestUpdateWebAuthnCredentialAfterLoginRejectsStaleSignCount(t *testing.T) {
	now := time.Date(2026, time.January, 30, 12, 0, 0, 0, time.UTC)
	credentials := []mfa.PersistentCredential{{
		Credential: webauthn.Credential{
			ID: []byte("device-a"), Authenticator: webauthn.Authenticator{SignCount: 7},
		},
		Name: "Security key", LastUsed: time.Date(2026, time.January, 29, 10, 0, 0, 0, time.UTC),
	}}
	loginCredential := &webauthn.Credential{
		ID: []byte("device-a"), Authenticator: webauthn.Authenticator{SignCount: 7},
	}

	oldCredential, updatedCredential := updateWebAuthnCredentialAfterLogin(credentials, loginCredential, "", now)
	assert.Nil(t, oldCredential)
	assert.Nil(t, updatedCredential)
}

// TestWebAuthnLoginCompactsCachedVersions keeps one device after repairing duplicate persisted versions.
func TestWebAuthnLoginCompactsCachedVersions(t *testing.T) {
	old := mfa.PersistentCredential{Credential: webauthn.Credential{ID: []byte("device-a")}}
	updated := old
	updated.Authenticator.SignCount = 3
	other := mfa.PersistentCredential{Credential: webauthn.Credential{ID: []byte("device-b")}}
	user := &backend.User{Credentials: []mfa.PersistentCredential{old, old, other}}
	assert.NoError(t, persistWebAuthnLoginUpdate(failingWebAuthnCredentialUpdater{}, user, &old, &updated))
	assert.Equal(t, []mfa.PersistentCredential{updated, other}, user.Credentials)
}

// TestUpdateWebAuthnCredentialAfterLoginBindsRelyingParty records the serving relying party on a credential stored
// before RP binding and keeps the relying party of a bound credential.
func TestUpdateWebAuthnCredentialAfterLoginBindsRelyingParty(t *testing.T) {
	now := time.Date(2026, time.December, 7, 12, 0, 0, 0, time.UTC)
	credentials := []mfa.PersistentCredential{
		{Credential: webauthn.Credential{ID: []byte("legacy"), Authenticator: webauthn.Authenticator{SignCount: 1}}, Name: "Legacy"},
		{Credential: webauthn.Credential{ID: []byte("bound"), Authenticator: webauthn.Authenticator{SignCount: 1}}, RPID: "login.acme.test"},
	}

	for _, test := range []struct {
		id   string
		want string
	}{
		{id: "legacy", want: "login.acme.test"},
		{id: "bound", want: "login.acme.test"},
	} {
		loginCredential := &webauthn.Credential{ID: []byte(test.id), Authenticator: webauthn.Authenticator{SignCount: 2}}

		_, updated := updateWebAuthnCredentialAfterLogin(credentials, loginCredential, "Login.Acme.Test", now)
		if assert.NotNil(t, updated, test.id) {
			assert.Equal(t, test.want, updated.RPID, test.id)
		}
	}
}

// TestWebAuthnLoginRefreshesEveryTenantCache drops the cached WebAuthn users of all tenants, by unique user ID and by
// username, after a login stored the updated credential: its sign count changed, and a binding to the serving relying
// party moves a legacy credential out of the other tenants' scope.
func TestWebAuthnLoginRefreshesEveryTenantCache(t *testing.T) {
	server := miniredis.RunT(t)
	cfg := (&config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "nt:"}}}).
		WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{"acme": {"login.acme.test"}}))
	redisClient := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: server.Addr()}))
	auth := NewAuthStateFromContextWithDeps(nil, AuthDeps{Cfg: cfg, Logger: slog.Default(), Redis: redisClient}).(*AuthState)
	auth.Request.Username = "alice"
	auth.Runtime.UniqueUserIDField = "entryUUID"
	auth.ReplaceAllAttributes(bktype.AttributeMapping{"entryUUID": {"uid-42"}})

	credential := mfa.PersistentCredential{Credential: webauthn.Credential{ID: []byte("legacy")}}
	cached := []struct{ tenant, id string }{
		{tenant: config.DefaultTenantName, id: "uid-42"},
		{tenant: "acme", id: "uid-42"},
		{tenant: "acme", id: "alice"},
	}

	for _, entry := range cached {
		user := &backend.User{ID: entry.id, Name: "alice", Credentials: []mfa.PersistentCredential{credential}}
		assert.NoError(t, backend.SaveWebAuthnToRedis(context.Background(), slog.Default(), cfg, redisClient, entry.tenant, user, time.Minute))
	}

	invalidateWebAuthnCachesAfterLogin(auth)

	for _, entry := range cached {
		user, _ := backend.GetWebAuthnFromRedis(context.Background(), cfg, slog.Default(), redisClient, entry.tenant, entry.id)
		assert.Nil(t, user, "%s/%s still cached", entry.tenant, entry.id)
	}
}
