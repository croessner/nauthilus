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
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// fixture is a service over a store in memory with a clock the test moves.
type fixture struct {
	service *managedclient.Service
	store   *managedclienttest.Store
	clock   *managedclienttest.Clock
}

// newFixture starts the managed clients of a configuration.
func newFixture(t *testing.T, configured config.File) *fixture {
	t.Helper()

	clock := managedclienttest.NewClock()
	service, store := managedclienttest.Start(t, configured, clock)

	return &fixture{service: service, store: store, clock: clock}
}

// write returns a write of the default tenant at any revision.
func write(clientID string) managedclient.Write {
	return managedclient.Write{
		Tenant: config.DefaultTenantName, ID: clientID, Actor: "operator", Revision: managedstore.AnyRevision,
	}
}

// problemKind returns the kind of the problem an operation ended with, or "" for none.
func problemKind(t *testing.T, err error) managedclient.ProblemKind {
	t.Helper()

	if err == nil {
		return ""
	}

	var failed *managedclient.Problem
	if !errors.As(err, &failed) {
		t.Fatalf("error is no problem: %v", err)
	}

	return failed.Kind
}

// resolve asks the registry source of the default tenant for a client.
func (f *fixture) resolve(t *testing.T, clientID string) (*config.OIDCClient, error) {
	t.Helper()
	f.store.Await(t)

	return f.service.Source(config.DefaultTenantName).Resolve(context.Background(), clientID)
}

// TestCreateStoresARestrictedClient follows one client from the API to the registry: what the protocol paths
// resolve carries the owner, the creation time, bounded lifetimes and no privilege the API could not set.
func TestCreateStoresARestrictedClient(t *testing.T) {
	f := newFixture(t, testConfig())

	result := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	if len(result.Generated) != 64 || result.View.Resource.ClientSecretDigest != "" || !result.View.HasCredential {
		t.Fatalf("a created client reports a generated secret once and never its digest: %+v", result)
	}

	client, err := f.resolve(t, testClientID)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	if !client.IsManaged() || !client.ManagedSince.Equal(f.clock.Now()) || !client.ClientSecretDigest.Matches(result.Generated) {
		t.Fatalf("resolved client = %+v", client)
	}

	requireRestricted(t, client, f.clock.Now())
}

// requireRestricted checks what every confidential managed client has in common: bounded lifetimes, no
// privilege, and ownership of nothing that is older than the client.
func requireRestricted(t *testing.T, client *config.OIDCClient, created time.Time) {
	t.Helper()

	if client.AccessTokenLifetime != time.Hour || client.RefreshTokenLifetime != 30*24*time.Hour {
		t.Fatalf("lifetimes are not bounded: %s, %s", client.AccessTokenLifetime, client.RefreshTokenLifetime)
	}

	if client.SkipConsent || client.SupportsGrantType("client_credentials") || client.IsPublicClient() {
		t.Fatalf("a managed client carries a privilege: %+v", client)
	}

	if !client.OwnsStateFrom(created) || client.OwnsStateFrom(created.Add(-time.Hour)) {
		t.Fatal("a managed client owns what was issued since its creation, and nothing older")
	}
}

// requireShortSecretsRefused pins the least length of a supplied secret, at a create and at the secret route
// of the client testClientID. The length counts characters, as the API description does: sixteen letters of
// two bytes each are short.
func requireShortSecretsRefused(t *testing.T, service *managedclient.Service) {
	t.Helper()

	ctx := context.Background()

	for _, secret := range []string{
		strings.Repeat("k", managedclient.MinimumSecretLength-1),
		strings.Repeat("ä", managedclient.MinimumSecretLength/2),
	} {
		short := managedclienttest.Confidential()
		short.ClientSecret = secret

		if _, err := service.Create(ctx, write("app-two"), short); problemKind(t, err) != managedclient.ProblemInvalid {
			t.Fatalf("a secret of %d characters was accepted: %v", len([]rune(secret)), err)
		}

		_, err := service.SetSecret(ctx, write(testClientID), secret)
		if problemKind(t, err) != managedclient.ProblemInvalid {
			t.Fatalf("a secret of %d characters was set: %v", len([]rune(secret)), err)
		}

		if strings.Contains(err.Error(), secret) {
			t.Fatal("the problem repeats the secret")
		}
	}
}

// TestSecretsAreGeneratedSuppliedAndRotated covers the three ways a secret arrives and that the previous one
// stops working.
func TestSecretsAreGeneratedSuppliedAndRotated(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	supplied := strings.Repeat("k", managedclient.MinimumSecretLength)
	input := managedclienttest.Confidential()
	input.ClientSecret = supplied

	result := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, input)
	if result.Generated != "" {
		t.Fatal("a supplied secret is not echoed as a generated one")
	}

	client, _ := f.resolve(t, testClientID)
	if !client.ClientSecretDigest.Matches(supplied) {
		t.Fatal("the supplied secret does not authenticate")
	}

	rotated, err := f.service.SetSecret(ctx, write(testClientID), "")
	if err != nil || rotated.Generated == "" {
		t.Fatalf("rotate: %v", err)
	}

	client, _ = f.resolve(t, testClientID)
	if client.ClientSecretDigest.Matches(supplied) || !client.ClientSecretDigest.Matches(rotated.Generated) {
		t.Fatal("after a rotation only the new secret authenticates")
	}

	if !client.ManagedSince.Equal(f.clock.Now()) {
		t.Fatal("a rotation keeps the creation time")
	}

	requireShortSecretsRefused(t, f.service)
}

// TestReplaceKeepsSecretAndCreationTime pins what a replace cannot change, and the revision rule of writes.
func TestReplaceKeepsSecretAndCreationTime(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	created := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())
	f.clock.Advance(time.Hour)

	changed := managedclienttest.Confidential()
	changed.Resource.Name = "Renamed"
	changed.Resource.CreatedAt = f.clock.Now().Add(-48 * time.Hour)
	changed.Resource.ClientSecretDigest = string(config.NewOIDCClientSecretDigest(strings.Repeat("x", 40)))

	stale := write(testClientID)
	stale.Revision = created.StoreRevision + 100

	if _, err := f.service.Replace(ctx, stale, changed); problemKind(t, err) != managedclient.ProblemStale {
		t.Fatalf("a stale revision was accepted: %v", err)
	}

	dry := write(testClientID)
	dry.DryRun = true

	if result, err := f.service.Replace(ctx, dry, changed); err != nil || result.StoreRevision != 0 {
		t.Fatalf("dry run: %v, revision %d", err, result.StoreRevision)
	}

	if client, _ := f.resolve(t, testClientID); client.Name != "Example application" {
		t.Fatal("a dry run changed the client")
	}

	exact := write(testClientID)
	exact.Revision = created.StoreRevision

	replaced, err := f.service.Replace(ctx, exact, changed)
	if err != nil || replaced.StoreRevision <= created.StoreRevision || replaced.Generated != "" {
		t.Fatalf("replace: %v, %+v", err, replaced)
	}

	client, _ := f.resolve(t, testClientID)
	if client.Name != "Renamed" || !client.ClientSecretDigest.Matches(created.Generated) {
		t.Fatal("a replace changes the settings and keeps the secret")
	}

	if !client.ManagedSince.Equal(f.clock.Now().Add(-time.Hour)) {
		t.Fatalf("a replace moved the creation time to %s", client.ManagedSince)
	}
}

// requireKeyedClientTakesNoSecret checks that a client that signs in with its key is neither created with a
// secret nor given one later.
func requireKeyedClientTakesNoSecret(t *testing.T, service *managedclient.Service, key string) {
	t.Helper()

	ctx := context.Background()
	withSecret := managedclienttest.Keyed(key)
	withSecret.ClientSecret = strings.Repeat("n", managedclient.MinimumSecretLength)

	if _, err := service.Create(ctx, write("app-two"), withSecret); problemKind(t, err) != managedclient.ProblemInvalid {
		t.Fatalf("a key based client took a secret: %v", err)
	}

	if _, err := service.SetSecret(ctx, write(testClientID), ""); problemKind(t, err) != managedclient.ProblemInvalid {
		t.Fatalf("a secret was set for a key based client: %v", err)
	}
}

// TestKeyBasedClientsHoldAKeyAndNoSecret covers a client that signs in with its key: the protocol paths get
// the key, no secret is generated, supplied or set for it, and a replace moves a client between a secret and
// a key.
func TestKeyBasedClientsHoldAKeyAndNoSecret(t *testing.T) {
	f := newFixture(t, testConfig())
	key := clientKeys().rsa

	result := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Keyed(key))
	if result.Generated != "" || result.View.HasCredential {
		t.Fatal("a key based client got a secret")
	}

	client, _ := f.resolve(t, testClientID)
	if client.ClientPublicKey != key || client.TokenEndpointAuthMethod != config.AuthorityPrivateKeyJWTAuth ||
		client.HasClientSecret() || !client.RequiresPKCE() {
		t.Fatalf("the key based client the protocol paths get: %+v", client)
	}

	requireKeyedClientTakesNoSecret(t, f.service, key)
	requireReplaceMovesBetweenSecretAndKey(t, f.service, key)
}

// requireReplaceMovesBetweenSecretAndKey checks both directions of a replace that changes how a client signs
// in: towards a secret one is generated and the key goes, towards a key the secret goes.
func requireReplaceMovesBetweenSecretAndKey(t *testing.T, service *managedclient.Service, key string) {
	t.Helper()

	ctx := context.Background()

	toSecret, err := service.Replace(ctx, write(testClientID), managedclienttest.Confidential())
	if err != nil || toSecret.Generated == "" || toSecret.View.Resource.ClientPublicKey != "" {
		t.Fatalf("replace towards a secret: %+v, %v", toSecret.View.Resource, err)
	}

	toKey, err := service.Replace(ctx, write(testClientID), managedclienttest.Keyed(key))
	if err != nil || toKey.View.HasCredential || toKey.Generated != "" || toKey.View.Resource.ClientPublicKey != key {
		t.Fatalf("replace towards a key: %+v, %v", toKey.View.Resource, err)
	}
}

// TestReplaceTakesNoSecretAndNoMissingClient pins that a secret travels through the secret operation only, and
// that a replace never creates a client.
func TestReplaceTakesNoSecretAndNoMissingClient(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	withSecret := managedclienttest.Confidential()
	withSecret.ClientSecret = strings.Repeat("n", 40)

	if _, err := f.service.Replace(ctx, write(testClientID), withSecret); problemKind(t, err) != managedclient.ProblemInvalid {
		t.Fatalf("a replace took a new secret: %v", err)
	}

	if _, err := f.service.Replace(ctx, write("missing"), managedclienttest.Confidential()); problemKind(t, err) != managedclient.ProblemNotFound {
		t.Fatalf("replace of a missing client: %v", err)
	}
}

// TestDeleteLeavesATombstone covers the validity rule of a deleted client: it no longer resolves, its
// identifier stays unusable for the grace period, and a later client under it is a new one.
func TestDeleteLeavesATombstone(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())
	issuedAt := f.clock.Now().Add(time.Minute)

	f.clock.Advance(2 * time.Minute)

	if _, err := f.service.Delete(ctx, write(testClientID)); err != nil {
		t.Fatalf("delete: %v", err)
	}

	if _, err := f.resolve(t, testClientID); !errors.Is(err, clientregistry.ErrNotFound) {
		t.Fatalf("a deleted client resolves: %v", err)
	}

	if _, err := f.service.Get(config.DefaultTenantName, testClientID); problemKind(t, err) != managedclient.ProblemNotFound {
		t.Fatalf("a deleted client is shown: %v", err)
	}

	if _, err := f.service.Delete(ctx, write(testClientID)); problemKind(t, err) != managedclient.ProblemNotFound {
		t.Fatalf("a deleted client was deleted again: %v", err)
	}

	_, err := f.service.Create(ctx, write(testClientID), managedclienttest.Confidential())

	var failed *managedclient.Problem
	if !errors.As(err, &failed) || failed.Kind != managedclient.ProblemDeleted || !failed.FreeAt.Equal(f.clock.Now().Add(15*time.Minute)) {
		t.Fatalf("create within the grace period: %v", err)
	}

	if removed := f.service.Sweep(ctx); removed != 0 {
		t.Fatalf("the sweep removed %d tombstones within the grace period", removed)
	}

	f.clock.Advance(15 * time.Minute)

	successor := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())
	if successor.Generated == "" {
		t.Fatal("the successor has no secret of its own")
	}

	client, _ := f.resolve(t, testClientID)
	if client.OwnsStateFrom(issuedAt) {
		t.Fatal("the successor owns what was issued to the deleted client")
	}
}

// TestSweepRemovesOldTombstones pins that tombstones leave the store once their grace period is over.
func TestSweepRemovesOldTombstones(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	for _, clientID := range []string{"app-one", "app-two", "app-three"} {
		managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, clientID, managedclienttest.Confidential())
	}

	if _, err := f.service.Delete(ctx, write("app-one")); err != nil {
		t.Fatal(err)
	}

	f.clock.Advance(10 * time.Minute)

	if _, err := f.service.Delete(ctx, write("app-two")); err != nil {
		t.Fatal(err)
	}

	f.clock.Advance(6 * time.Minute)
	f.store.Await(t)

	if removed := f.service.Sweep(ctx); removed != 1 {
		t.Fatalf("the sweep removed %d tombstones, want the one that is 16 minutes old", removed)
	}

	if _, err := f.store.Memory.Get(ctx, managedclient.Key(config.DefaultTenantName, "app-one")); !errors.Is(err, managedstore.ErrNotFound) {
		t.Fatalf("the old tombstone is still stored: %v", err)
	}

	if _, err := f.store.Memory.Get(ctx, managedclient.Key(config.DefaultTenantName, "app-two")); err != nil {
		t.Fatalf("the young tombstone is gone: %v", err)
	}

	if _, err := f.resolve(t, "app-three"); err != nil {
		t.Fatalf("the sweep touched a live client: %v", err)
	}
}

// requireOwnedByFile checks that no write of the service touches the identifier of a file client.
func requireOwnedByFile(t *testing.T, service *managedclient.Service) {
	t.Helper()

	ctx := context.Background()
	request := write("portal")

	_, created := service.Create(ctx, request, managedclienttest.Confidential())
	_, replaced := service.Replace(ctx, request, managedclienttest.Confidential())
	_, rotated := service.SetSecret(ctx, request, "")
	_, deleted := service.Delete(ctx, request)

	for name, err := range map[string]error{"create": created, "replace": replaced, "secret": rotated, "delete": deleted} {
		var failed *managedclient.Problem
		if !errors.As(err, &failed) || failed.Kind != managedclient.ProblemOwned || failed.Owner != managedresource.OwnerFile {
			t.Errorf("%s of a file client: %v", name, err)
		}
	}
}

// TestFileClientsWin covers the ownership rule in both directions: the API cannot take an identifier of the
// file, and a record that carries one is refused, reported, and removable.
func TestFileClientsWin(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	requireOwnedByFile(t, f.service)

	view, err := f.service.Get(config.DefaultTenantName, "portal")
	if err != nil || view.Owner != managedresource.OwnerFile || view.Resource.Name != "" {
		t.Fatalf("a file client is shown with its owner and nothing else: %+v, %v", view, err)
	}

	resource := validResource()
	resource.CreatedAt = f.clock.Now()

	raw, _ := json.Marshal(resource)
	value, _ := json.Marshal(managedstore.Envelope{SchemaVersion: managedclient.SchemaVersion, Resource: raw})

	if _, err = f.store.Memory.Create(ctx, managedclient.Key(config.DefaultTenantName, "portal"), value); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	status, _ := f.store.Status()
	if status.SkippedRecords != 1 || !strings.Contains(status.Skipped[0].Reason, "shadowed") {
		t.Fatalf("the shadowed record is not reported: %+v", status)
	}

	if _, found := f.service.Source(config.DefaultTenantName).Lookup("portal"); found {
		t.Fatal("the shadowed record reached the copy")
	}

	requireShadowedDeleteLeavesTombstone(t, f)
}

// TestARecordWithoutACreationTimeIsReplacedByNothing writes a record past the API that lacks its creation
// time. No instance serves it, and neither a replace nor an import builds on it: both say that the record is
// no client record and has to be deleted, and the import reports the client as failed instead of unchanged.
func TestARecordWithoutACreationTimeIsReplacedByNothing(t *testing.T) {
	f := newFixture(t, testConfig())

	raw, _ := json.Marshal(validResource())
	value, _ := json.Marshal(managedstore.Envelope{SchemaVersion: managedclient.SchemaVersion, Resource: raw})

	if _, err := f.store.Memory.Create(context.Background(), managedclient.Key(config.DefaultTenantName, testClientID), value); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	entry := managedclient.ImportEntry{ClientID: testClientID, SecretDigest: validResource().ClientSecretDigest, Input: managedclienttest.Confidential()}

	requireRecordWithoutCreationTimeRefused(t, f, entry)
	requireDeleteDryRunKeepsRecord(t, f)

	// The delete removes it at once, because it was a client nowhere, and the import then creates the client.
	if _, err := f.service.Delete(context.Background(), write(testClientID)); err != nil {
		t.Fatal(err)
	}

	report, err := importInto(t, f.service, []managedclient.ImportEntry{entry}, false, false)
	if err != nil || !report.Complete || report.Entries[0].Outcome != managedclient.ImportCreated {
		t.Fatalf("import after the delete = %+v, %v", report, err)
	}
}

// requireRecordWithoutCreationTimeRefused checks that the stored record is skipped and that neither a replace
// nor an import of entry builds on it.
func requireRecordWithoutCreationTimeRefused(t *testing.T, f *fixture, entry managedclient.ImportEntry) {
	t.Helper()

	if status, _ := f.store.Status(); status.SkippedRecords != 1 {
		t.Fatalf("the record without a creation time is not refused: %+v", status)
	}

	if _, err := f.service.Replace(context.Background(), write(testClientID), managedclienttest.Confidential()); problemKind(t, err) != managedclient.ProblemInvalid {
		t.Fatalf("replace over the record: %v", err)
	}

	report, err := importInto(t, f.service, []managedclient.ImportEntry{entry}, false, false)
	if err != nil || report.Complete || report.Entries[0].Outcome != managedclient.ImportFailed ||
		report.Entries[0].Problem.Kind != managedclient.ProblemInvalid {
		t.Fatalf("import over the record = %+v, %v", report, err)
	}
}

// requireDeleteDryRunKeepsRecord runs a dry run of the delete and checks that the stored record is still there.
func requireDeleteDryRunKeepsRecord(t *testing.T, f *fixture) {
	t.Helper()

	checked := write(testClientID)
	checked.DryRun = true

	if _, err := f.service.Delete(context.Background(), checked); err != nil {
		t.Fatalf("dry run of the delete: %v", err)
	}

	if _, err := f.store.Memory.Get(context.Background(), managedclient.Key(config.DefaultTenantName, testClientID)); err != nil {
		t.Fatalf("the dry run of the delete removed the record: %v", err)
	}
}

// TestAStoredDigestInUpperCaseIsServed writes a record past the API whose digest has upper-case hex digits. The
// digest is valid, so the client is served, and its export imports again as unchanged: a digest that differs
// only in case is the same digest, in both directions.
func TestAStoredDigestInUpperCaseIsServed(t *testing.T) {
	f := newFixture(t, testConfig())

	resource := validResource()
	resource.CreatedAt = f.clock.Now()
	resource.ClientSecretDigest = "sha256:" + strings.ToUpper(strings.TrimPrefix(resource.ClientSecretDigest, "sha256:"))

	raw, _ := json.Marshal(resource)
	value, _ := json.Marshal(managedstore.Envelope{SchemaVersion: managedclient.SchemaVersion, Resource: raw})

	if _, err := f.store.Memory.Create(context.Background(), managedclient.Key(config.DefaultTenantName, testClientID), value); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	if status, _ := f.store.Status(); status.SkippedRecords != 0 {
		t.Fatalf("the record with an upper-case digest is refused: %+v", status)
	}

	if _, err := f.resolve(t, testClientID); err != nil {
		t.Fatalf("the client with an upper-case digest is not served: %v", err)
	}

	entries := entriesOf(f.exported(t))
	lower := slices.Clone(entries)
	lower[0].SecretDigest = strings.ToLower(lower[0].SecretDigest)

	for name, document := range map[string][]managedclient.ImportEntry{"export": entries, "lower case": lower} {
		report, err := importInto(t, f.service, document, true, false)
		if err != nil || !report.Complete || outcomes(report)[testClientID] != managedclient.ImportUnchanged {
			t.Fatalf("import of the %s = %+v, %v; want the client unchanged", name, report, err)
		}
	}
}

// requireShadowedDeleteLeavesTombstone deletes the stored record under the identifier of the file client
// "portal". The file of another instance may lack the identifier, and that instance served the record: the
// delete leaves a tombstone like every other, and a second delete finds no client.
func requireShadowedDeleteLeavesTombstone(t *testing.T, f *fixture) {
	t.Helper()

	ctx := context.Background()

	if _, err := f.service.Delete(ctx, write("portal")); err != nil {
		t.Fatalf("delete of the shadowed record: %v", err)
	}

	left, err := f.store.Memory.Get(ctx, managedclient.Key(config.DefaultTenantName, "portal"))
	if err != nil || !strings.Contains(string(left.Value), "deleted_at") {
		t.Fatalf("the delete of a shadowed record leaves no tombstone: %s, %v", left.Value, err)
	}

	f.store.Await(t)

	if status, _ := f.store.Status(); status.SkippedRecords != 0 {
		t.Fatalf("the tombstone is reported as a refused record: %+v", status)
	}

	if _, err = f.service.Delete(ctx, write("portal")); problemKind(t, err) != managedclient.ProblemNotFound {
		t.Fatalf("second delete of the shadowed record: %v", err)
	}
}

// TestTenantsAreIsolated pins that a client of one tenant is unknown in another, and that a tenant without
// managed clients has none.
func TestTenantsAreIsolated(t *testing.T) {
	tenants := config.NewTestTenantSet(false, map[string][]string{otherTenant: {"customer.example.test"}, "plain": {"plain.example.test"}}).
		WithTestIdentity(otherTenant, managedclienttest.Identity())
	f := newFixture(t, testConfig().WithTestTenantSet(tenants))
	ctx := context.Background()

	managedclienttest.Create(t, f.service, f.store, otherTenant, testClientID, managedclienttest.Confidential())

	if _, err := f.resolve(t, testClientID); !errors.Is(err, clientregistry.ErrNotFound) {
		t.Fatalf("the client of another tenant resolves in the default tenant: %v", err)
	}

	if _, err := f.service.Source(otherTenant).Resolve(ctx, testClientID); err != nil {
		t.Fatalf("the client does not resolve in its tenant: %v", err)
	}

	if f.service.Source("plain") != nil {
		t.Fatal("a tenant without managed clients has a source")
	}

	plain := write(testClientID)
	plain.Tenant = "plain"

	if _, err := f.service.Create(ctx, plain, managedclienttest.Confidential()); problemKind(t, err) != managedclient.ProblemDisabled {
		t.Fatalf("create in a tenant without managed clients: %v", err)
	}

	if _, _, err := f.service.List("unknown", "", "", 10); problemKind(t, err) != managedclient.ProblemDisabled {
		t.Fatalf("list of an unknown tenant: %v", err)
	}
}

// TestListPagesThroughBothOwners covers the order, the continuation and the owner filter of the list.
func TestListPagesThroughBothOwners(t *testing.T) {
	f := newFixture(t, testConfig())

	for _, clientID := range []string{"zeta", "alpha", "mid"} {
		managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, clientID, managedclienttest.Confidential())
	}

	if _, err := f.service.Delete(context.Background(), write("mid")); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	var seen []string

	after := ""

	for {
		page, next, err := f.service.List(config.DefaultTenantName, "", after, 2)
		if err != nil {
			t.Fatal(err)
		}

		for _, view := range page {
			seen = append(seen, view.ID+"/"+string(view.Owner))
		}

		if next == "" {
			break
		}

		after = next
	}

	if got, want := strings.Join(seen, " "), "alpha/managed portal/file zeta/managed"; got != want {
		t.Fatalf("list = %q, want %q", got, want)
	}

	managed, _, _ := f.service.List(config.DefaultTenantName, managedresource.OwnerManaged, "", 10)
	if len(managed) != 2 || managed[0].Resource.ClientSecretDigest != "" || !managed[0].HasCredential {
		t.Fatalf("managed clients = %+v", managed)
	}
}

// TestAnOutageRefusesWritesAndKeepsReads pins the fail-static rule: the registry keeps answering from the
// copy while the store is away, and a write reports the outage.
func TestAnOutageRefusesWritesAndKeepsReads(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())
	f.store.Memory.SetUnavailable(true)

	if _, err := f.service.Source(config.DefaultTenantName).Resolve(ctx, testClientID); err != nil {
		t.Fatalf("the registry stopped answering during an outage: %v", err)
	}

	for name, operation := range map[string]func() error{
		"create": func() error {
			_, err := f.service.Create(ctx, write("app-two"), managedclienttest.Confidential())

			return err
		},
		"delete": func() error {
			_, err := f.service.Delete(ctx, write(testClientID))

			return err
		},
	} {
		if err := operation(); problemKind(t, err) != managedclient.ProblemUnavailable {
			t.Errorf("%s during an outage: %v", name, err)
		}
	}
}

// TestFormActionSourcesFollowTheClients pins that the sources for native applications change with the clients.
func TestFormActionSourcesFollowTheClients(t *testing.T) {
	f := newFixture(t, testConfig())
	source := f.service.Source(config.DefaultTenantName)

	if sources := source.FormActionSources(); len(sources) != 0 {
		t.Fatalf("sources without a native client: %v", sources)
	}

	native := managedclienttest.Confidential()
	native.Resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
	native.Resource.RedirectURIs = []string{"http://127.0.0.1:53000/callback"}

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, "native", native)

	if sources := source.FormActionSources(); len(sources) != 1 || sources[0] != "http://127.0.0.1:*" {
		t.Fatalf("sources with a native client: %v", sources)
	}

	if _, err := f.service.Delete(context.Background(), write("native")); err != nil {
		t.Fatal(err)
	}

	f.store.Await(t)

	if sources := source.FormActionSources(); len(sources) != 0 {
		t.Fatalf("sources after the delete: %v", sources)
	}
}

// TestWhatOnlyTheServiceSetsIsDropped pins that a caller cannot hand in a digest or a creation time: a
// public client holds no digest, and a new client starts at the time of its creation.
func TestWhatOnlyTheServiceSetsIsDropped(t *testing.T) {
	f := newFixture(t, testConfig())

	public := managedclienttest.Confidential()
	public.Resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
	public.Resource.ClientSecretDigest = string(config.NewOIDCClientSecretDigest(strings.Repeat("x", 40)))
	public.Resource.CreatedAt = f.clock.Now().Add(-48 * time.Hour)
	public.Resource.DeletedAt = f.clock.Now()

	result := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, public)
	if result.View.HasCredential || result.View.Resource.ClientSecretDigest != "" {
		t.Fatal("a public client took a digest from its caller")
	}

	client, err := f.resolve(t, testClientID)
	if err != nil || client.ClientSecretDigest != "" || !client.ManagedSince.Equal(f.clock.Now()) {
		t.Fatalf("resolve = %+v, %v", client, err)
	}
}

// TestLifetimesStayBelowTheBound pins both places that bound a lifetime: a default of the provider above the
// bound does not pass through a client that names none, and a named lifetime is kept.
func TestLifetimesStayBelowTheBound(t *testing.T) {
	configured := testConfig()
	configured.IDP.OIDC.DefaultAccessTokenLifetime = 12 * time.Hour
	configured.IDP.OIDC.DefaultRefreshTokenLifetime = 90 * 24 * time.Hour

	managed := &configured.IDP.OIDC.ManagedClients
	f := newFixture(t, configured)

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	client, _ := f.resolve(t, testClientID)
	if client.AccessTokenLifetime != managed.GetMaximumAccessTokenLifetime() ||
		client.RefreshTokenLifetime != managed.GetMaximumRefreshTokenLifetime() ||
		client.AccessTokenLifetime >= 12*time.Hour {
		t.Fatalf("lifetimes = %s and %s, above the bound", client.AccessTokenLifetime, client.RefreshTokenLifetime)
	}

	named := managedclienttest.Confidential()
	named.Resource.AccessTokenLifetime = 600
	named.Resource.RefreshTokenLifetime = 3600

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, "app-two", named)

	if client, _ = f.resolve(t, "app-two"); client.AccessTokenLifetime != 10*time.Minute || client.RefreshTokenLifetime != time.Hour {
		t.Fatalf("named lifetimes = %s and %s", client.AccessTokenLifetime, client.RefreshTokenLifetime)
	}
}

// racingStore hands the service a repository that lets another writer in between two steps of a write.
type racingStore struct {
	*managedclienttest.Store

	beforeGet     func()
	beforeReplace func()
}

// Repository returns the store with the hooks of the race in front of it.
func (s *racingStore) Repository() managedstore.Repository {
	return racingRepository{Repository: s.Store.Repository(), store: s}
}

// racingRepository runs each hook of its store once, right before the operation it is named after.
type racingRepository struct {
	managedstore.Repository

	store *racingStore
}

// Get lets the other writer in and reads the record.
func (r racingRepository) Get(ctx context.Context, key managedstore.Key) (managedstore.Record, error) {
	if hook := r.store.beforeGet; hook != nil {
		r.store.beforeGet = nil

		hook()
	}

	return r.Repository.Get(ctx, key)
}

// Replace lets the other writer in and replaces the record.
func (r racingRepository) Replace(
	ctx context.Context, key managedstore.Key, value []byte, revision int64, options ...managedstore.WriteOption,
) (managedstore.Record, error) {
	if hook := r.store.beforeReplace; hook != nil {
		r.store.beforeReplace = nil

		hook()
	}

	return r.Repository.Replace(ctx, key, value, revision, options...)
}

// TestCreateSettlesARaceForAFreeIdentifier covers a create that meets a tombstone whose grace period is over
// while another writer touches the same record: the sweeper that removes the tombstone, or a second create
// that takes its place. The create answers as if it had come after the other writer, never with a problem of
// a missing client or of a revision the caller did not send.
func TestCreateSettlesARaceForAFreeIdentifier(t *testing.T) {
	key := managedclient.Key(config.DefaultTenantName, testClientID)

	tests := []struct {
		name string
		race func(ctx context.Context, racing *racingStore, taken []byte)
		want managedclient.ProblemKind
	}{
		{
			name: "the sweeper removes the tombstone",
			race: func(ctx context.Context, racing *racingStore, _ []byte) {
				racing.beforeGet = func() { _, _ = racing.Memory.Delete(ctx, key, managedstore.AnyRevision) }
			},
		},
		{
			name: "another create takes the identifier",
			race: func(ctx context.Context, racing *racingStore, taken []byte) {
				racing.beforeReplace = func() { _, _ = racing.Memory.Replace(ctx, key, taken, managedstore.AnyRevision) }
			},
			want: managedclient.ProblemExists,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, testConfig())

			managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

			live, err := f.store.Memory.Get(ctx, key)
			if err != nil {
				t.Fatal(err)
			}

			if _, err = f.service.Delete(ctx, write(testClientID)); err != nil {
				t.Fatal(err)
			}

			f.clock.Advance(16 * time.Minute)

			racing := &racingStore{Store: f.store}
			service := managedclient.NewService(managedclient.NewRuleSet(testConfig()), racing, slog.New(slog.DiscardHandler),
				managedclient.WithClock(f.clock.Now))

			test.race(ctx, racing, live.Value)

			if _, err = service.Create(ctx, write(testClientID), managedclienttest.Confidential()); problemKind(t, err) != test.want {
				t.Fatalf("create = %v, want the problem %q", err, test.want)
			}
		})
	}
}

// TestDryRunOfACreateSeesWhatHoldsTheIdentifier pins that the check of a create answers as the create would:
// an identifier a client holds, and one a deleted client still blocks, are refused; a free one passes and
// stores nothing.
func TestDryRunOfACreateSeesWhatHoldsTheIdentifier(t *testing.T) {
	f := newFixture(t, testConfig())
	ctx := context.Background()

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	dry := write(testClientID)
	dry.DryRun = true

	if _, err := f.service.Create(ctx, dry, managedclienttest.Confidential()); problemKind(t, err) != managedclient.ProblemExists {
		t.Fatalf("the check of a create over a live client: %v", err)
	}

	if _, err := f.service.Delete(ctx, write(testClientID)); err != nil {
		t.Fatal(err)
	}

	if _, err := f.service.Create(ctx, dry, managedclienttest.Confidential()); problemKind(t, err) != managedclient.ProblemDeleted {
		t.Fatalf("the check of a create within the grace period: %v", err)
	}

	free := write("app-two")
	free.DryRun = true

	if _, err := f.service.Create(ctx, free, managedclienttest.Confidential()); err != nil {
		t.Fatalf("the check of a create under a free identifier: %v", err)
	}

	if _, err := f.resolve(t, "app-two"); err == nil {
		t.Fatal("a checked create stored a client")
	}
}

// TestATenantWithoutRulesHasManagedClientsOff builds a service over a rule set whose tenant holds no rules. A
// write to that tenant is refused as one without managed clients instead of reaching the missing rules.
func TestATenantWithoutRulesHasManagedClientsOff(t *testing.T) {
	rules := managedclient.RuleSet{"empty": nil}
	store := managedresourcetest.NewStore(t, managedclient.NewKind(rules))
	service := managedclient.NewService(rules, store, slog.New(slog.DiscardHandler))

	_, err := service.Create(context.Background(), managedclient.Write{
		Tenant: "empty", ID: "app", Actor: "test", Revision: managedstore.AnyRevision,
	}, managedclienttest.Confidential())
	if kind := problemKind(t, err); kind != managedclient.ProblemDisabled {
		t.Fatalf("create in a tenant without rules = %q, %v", kind, err)
	}
}

// TestAClientWithoutAMethodSignsInWithItsSecretEitherWay pins parity with clients of the file: a confidential
// client that names no authentication method keeps none and presents its secret over Basic or in the form, while
// a client that names a method is held to it.
func TestAClientWithoutAMethodSignsInWithItsSecretEitherWay(t *testing.T) {
	f := newFixture(t, testConfig())

	result := managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())
	if result.View.Resource.TokenEndpointAuthMethod != "" {
		t.Fatalf("method = %q, want none named", result.View.Resource.TokenEndpointAuthMethod)
	}

	client, err := f.resolve(t, testClientID)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	if client.TokenEndpointAuthMethod != "" || !client.HasConfidentialClientAuth() || client.IsPublicClient() {
		t.Fatalf("resolved client = method %q, confidential %t", client.TokenEndpointAuthMethod, client.HasConfidentialClientAuth())
	}

	pinned := managedclienttest.Confidential()
	pinned.Resource.TokenEndpointAuthMethod = config.AuthorityClientSecretPostAuth
	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, "pinned", pinned)

	if client, err = f.resolve(t, "pinned"); err != nil || client.TokenEndpointAuthMethod != config.AuthorityClientSecretPostAuth {
		t.Fatalf("a named method was not kept: %v", err)
	}
}

// TestAResourceServerCreatedWithoutGrantsAndRedirectsIsValid pins the create of a resource server that only
// introspects, as the file holds one: it names no grant, no redirect URI and no method, takes the default grant
// and signs in with its secret.
func TestAResourceServerCreatedWithoutGrantsAndRedirectsIsValid(t *testing.T) {
	f := newFixture(t, testConfig())

	input := managedclienttest.Confidential()
	input.Resource.GrantTypes = nil
	input.Resource.RedirectURIs = nil
	input.Resource.TokenIntrospection = &managedclient.TokenIntrospection{Clients: []string{"portal"}}

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, input)

	client, err := f.resolve(t, testClientID)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}

	if !slices.Equal(client.GrantTypes, []string{definitions.OIDCFlowAuthorizationCode}) || len(client.RedirectURIs) != 0 ||
		!client.AllowsTokenIntrospection() {
		t.Fatalf("resolved client = grants %v, redirects %v, introspection %t", client.GrantTypes, client.RedirectURIs, client.AllowsTokenIntrospection())
	}
}
