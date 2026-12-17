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
	"errors"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	// claimedResource is the resource indicator the claim tests hand around.
	claimedResource = "https://api.example.test/mail"

	// fileResource is the resource indicator a client of the file owns.
	fileResource = "https://api.example.test/file"
)

// resourceServer returns the input of a managed resource server that owns the given resource indicators.
func resourceServer(resources ...string) managedclient.Input {
	input := managedclienttest.ServiceClient(definitions.ScopeAuthenticate)
	input.Resource.TokenIntrospection = &managedclient.TokenIntrospection{Resources: resources, ManagedClients: true}

	return input
}

// claimConfig returns a configuration whose file client owns fileResource.
func claimConfig() *config.FileSettings {
	owner := config.OIDCClient{
		ClientID: "file-api", Name: "File API", ClientSecret: secret.New("file-api-secret-file-api-secret"),
		GrantTypes:         []string{"client_credentials"},
		TokenIntrospection: config.OIDCTokenIntrospection{Resources: []string{fileResource}, ManagedClients: true},
	}

	return &config.FileSettings{IDP: managedclienttest.Identity(owner)}
}

// claimant returns the client that owns a resource indicator among the managed clients, or "".
func (f *fixture) claimant(t *testing.T, resource string) string {
	t.Helper()
	f.store.Await(t)

	client, found := f.service.Source(config.DefaultTenantName).ResourceOwner(resource)
	if !found {
		return ""
	}

	return client.ClientID
}

// create writes a client as an operator and returns the kind of the problem it ended with.
func (f *fixture) create(t *testing.T, clientID string, input managedclient.Input) managedclient.ProblemKind {
	t.Helper()

	_, err := f.service.Create(context.Background(), adminWrite(clientID), input)
	f.store.Await(t)

	return problemKind(t, err)
}

// replace replaces a client as an operator and returns the kind of the problem it ended with.
func (f *fixture) replace(t *testing.T, clientID string, input managedclient.Input) managedclient.ProblemKind {
	t.Helper()

	_, err := f.service.Replace(context.Background(), adminWrite(clientID), input)
	f.store.Await(t)

	return problemKind(t, err)
}

// adminWrite returns a write of the default tenant at any revision by an operator who hands on every scope.
func adminWrite(clientID string) managedclient.Write {
	written := write(clientID)
	written.Authority = everyScope{}

	return written
}

// everyScope is the authority of an operator who may hand on every scope.
type everyScope struct{}

// MayGrant reports that the operator may hand on the scope.
func (everyScope) MayGrant(string) bool {
	return true
}

// TestAResourceIndicatorHasOneManagedOwner pins that a second managed client cannot claim the indicator of the
// first, and that the refusal names the place of the indicator and stores nothing.
func TestAResourceIndicatorHasOneManagedOwner(t *testing.T) {
	f := newFixture(t, claimConfig())

	if kind := f.create(t, "mail-api", resourceServer(claimedResource)); kind != "" {
		t.Fatalf("first claim: %s", kind)
	}

	if owner := f.claimant(t, claimedResource); owner != "mail-api" {
		t.Fatalf("owner = %q", owner)
	}

	_, err := f.service.Create(context.Background(), adminWrite("other-api"), resourceServer("https://api.example.test/other", claimedResource))

	var failed *managedresource.Problem
	if problemKind(t, err) != managedresource.ProblemClaimed || !errors.As(err, &failed) ||
		len(failed.Fields) != 1 || failed.Fields[0].Field != "token_introspection.resources[1]" {
		t.Fatalf("second claim: %v", err)
	}

	if _, err = f.service.Get(config.DefaultTenantName, "other-api"); problemKind(t, err) != managedresource.ProblemNotFound {
		t.Fatalf("the refused client was stored: %v", err)
	}

	if owner := f.claimant(t, "https://api.example.test/other"); owner != "" {
		t.Fatalf("the refused client claimed its other indicator: %q", owner)
	}

	_, err = f.service.Create(context.Background(), dryRun(adminWrite("other-api")), resourceServer(claimedResource))
	if problemKind(t, err) != managedresource.ProblemClaimed {
		t.Fatalf("a dry run did not see the claim: %v", err)
	}
}

// TestTheFileHoldsItsResourceIndicators pins that a managed client claims neither the indicator of a client of
// the file nor that of a hosted resource.
func TestTheFileHoldsItsResourceIndicators(t *testing.T) {
	f := newFixture(t, claimConfig())

	if kind := f.create(t, "mail-api", resourceServer(fileResource)); kind != managedresource.ProblemClaimed {
		t.Fatalf("claim of a file indicator: %q", kind)
	}

	if owner := f.claimant(t, fileResource); owner != "" {
		t.Fatalf("a managed client owns a file indicator: %q", owner)
	}
}

// TestReplaceAndDeleteMoveTheClaims pins that a replace gives up the indicators the new settings drop and that a
// delete gives up all, so another client claims them at once.
func TestReplaceAndDeleteMoveTheClaims(t *testing.T) {
	f := newFixture(t, claimConfig())
	kept := "https://api.example.test/kept"

	if kind := f.create(t, "mail-api", resourceServer(claimedResource, kept)); kind != "" {
		t.Fatalf("create: %s", kind)
	}

	if kind := f.replace(t, "mail-api", resourceServer(kept)); kind != "" {
		t.Fatalf("replace: %s", kind)
	}

	if owner := f.claimant(t, kept); owner != "mail-api" {
		t.Fatalf("the kept indicator moved: %q", owner)
	}

	if kind := f.create(t, "other-api", resourceServer(claimedResource)); kind != "" {
		t.Fatalf("claim of a released indicator: %s", kind)
	}

	if _, err := f.service.Delete(context.Background(), write("mail-api")); err != nil {
		t.Fatalf("delete: %v", err)
	}

	if kind := f.replace(t, "other-api", resourceServer(claimedResource, kept)); kind != "" {
		t.Fatalf("claim of an indicator of a deleted client: %s", kind)
	}

	if owner := f.claimant(t, kept); owner != "other-api" {
		t.Fatalf("owner after the delete = %q", owner)
	}
}

// TestAStaleClaimIsTakenOver pins that a claim whose owner no longer lists the indicator, or no longer exists,
// stands in nobody's way, and answers for nobody meanwhile.
func TestAStaleClaimIsTakenOver(t *testing.T) {
	f := newFixture(t, claimConfig())
	ctx := context.Background()
	key := managedresource.ClaimKey(config.DefaultTenantName, managedclient.ResourceClaimsPath, claimedResource)

	stale := []byte(`{"schema_version":1,"resource":{"name":"` + claimedResource + `","owner":"gone-api"}}`)
	if _, err := f.store.Repository().Create(ctx, key, stale); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if owner := f.claimant(t, claimedResource); owner != "" {
		t.Fatalf("a stale claim answers for %q", owner)
	}

	if kind := f.create(t, "mail-api", resourceServer(claimedResource)); kind != "" {
		t.Fatalf("take-over: %s", kind)
	}

	if owner := f.claimant(t, claimedResource); owner != "mail-api" {
		t.Fatalf("owner after the take-over = %q", owner)
	}
}

// TestClientsWithoutResourcesClaimNothing pins that the clients that are in the store already, which own no
// indicator, are written as before: no claim record joins their writes.
func TestClientsWithoutResourcesClaimNothing(t *testing.T) {
	f := newFixture(t, claimConfig())

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())

	if claims := f.store.Index().List(config.DefaultTenantName, managedclient.ResourceClaimsPath); len(claims) != 0 {
		t.Fatalf("a client without resources stored %d claims", len(claims))
	}
}

// dryRun marks a write as a dry run.
func dryRun(written managedclient.Write) managedclient.Write {
	written.DryRun = true

	return written
}
