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
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	// claimedResource is the resource indicator the claim tests hand around.
	claimedResource = "https://api.example.test/mail"

	// newerResource is a resource indicator a claim of a newer schema holds.
	newerResource = "https://api.example.test/newer"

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

// clientWrite is a write of the service that takes the settings of a client: a create or a replace.
type clientWrite func(context.Context, managedclient.Write, managedclient.Input) (managedclient.Result, error)

// apply makes a write as an operator, waits until the copy shows it, and returns the kind of the problem it
// ended with.
func (f *fixture) apply(t *testing.T, operation clientWrite, clientID string, input managedclient.Input) managedclient.ProblemKind {
	t.Helper()

	_, err := operation(context.Background(), adminWrite(clientID), input)

	f.store.Await(t)

	return problemKind(t, err)
}

// create creates a client as an operator and returns the kind of the problem it ended with.
func (f *fixture) create(t *testing.T, clientID string, input managedclient.Input) managedclient.ProblemKind {
	t.Helper()

	return f.apply(t, f.service.Create, clientID, input)
}

// replace replaces a client as an operator and returns the kind of the problem it ended with.
func (f *fixture) replace(t *testing.T, clientID string, input managedclient.Input) managedclient.ProblemKind {
	t.Helper()

	return f.apply(t, f.service.Replace, clientID, input)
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

// TestAClaimOfANewerSchemaHoldsItsName pins that a claim this instance cannot read for its schema keeps its name:
// the instance cannot tell whether its owner still claims it.
func TestAClaimOfANewerSchemaHoldsItsName(t *testing.T) {
	f := newFixture(t, claimConfig())
	key := managedresource.ClaimKey(config.DefaultTenantName, managedclient.ResourceClaimsPath, claimedResource)

	newer := []byte(`{"schema_version":2,"resource":{"name":"` + claimedResource + `","owner":"gone-api"}}`)
	if _, err := f.store.Repository().Create(context.Background(), key, newer); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if kind := f.create(t, "mail-api", resourceServer(claimedResource)); kind != managedresource.ProblemClaimed {
		t.Fatalf("claim over a newer claim: %q", kind)
	}
}

// TestADamagedClaimHoldsItsName pins that a claim record this instance cannot read holds its name, also after its
// owner left, until the record is removed from the store.
func TestADamagedClaimHoldsItsName(t *testing.T) {
	f := newFixture(t, claimConfig())
	ctx := context.Background()
	key := managedresource.ClaimKey(config.DefaultTenantName, managedclient.ResourceClaimsPath, claimedResource)

	if kind := f.create(t, "mail-api", resourceServer(claimedResource)); kind != "" {
		t.Fatalf("create: %s", kind)
	}

	stored, err := f.store.Repository().Get(ctx, key)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}

	if _, err = f.store.Repository().Replace(ctx, key, []byte(`{"schema_version":1,"resource":{}}`), stored.Revision); err != nil {
		t.Fatalf("damage: %v", err)
	}

	f.store.Await(t)

	if kind := f.create(t, "other-api", resourceServer(claimedResource)); kind != managedresource.ProblemClaimed {
		t.Fatalf("take-over of a damaged claim of a live owner: %q", kind)
	}

	if _, err = f.service.Delete(ctx, write("mail-api")); err != nil {
		t.Fatalf("delete: %v", err)
	}

	if kind := f.create(t, "other-api", resourceServer(claimedResource)); kind != managedresource.ProblemClaimed {
		t.Fatalf("take-over of a damaged claim after its owner left: %q", kind)
	}

	if _, err = f.store.Repository().Delete(ctx, key, managedstore.AnyRevision); err != nil {
		t.Fatalf("remove the damaged claim: %v", err)
	}

	if kind := f.create(t, "other-api", resourceServer(claimedResource)); kind != "" {
		t.Fatalf("claim after the damaged claim was removed: %s", kind)
	}
}

// TestAnImportDryRunSeesClaims pins that the preview of an import answers as the import would: a name another
// client holds fails, a name the document claims twice fails the second time, and a name an earlier entry of the
// document gives up is free for a later one.
func TestAnImportDryRunSeesClaims(t *testing.T) {
	f := newFixture(t, claimConfig())
	other := "https://api.example.test/other"

	if kind := f.create(t, "mail-api", resourceServer(claimedResource)); kind != "" {
		t.Fatalf("create: %s", kind)
	}

	newerKey := managedresource.ClaimKey(config.DefaultTenantName, managedclient.ResourceClaimsPath, newerResource)
	newer := []byte(`{"schema_version":2,"resource":{"name":"` + newerResource + `","owner":"gone-api"}}`)

	if _, err := f.store.Repository().Create(context.Background(), newerKey, newer); err != nil {
		t.Fatalf("seed: %v", err)
	}

	for name, tc := range map[string]struct {
		entries []managedclient.ImportEntry
		failed  []string
	}{
		"held by another client": {entries: []managedclient.ImportEntry{importedServer("other-api", claimedResource)}, failed: []string{"other-api"}},
		"named twice": {entries: []managedclient.ImportEntry{
			importedServer("one-api", other), importedServer("two-api", other),
		}, failed: []string{"two-api"}},
		"given up first": {entries: []managedclient.ImportEntry{
			importedServer("mail-api", other), importedServer("other-api", claimedResource),
		}},
		"given up later": {entries: []managedclient.ImportEntry{
			importedServer("other-api", claimedResource), importedServer("mail-api", other),
		}, failed: []string{"other-api"}},
		"held by a newer claim": {entries: []managedclient.ImportEntry{importedServer("other-api", newerResource)}, failed: []string{"other-api"}},
	} {
		t.Run(name, func(t *testing.T) {
			report, err := f.service.Import(context.Background(), managedclient.ImportOptions{
				Authority: everyScope{}, Tenant: config.DefaultTenantName, Actor: "operator", DryRun: true,
			}, managedclient.ImportDocument{Clients: tc.entries})
			if err != nil {
				t.Fatalf("import: %v", err)
			}

			var failed []string

			for _, entry := range report.Entries {
				if entry.Outcome == managedclient.ImportFailed {
					if entry.Problem == nil || entry.Problem.Kind != managedresource.ProblemClaimed {
						t.Fatalf("%s failed for another reason: %+v", entry.ID, entry.Problem)
					}

					failed = append(failed, entry.ID)
				}
			}

			if !slices.Equal(failed, tc.failed) {
				t.Fatalf("failed = %v, want %v", failed, tc.failed)
			}
		})
	}
}

// TestAnImportDryRunStopsWhenTheStoreStops pins that the preview of an import, which reads the claims from the
// store, stops at the first resource the store does not answer for and skips the rest, the pruned ones included,
// as the import would.
func TestAnImportDryRunStopsWhenTheStoreStops(t *testing.T) {
	f := newFixture(t, claimConfig())

	managedclienttest.Create(t, f.service, f.store, config.DefaultTenantName, testClientID, managedclienttest.Confidential())
	f.store.Memory.SetUnavailable(true)

	report, err := f.service.Import(context.Background(), managedclient.ImportOptions{
		Authority: everyScope{}, Tenant: config.DefaultTenantName, Actor: "operator", DryRun: true, Prune: true,
	}, managedclient.ImportDocument{Clients: []managedclient.ImportEntry{
		importedServer("one-api", claimedResource), importedServer("two-api", "https://api.example.test/two"),
	}})
	if err != nil {
		t.Fatalf("import: %v", err)
	}

	want := []managedclient.ImportOutcome{managedclient.ImportFailed, managedclient.ImportSkipped, managedclient.ImportSkipped}
	outcomes := make([]managedclient.ImportOutcome, 0, len(report.Entries))

	for _, entry := range report.Entries {
		outcomes = append(outcomes, entry.Outcome)
	}

	if !slices.Equal(outcomes, want) || !report.Unavailable {
		t.Fatalf("outcomes = %v, unavailable = %t; want %v and an unavailable store", outcomes, report.Unavailable, want)
	}
}

// importedServer returns the import entry of a resource server that owns one resource indicator.
func importedServer(clientID, resource string) managedclient.ImportEntry {
	return managedclient.ImportEntry{ClientID: clientID, SecretDigest: "sha256:" + strings.Repeat("ab", 32), Input: resourceServer(resource)}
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
