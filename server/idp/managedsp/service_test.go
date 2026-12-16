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

package managedsp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp/managedsptest"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"
)

// problemKind returns the kind of the problem an operation ended with, or "" for none.
func problemKind(t *testing.T, err error) managedresource.ProblemKind {
	t.Helper()

	var failed *managedresource.Problem
	if err != nil && !errors.As(err, &failed) {
		t.Fatalf("error is no problem: %v", err)
	}

	if failed == nil {
		return ""
	}

	return failed.Kind
}

// TestAServiceProviderIsFoundByEverySpellingOfItsEntityID creates a service provider and finds it by spellings
// a login takes for its entity ID. The service provider the protocol paths get releases the attributes of the
// file when its record lists none.
func TestAServiceProviderIsFoundByEverySpellingOfItsEntityID(t *testing.T) {
	service, store := managedsptest.Start(t, managedsptest.Config(), nil)
	created := managedsptest.Create(t, service, store, managedsptest.Resource())

	if created.View.ID != managedsp.ID(managedsptest.EntityID) || created.View.HasCredential || created.Generated != "" {
		t.Fatalf("create = %+v", created)
	}

	for _, spelling := range []string{managedsptest.EntityID, "HTTPS://SP.EXAMPLE.TEST/saml/metadata/"} {
		sp, found := service.Find(config.DefaultTenantName, spelling)
		if !found || sp.EntityID != managedsptest.EntityID || sp.ACSURL != managedsptest.ACSURL {
			t.Fatalf("find %q = %+v, %t", spelling, sp, found)
		}

		if !slices.Equal(sp.AllowedAttributes, managedsptest.Attributes) || sp.AreLogoutRequestsSigned() {
			t.Fatalf("the service provider of %q = %+v; want the attributes of the file and no signed logout", spelling, sp)
		}
	}

	if _, found := service.Find("elsewhere", managedsptest.EntityID); found {
		t.Fatal("a tenant without managed service providers finds one")
	}
}

// TestTheProtocolPathsGetEverySetting creates a service provider with every setting and pins that the service
// provider the protocol paths get carries each of them.
func TestTheProtocolPathsGetEverySetting(t *testing.T) {
	service, store := managedsptest.Start(t, managedsptest.Config(), nil)

	resource := managedsptest.Resource()
	resource.Cert = string(testpki.NewSelfSigned(t).CertificatePEM)
	resource.AuthnRequestsSigned, resource.LogoutRequestsSigned, resource.LogoutResponsesSigned = true, true, true
	resource.SLOURL, resource.LogoutRedirectURI = "https://sp.example.test/saml/slo", "https://sp.example.test/"
	resource.SLOBackChannelURL = "https://sp.example.test/saml/slo/back"
	resource.AllowedAttributes, resource.RequireMFA, resource.SupportedMFA = []string{"mail"}, []string{"totp"}, []string{"totp"}
	managedsptest.Create(t, service, store, resource)

	sp, found := service.Find(config.DefaultTenantName, managedsptest.EntityID)
	if !found {
		t.Fatal("the service provider is not found")
	}

	want := &config.SAML2ServiceProvider{
		Name: resource.Name, EntityID: resource.EntityID, ACSURL: resource.ACSURL, SLOURL: resource.SLOURL,
		SLOBackChannelURL: resource.SLOBackChannelURL, LogoutRedirectURI: resource.LogoutRedirectURI, Cert: resource.Cert,
		AuthnRequestsSigned: true, LogoutRequestsSigned: new(true), LogoutResponsesSigned: new(true),
		AllowedAttributes: []string{"mail"}, RequireMFA: []string{"totp"}, SupportedMFA: []string{"totp"},
	}

	if !reflect.DeepEqual(sp, want) {
		t.Fatalf("the service provider of the protocol paths = %+v, want %+v", sp, want)
	}
}

// TestARecordIdentifierNamesItsEntityID pins that the entity ID of a record identifier is that of the managed
// service provider or of the service provider of the file, and none for an identifier nobody holds.
func TestARecordIdentifierNamesItsEntityID(t *testing.T) {
	service, store := managedsptest.Start(t, managedsptest.Config(), nil)
	managedsptest.Create(t, service, store, managedsptest.Resource())

	for entityID, want := range map[string]string{
		managedsptest.EntityID:     managedsptest.EntityID,
		managedsptest.FileEntityID: managedsptest.FileEntityID,
		"urn:unknown":              "",
	} {
		if got := service.EntityID(config.DefaultTenantName, managedsp.ID(entityID)); got != want {
			t.Errorf("EntityID(ID(%s)) = %q, want %q", entityID, got, want)
		}
	}

	if got := service.EntityID("elsewhere", managedsp.ID(managedsptest.FileEntityID)); got != "" {
		t.Errorf("a tenant without managed service providers names %q", got)
	}
}

// TestTheServiceProvidersOfTheFileWin pins that an entity ID of the file, in any spelling, cannot be managed.
func TestTheServiceProvidersOfTheFileWin(t *testing.T) {
	service, _ := managedsptest.Start(t, managedsptest.Config(), nil)

	resource := managedsptest.Resource()
	resource.EntityID = managedsptest.FileEntityID + "/"

	_, err := service.Create(context.Background(), managedsptest.Write(resource.EntityID), resource)
	if kind := problemKind(t, err); kind != managedresource.ProblemOwned {
		t.Fatalf("create with an entity ID of the file = %q, %v", kind, err)
	}
}

// TestAServiceProviderLivesThroughItsLifecycle replaces, rolls back and deletes a service provider. Its history
// carries no credential marker, a deleted entity ID stays taken for the grace period, and is free afterwards.
func TestAServiceProviderLivesThroughItsLifecycle(t *testing.T) {
	clock := managedresourcetest.NewClock()
	service, store := managedsptest.Start(t, managedsptest.Config(), clock)
	ctx := context.Background()
	write := managedsptest.Write(managedsptest.EntityID)

	created := managedsptest.Create(t, service, store, managedsptest.Resource())

	changed := managedsptest.Resource()
	changed.Name = "Renamed service"

	if _, err := service.Replace(ctx, write, changed); err != nil {
		t.Fatal(err)
	}

	store.Await(t)

	if _, err := service.Rollback(ctx, write, created.StoreRevision); err != nil {
		t.Fatal(err)
	}

	store.Await(t)

	history, err := service.History(ctx, config.DefaultTenantName, write.ID)
	if err != nil || len(history) != 3 {
		t.Fatalf("history = %+v, %v", history, err)
	}

	for _, entry := range history {
		if entry.Credential != "" {
			t.Fatalf("history entry with a credential marker: %+v", entry)
		}
	}

	if sp, _ := service.Find(config.DefaultTenantName, managedsptest.EntityID); sp.Name != "Example service" {
		t.Fatalf("after the rollback the name is %q", sp.Name)
	}

	requireDeleteAndGrace(t, service, store, clock)
}

// requireDeleteAndGrace deletes the service provider of EntityID and pins that its entity ID is free only after
// the grace period.
func requireDeleteAndGrace(t *testing.T, service *managedsp.Service, store *managedresourcetest.Store, clock *managedresourcetest.Clock) {
	t.Helper()

	ctx := context.Background()
	write := managedsptest.Write(managedsptest.EntityID)

	if _, err := service.Delete(ctx, write); err != nil {
		t.Fatal(err)
	}

	store.Await(t)

	if _, found := service.Find(config.DefaultTenantName, managedsptest.EntityID); found {
		t.Fatal("a deleted service provider is found")
	}

	if _, err := service.Create(ctx, write, managedsptest.Resource()); problemKind(t, err) != managedresource.ProblemDeleted {
		t.Fatalf("create within the grace period: %v", err)
	}

	clock.Advance(config.SAMLManagedServiceProvidersConfig{}.GetDeletionGracePeriod() + time.Second)

	if _, err := service.Create(ctx, write, managedsptest.Resource()); err != nil {
		t.Fatalf("create after the grace period: %v", err)
	}
}

// TestAnExportImportsAgainUnchanged exports a service provider and imports the export: nothing changes. A
// pruning import of an empty document deletes it.
func TestAnExportImportsAgainUnchanged(t *testing.T) {
	service, store := managedsptest.Start(t, managedsptest.Config(), nil)
	managedsptest.Create(t, service, store, managedsptest.Resource())

	exported, err := service.Export(config.DefaultTenantName, "operator")
	if err != nil || len(exported) != 1 {
		t.Fatalf("export = %+v, %v", exported, err)
	}

	entries := []managedresource.ImportEntry[managedsp.Resource]{{ID: exported[0].ID, Resource: exported[0].Resource}}
	options := managedresource.ImportOptions{Tenant: config.DefaultTenantName, Actor: "operator"}

	report, err := service.Import(context.Background(), options, managedresource.ImportDocument[managedsp.Resource]{Entries: entries})
	if err != nil || len(report.Entries) != 1 || report.Entries[0].Outcome != managedresource.ImportUnchanged {
		t.Fatalf("import of the export = %+v, %v", report, err)
	}

	options.Prune = true

	report, err = service.Import(context.Background(), options, managedresource.ImportDocument[managedsp.Resource]{})
	if err != nil || len(report.Entries) != 1 || report.Entries[0].Outcome != managedresource.ImportDeleted {
		t.Fatalf("pruning import = %+v, %v", report, err)
	}
}

// TestARecordUnderAnotherKeyServesNoLogin plants a valid service provider under the key of another entity ID.
// The copy refuses it, so neither entity ID finds it.
func TestARecordUnderAnotherKeyServesNoLogin(t *testing.T) {
	service, store := managedsptest.Start(t, managedsptest.Config(), nil)

	resource := managedsptest.Resource()
	resource.CreatedAt = time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)

	raw, _ := json.Marshal(&resource)
	value, _ := json.Marshal(managedstore.Envelope{SchemaVersion: managedsp.SchemaVersion, Resource: raw})

	if _, err := store.Memory.Create(context.Background(), managedsp.Key(config.DefaultTenantName, "urn:other"), value); err != nil {
		t.Fatal(err)
	}

	store.Await(t)

	for _, entityID := range []string{"urn:other", managedsptest.EntityID} {
		if _, found := service.Find(config.DefaultTenantName, entityID); found {
			t.Fatalf("the record under another key serves %s", entityID)
		}
	}
}

// TestAPrunedServiceProviderIsNamedByItsEntityID pins that the report of an import names a service provider it
// pruned by the entity ID of the record it found, also one the document never named: the identifier alone is a
// digest nobody can read.
func TestAPrunedServiceProviderIsNamedByItsEntityID(t *testing.T) {
	service, store := managedsptest.Start(t, managedsptest.Config(), nil)
	created := managedsptest.Create(t, service, store, managedsptest.Resource())

	for _, dryRun := range []bool{true, false} {
		report, err := service.Import(context.Background(), managedresource.ImportOptions{
			Tenant: config.DefaultTenantName, Actor: "test", Prune: true, DryRun: dryRun,
		}, managedresource.ImportDocument[managedsp.Resource]{})
		if err != nil {
			t.Fatal(err)
		}

		if len(report.Entries) != 1 || report.Entries[0].Outcome != managedresource.ImportDeleted ||
			report.Entries[0].ID != created.View.ID || report.Entries[0].Name != managedsptest.EntityID {
			t.Fatalf("dry run %t: report = %+v; want the pruned service provider by its entity ID", dryRun, report.Entries)
		}
	}
}

// TestARefusedDocumentListsAHundredFindingsAndNoMore pins the bound of the findings of a refused document: the
// first hundred in the order of the document, then one that says more rules are broken.
func TestARefusedDocumentListsAHundredFindingsAndNoMore(t *testing.T) {
	service, _ := managedsptest.Start(t, managedsptest.Config(), nil)

	var document managedresource.ImportDocument[managedsp.Resource]

	for index := range 150 {
		resource := managedsptest.Resource()
		resource.EntityID = fmt.Sprintf("https://sp%d.example.test/metadata", index)
		resource.ACSURL = "https://outside.example.test/acs"
		document.Entries = append(document.Entries, managedresource.ImportEntry[managedsp.Resource]{
			ID: managedsp.ID(resource.EntityID), Resource: resource,
		})
	}

	_, err := service.Import(context.Background(), managedresource.ImportOptions{
		Tenant: config.DefaultTenantName, Actor: "test", DryRun: true,
	}, document)

	var refused *managedresource.Problem
	if !errors.As(err, &refused) || refused.Kind != managedresource.ProblemInvalid || len(refused.Fields) != 101 {
		t.Fatalf("err = %v; want an invalid document with 101 findings", err)
	}

	if first, last := refused.Fields[0].Field, refused.Fields[100]; first != managedsp.ImportField(0, "acs_url") ||
		last.Field != managedsp.ImportServiceProvidersField || last.Detail != "breaks more rules than are listed" {
		t.Fatalf("findings start with %q and end with %+v", first, last)
	}
}
