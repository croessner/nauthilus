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

// Package managedsptest runs the managed SAML service providers of a configuration over a store in memory, so
// that tests of every package that reads or writes such service providers exercise the real kind, index and
// service.
package managedsptest

import (
	"context"
	"log/slog"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource/managedresourcetest"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// EntityID is an entity ID Settings admits a service provider for.
	EntityID = "https://sp.example.test/saml/metadata"

	// ACSURL is an assertion consumer service URL Settings admits.
	ACSURL = "https://sp.example.test/saml/acs"

	// FileEntityID is the entity ID of the service provider Identity puts into the file.
	FileEntityID = "https://portal.example.test/saml/metadata"
)

// Attributes are the attributes Settings lets a managed service provider release.
var Attributes = []string{"mail", "uid", "cn"}

// Settings returns the settings of managed service providers tests use: URLs below https://sp.example.test,
// back-channel logout below https://sp.example.test/saml/slo/, and the attributes of Attributes.
func Settings() config.SAMLManagedServiceProvidersConfig {
	return config.SAMLManagedServiceProvidersConfig{
		Enabled:                      true,
		AllowedACSURLs:               []string{"https://sp.example.test/*"},
		AllowedBackchannelLogoutURLs: []string{"https://sp.example.test/saml/slo/*"},
		AllowedAttributes:            Attributes,
	}
}

// Identity returns an identity section with SAML and managed service providers on and one service provider of
// FileEntityID in the file.
func Identity() *config.IDPSection {
	return &config.IDPSection{SAML2: config.SAML2Config{
		Enabled: true,
		ServiceProviders: []config.SAML2ServiceProvider{{
			Name: "Portal", EntityID: FileEntityID, ACSURL: "https://portal.example.test/saml/acs",
		}},
		ManagedServiceProviders: Settings(),
	}}
}

// Config returns a configuration whose default tenant has the identity section of Identity.
func Config() *config.FileSettings {
	return &config.FileSettings{IDP: Identity()}
}

// Start returns the service of the managed service providers of a configuration over a new store in memory,
// and that store. The copy follows the store until the test ends. A clock replaces the time of the service
// when given.
func Start(t testing.TB, configured config.File, clock *managedresourcetest.Clock) (*managedsp.Service, *managedresourcetest.Store) {
	t.Helper()

	rules := managedsp.NewRuleSet(configured)
	store := managedresourcetest.NewStore(t, managedsp.NewKind(rules))

	var options []managedresource.Option
	if clock != nil {
		options = append(options, managedresource.WithClock(clock.Now))
	}

	return managedsp.NewService(rules, store, slog.New(slog.DiscardHandler), options...), store
}

// Resource returns a service provider of EntityID that keeps every rule of Settings.
func Resource() managedsp.Resource {
	return managedsp.NewResource(managedsp.Settings{Name: "Example service", EntityID: EntityID, ACSURL: ACSURL})
}

// Write returns a write of the service provider of an entity ID in the default tenant at any revision.
func Write(entityID string) managedresource.Write {
	return managedresource.Write{
		Tenant: config.DefaultTenantName, ID: managedsp.ID(entityID), Actor: "operator", Revision: managedstore.AnyRevision,
	}
}

// Create creates a service provider in the default tenant and waits until the copy shows it.
func Create(t testing.TB, service *managedsp.Service, store *managedresourcetest.Store, resource managedsp.Resource) managedresource.Result[managedsp.Resource] {
	t.Helper()

	result, err := service.Create(context.Background(), Write(resource.EntityID), resource)
	if err != nil {
		t.Fatalf("create the service provider: %v", err)
	}

	store.Await(t)

	return result
}
