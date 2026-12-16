// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package deps

import (
	"slices"
	"testing"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp/managedsptest"
)

type mutableConfigProvider struct {
	snapshot configfx.Snapshot
}

func (p *mutableConfigProvider) Current() configfx.Snapshot {
	return p.snapshot
}

func TestAuthCapturesProviderSnapshotAtCompositionBoundary(t *testing.T) {
	startup := &config.FileSettings{}
	current := &config.FileSettings{}
	provider := &mutableConfigProvider{snapshot: configfx.Snapshot{File: current, Version: 2}}
	dependencies := &Deps{Cfg: startup, CfgProvider: provider}

	if got := dependencies.Auth().Cfg; got != current {
		t.Fatalf("Auth().Cfg = %p, want current snapshot %p", got, current)
	}
}

// TestBindFileViewsFreezesTheViews covers the two states of the dependencies: unbound ones read their
// configuration on every call, bound ones keep the views of the configuration they were bound to.
func TestBindFileViewsFreezesTheViews(t *testing.T) {
	loopback := []config.OIDCClient{{ClientID: "native", RedirectURIs: []string{"http://127.0.0.1/callback"}}}
	settings := &config.FileSettings{IDP: &config.IDPSection{OIDC: config.OIDCConfig{Enabled: true, Clients: loopback}}}
	unbound, bound := &Deps{Cfg: settings}, &Deps{Cfg: settings}
	bound.BindFileViews()

	if unbound.FileViewsBound() || !bound.FileViewsBound() {
		t.Fatalf("FileViewsBound() = %v unbound, %v bound", unbound.FileViewsBound(), bound.FileViewsBound())
	}

	for name, deps := range map[string]*Deps{"unbound": unbound, "bound": bound} {
		client, ok := deps.FindFileClient("native")
		if !ok || client != &loopback[0] || len(deps.FormActionSources()) != 1 {
			t.Fatalf("%s: FindFileClient = %p, %v; FormActionSources = %v", name, client, ok, deps.FormActionSources())
		}
	}

	settings.IDP.OIDC.Clients = []config.OIDCClient{{ClientID: "later"}}

	if _, ok := unbound.FindFileClient("later"); !ok || len(unbound.FormActionSources()) != 0 {
		t.Fatal("unbound dependencies kept an earlier state of their configuration")
	}

	if _, ok := bound.FindFileClient("later"); ok || len(bound.FormActionSources()) != 1 {
		t.Fatal("bound dependencies follow a configuration that changed after binding")
	}
}

// TestBindFileViewsWithoutAConfigurationStaysUnbound covers dependencies assembled before a configuration exists.
func TestBindFileViewsWithoutAConfigurationStaysUnbound(t *testing.T) {
	deps := &Deps{}
	deps.BindFileViews()

	if deps.FileViewsBound() {
		t.Fatal("dependencies without a configuration are bound to a snapshot")
	}
}

// managedViews are dependencies over a file with one native client and a service of managed clients.
type managedViews struct {
	bound    *Deps
	settings *config.FileSettings
	service  *managedclient.Service
	store    *managedclienttest.Store
}

// newManagedViews binds the file views of a configuration whose file holds the client "native-file".
func newManagedViews(t *testing.T) *managedViews {
	t.Helper()

	file := config.OIDCClient{ClientID: "native-file", RedirectURIs: []string{"http://localhost/callback"}}
	settings := &config.FileSettings{IDP: managedclienttest.Identity(file)}
	settings.IDP.OIDC.ManagedClients.AllowedRedirectURIs = append(settings.IDP.OIDC.ManagedClients.AllowedRedirectURIs, "http://localhost:*/callback")

	service, store := managedclienttest.Start(t, settings, nil)
	bound := &Deps{Cfg: settings, ManagedClients: service}
	bound.BindFileViews()

	return &managedViews{bound: bound, settings: settings, service: service, store: store}
}

// createNativeClients stores the managed public clients "native-a" and "native-b" on two loopback hosts.
func (v *managedViews) createNativeClients(t *testing.T) {
	t.Helper()

	for clientID, redirect := range map[string]string{"native-a": "http://127.0.0.1:4000/callback", "native-b": "http://localhost:4001/callback"} {
		input := managedclienttest.Confidential()
		input.Resource.TokenEndpointAuthMethod = managedclient.AuthMethodNone
		input.Resource.RedirectURIs = []string{redirect}

		managedclienttest.Create(t, v.service, v.store, config.DefaultTenantName, clientID, input)
	}
}

// TestManagedClientsJoinTheFormActionSources covers that the form-action sources of both owners are merged per
// call without changing the list the file views keep.
func TestManagedClientsJoinTheFormActionSources(t *testing.T) {
	views := newManagedViews(t)
	bound := views.bound

	fileSources := bound.fileFormActionSources()
	if len(fileSources) != 1 || len(bound.FormActionSources()) != 1 {
		t.Fatalf("sources without a managed client = %v", bound.FormActionSources())
	}

	views.createNativeClients(t)

	merged := bound.FormActionSources()
	if !slices.Equal(merged, []string{"http://localhost:*", "http://127.0.0.1:*"}) {
		t.Fatalf("merged sources = %v", merged)
	}

	if kept := bound.fileFormActionSources(); len(kept) != 1 || &kept[0] != &fileSources[0] {
		t.Fatalf("merging changed the list of the file views: %v", kept)
	}
}

// TestOperatorLookupFindsBothOwners covers that the operator lookup finds a client of either owner, and that
// dependencies without the service know file clients only.
func TestOperatorLookupFindsBothOwners(t *testing.T) {
	views := newManagedViews(t)
	views.createNativeClients(t)

	for clientID, managed := range map[string]bool{"native-a": true, "native-file": false} {
		if client, ok := views.bound.FindOperatorClient(clientID); !ok || client.IsManaged() != managed {
			t.Fatalf("FindOperatorClient(%s) = %+v, %v", clientID, client, ok)
		}
	}

	if _, ok := views.bound.FindOperatorClient("unknown"); ok {
		t.Fatal("FindOperatorClient found a client nobody holds")
	}

	without := &Deps{Cfg: views.settings}
	if without.ManagedClientSource() != nil || len(without.FormActionSources()) != 1 {
		t.Fatal("dependencies without the service add managed clients")
	}

	if _, ok := without.FindOperatorClient("native-a"); ok {
		t.Fatal("dependencies without the service find a managed client")
	}
}

// TestServiceProviderLookupFindsBothOwners covers that the lookup of a service provider finds one of the file
// and a managed one by any spelling of its entity ID, and that dependencies without the service know the file
// alone.
func TestServiceProviderLookupFindsBothOwners(t *testing.T) {
	settings := managedsptest.Config()
	service, store := managedsptest.Start(t, settings, nil)
	managedsptest.Create(t, service, store, managedsptest.Resource())

	dependencies := &Deps{Cfg: settings, ManagedServiceProviders: service}

	for _, entityID := range []string{managedsptest.FileEntityID, managedsptest.EntityID, "HTTPS://sp.example.test/saml/metadata/"} {
		if _, found := dependencies.FindServiceProvider(entityID); !found {
			t.Fatalf("FindServiceProvider(%s) found nothing", entityID)
		}
	}

	if _, found := dependencies.FindServiceProvider("urn:unknown"); found {
		t.Fatal("FindServiceProvider found a service provider nobody holds")
	}

	without := &Deps{Cfg: settings}
	if _, found := without.FindServiceProvider(managedsptest.EntityID); found {
		t.Fatal("dependencies without the service find a managed service provider")
	}

	if _, found := without.FindServiceProvider(managedsptest.FileEntityID); !found {
		t.Fatal("dependencies without the service miss the service provider of the file")
	}
}
