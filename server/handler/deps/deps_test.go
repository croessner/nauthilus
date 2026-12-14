// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package deps

import (
	"testing"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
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
