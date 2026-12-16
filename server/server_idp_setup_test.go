// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/pluginruntime"
)

// idpSetupFailureRuntime enables the frontend and OIDC without Redis, so the canonical browser runtime cannot be
// built. The same path is taken when the frontend encryption secret is too short for the envelope codec.
func idpSetupFailureRuntime() httpServerRuntime {
	cfg := &config.FileSettings{
		Server: &config.ServerSection{Frontend: config.Frontend{Enabled: true}},
		IDP:    &config.IDPSection{OIDC: config.OIDCConfig{Enabled: true}},
	}

	return httpServerRuntime{
		store:  &contextStore{pluginRunner: &pluginruntime.Runner{}},
		cfg:    cfg,
		env:    config.NewTestEnvironmentConfig(),
		logger: slog.Default(),
	}
}

func TestBuildHTTPSetupCallbacksFailsWhenIDPCannotBeBuilt(t *testing.T) {
	_, err := buildHTTPRouteSetups(idpSetupFailureRuntime(), httpServerStartOptions{})
	if err == nil {
		t.Fatal("buildHTTPRouteSetups() error = nil, want the IDP initialization failure")
	}

	if !strings.Contains(err.Error(), "canonical IDP browser runtime initialization failed") {
		t.Fatalf("buildHTTPRouteSetups() error = %q, want the browser runtime failure", err)
	}
}

func TestBuildHTTPSetupCallbacksKeepsRestartServingWithoutIDP(t *testing.T) {
	routes, err := buildHTTPRouteSetups(idpSetupFailureRuntime(), httpServerStartOptions{
		continueHTTPOnIDPSetupError: true,
	})
	if err != nil {
		t.Fatalf("buildHTTPRouteSetups() error = %v, want nil on the restart path", err)
	}

	if routes.IDPForTenant != nil {
		t.Fatal("IDP routes were registered although the IDP could not be built")
	}

	if routes.Health == nil || routes.Metrics == nil || routes.Backchannel == nil {
		t.Fatal("restart path dropped the routes that do not depend on the IDP")
	}
}

func TestBuildIDPRouteSetupsSkipsDisabledFrontend(t *testing.T) {
	runtime := idpSetupFailureRuntime()
	runtime.cfg = &config.FileSettings{Server: &config.ServerSection{}}

	callback, err := buildIDPRouteSetups(runtime)
	if err != nil || callback != nil {
		t.Fatalf("buildIDPRouteSetups() = (%v, %v), want no routes and no error", callback != nil, err)
	}
}

func TestBuildIDPRouteSetupsSkipsAStackWithoutIDPListener(t *testing.T) {
	runtime := idpSetupFailureRuntime()
	runtime.cfg.GetServer().HTTPListeners = map[string]*config.RuntimeHTTPListenerSection{
		"api": {Address: "127.0.0.1:0", Roles: []string{config.HTTPListenerRoleAuth}},
	}

	// Building the IdP of this runtime fails, so success proves that nothing was built and no key rotation started.
	callback, err := buildIDPRouteSetups(runtime)
	if err != nil || callback != nil {
		t.Fatalf("buildIDPRouteSetups() = (%v, %v), want no IdP without an idp listener", callback != nil, err)
	}
}

// TestFrontendHandlerDepsReadTheClientsOfTheirOwnView pins the tenant boundary of the views handlers look
// clients up in: dependencies of a tenant view answer from the list of that tenant, also for a client ID the
// global section carries too, and those of the global configuration from the global list.
func TestFrontendHandlerDepsReadTheClientsOfTheirOwnView(t *testing.T) {
	runtime := idpSetupFailureRuntime()
	settings := runtime.cfg.(*config.FileSettings)
	settings.IDP.OIDC.Clients = []config.OIDCClient{{ClientID: "shared", Name: "Global"}}

	tenantIdentity := &config.IDPSection{OIDC: config.OIDCConfig{
		Clients: []config.OIDCClient{{ClientID: "shared", Name: "ACME"}},
	}}
	settings.WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{"acme": {"login.acme.test"}}).
		WithTestIdentity("acme", tenantIdentity))

	tenant, ok := config.ResolveTenant(settings, "acme")
	if !ok {
		t.Fatal("the test tenant does not resolve")
	}

	views := map[string]struct {
		view config.File
		want *config.OIDCClient
	}{
		"global": {view: runtime.cfg, want: &settings.IDP.OIDC.Clients[0]},
		"tenant": {view: tenant.View(runtime.cfg), want: &tenantIdentity.OIDC.Clients[0]},
	}

	for name, test := range views {
		t.Run(name, func(t *testing.T) {
			deps := frontendHandlerDeps(runtime, test.view)
			if !deps.FileViewsBound() {
				t.Fatal("frontendHandlerDeps() left the dependencies unbound")
			}

			if client, found := deps.FindFileClient("shared"); !found || client != test.want {
				t.Fatalf("FindFileClient(shared) = %+v, %v; want the client of the view", client, found)
			}

			if deps.ClientResolver == nil {
				t.Fatal("frontendHandlerDeps() built no client resolver")
			}

			resolved, err := deps.ClientResolver.Resolve(context.Background(), "shared")
			if err != nil || resolved != test.want {
				t.Fatalf("Resolve(shared) = %+v, %v; want the client of the view", resolved, err)
			}
		})
	}
}
