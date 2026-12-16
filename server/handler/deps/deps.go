// Copyright (C) 2024 Christian Rößner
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

// Package deps provides deps functionality.
package deps

import (
	"log/slog"
	"slices"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/app/managedstorefx"
	"github.com/croessner/nauthilus/v4/server/app/reloadfx"
	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/bruteforce/tolerate"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	coreauth "github.com/croessner/nauthilus/v4/server/core/auth"
	"github.com/croessner/nauthilus/v4/server/core/language"
	"github.com/croessner/nauthilus/v4/server/core/localization"
	"github.com/croessner/nauthilus/v4/server/handler/policyhttp"
	"github.com/croessner/nauthilus/v4/server/idp/clientregistry"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/croessner/nauthilus/v4/server/managedlist"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	"github.com/croessner/nauthilus/v4/server/pluginruntime"
	decisionservice "github.com/croessner/nauthilus/v4/server/policy/decision/service"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/supportapi"
	"github.com/croessner/nauthilus/v4/server/supporthistory"
	"github.com/croessner/nauthilus/v4/server/supportops"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Services defines the transport-agnostic business endpoints that HTTP handlers
// depend on. Each method returns a gin.HandlerFunc to keep registration code
// unchanged while allowing a clean DI seam.
type Services any

// DefaultServices is the default implementation that delegates to core package handlers.
type DefaultServices struct {
	deps *Deps
}

// NewDefaultServices constructs the default Services implementation
// that delegates handler functions to the core package.
func NewDefaultServices(deps *Deps) *DefaultServices {
	return &DefaultServices{deps: deps}
}

// BindFileViews declares Cfg an immutable configuration snapshot and derives the file-client views from it
// once. The composition root calls it for the configuration a process serves; dependencies whose configuration
// may still change, as in tests that assemble it step by step, stay unbound and read Cfg on every call.
// The views belong to the Cfg they were derived from: bound dependencies must not get another Cfg, and a copy
// of them must not either.
func (d *Deps) BindFileViews() {
	if d.Cfg == nil {
		return
	}

	d.fileViews = clientregistry.NewFileViews(d.Cfg.GetIDP())
}

// FileViewsBound reports whether Cfg was declared an immutable configuration snapshot, so that values derived
// from its file-owned parts may be computed once and kept.
func (d *Deps) FileViewsBound() bool {
	return d.fileViews != nil
}

// FindFileClient returns the file-owned OIDC client with the given ID from Cfg. Bound dependencies answer from
// their index, unbound ones scan the configured list; both give the same answer.
func (d *Deps) FindFileClient(clientID string) (*config.OIDCClient, bool) {
	if d.fileViews != nil {
		return d.fileViews.Clients().Lookup(clientID)
	}

	return clientregistry.Find(d.Cfg.GetIDP().OIDC.Clients, clientID)
}

// FindOperatorClient returns the OIDC client with the given ID that an operator set up: a client of the file
// or a managed one. Both owners answer from memory. A dynamically registered client is never returned; paths
// that serve those resolve the client through ClientResolver.
func (d *Deps) FindOperatorClient(clientID string) (*config.OIDCClient, bool) {
	if client, ok := d.FindFileClient(clientID); ok {
		return client, true
	}

	managed := d.ManagedClientSource()
	if managed == nil {
		return nil, false
	}

	return managed.Live(clientID)
}

// FindServiceProvider returns the SAML service provider with an entity ID, compared the way a login compares
// it: one of the file of Cfg, or a managed one of its tenant. The file wins. Every reader of a service provider
// asks here, so that a page, a login and a logout agree on which entity ID names which service provider.
func (d *Deps) FindServiceProvider(entityID string) (*config.SAML2ServiceProvider, bool) {
	if d == nil || d.Cfg == nil {
		return nil, false
	}

	identity := d.Cfg.GetIDP()
	if sp, found := config.FindSAMLServiceProviderByEntityID(identity.SAML2.ServiceProviders, entityID); found {
		return sp, true
	}

	return d.ManagedServiceProviders.Find(identity.TenantName(), entityID)
}

// FormActionSources returns the extra CSP form-action sources of Cfg: computed once for bound dependencies and
// on every call for unbound ones. The sources of the managed clients are added on every call, because those
// clients change while the process runs; their owner computes them once per state of its store copy. Callers
// must not modify the result.
func (d *Deps) FormActionSources() []string {
	sources := d.fileFormActionSources()

	managed := d.ManagedClientSource()
	if managed == nil {
		return sources
	}

	return mergeSources(sources, managed.FormActionSources())
}

// fileFormActionSources returns the form-action sources the file-owned parts of Cfg ask for.
func (d *Deps) fileFormActionSources() []string {
	if d.fileViews != nil {
		return d.fileViews.FormActionSources()
	}

	return d.Cfg.GetIDP().NativeLoopbackFormActionSources()
}

// mergeSources returns the sources of both lists, each once, without modifying either list.
func mergeSources(base, added []string) []string {
	merged := base

	for _, source := range added {
		if slices.Contains(merged, source) {
			continue
		}

		if len(merged) == len(base) {
			merged = slices.Clone(base)
		}

		merged = append(merged, source)
	}

	return merged
}

// ManagedClientSource returns the owner of the managed OIDC clients of the tenant Cfg belongs to, or nil when
// the dependencies carry no managed clients or the tenant has them off.
func (d *Deps) ManagedClientSource() *managedclient.Source {
	if d.ManagedClients == nil || d.Cfg == nil {
		return nil
	}

	return d.ManagedClients.Source(d.Cfg.GetIDP().TenantName())
}

// Auth provides the exported Auth method.
func (d *Deps) Auth() core.AuthDeps {
	cfg := d.Cfg
	if d.CfgProvider != nil {
		cfg = d.CfgProvider.Current().File
	}

	hostServices := d.HostServices
	if !hostServices.Valid() {
		hostServices = coreauth.NewDefaultHostServices()
	}

	return core.AuthDeps{
		Cfg:                  cfg,
		Env:                  d.Env,
		Logger:               d.Logger,
		Redis:                d.Redis,
		AccountCache:         d.AccountCache,
		Channel:              d.Channel,
		Tolerate:             d.Tolerate,
		BruteForceEvents:     pluginruntime.BruteForceEventEmitter(d.PluginRunner),
		PluginBackendFactory: pluginruntime.NewBackendManagerFactory(d.PluginRunner),
		NativeRuntime:        pluginruntime.NewAuthnRequestRuntime(),
		HostServices:         hostServices,
		LDAPQueue:            d.LDAPQueue,
		LDAPAuthQueue:        d.LDAPAuthQueue,
		ManagedLists:         d.ManagedLists.Resolver(),
	}
}

// AuthPtr provides the exported AuthPtr method.
func (d *Deps) AuthPtr() *core.AuthDeps {
	auth := d.Auth()

	return &auth
}

// Deps aggregates top-level dependencies to be injected into handler modules.
// Keep it minimal initially to avoid large refactors while enabling future DI.
type Deps struct {
	Cfg          config.File
	CfgProvider  configfx.Provider
	Env          config.Environment
	Logger       *slog.Logger
	Redis        rediscli.Client
	WebAuthn     *webauthn.WebAuthn
	AccountCache *accountcache.Manager
	Channel      backend.Channel
	Svc          Services
	LangManager  language.Manager
	TokenFlusher core.TokenFlusher
	// AuthApplication is the shared authentication application boundary for backchannel and IdP transports.
	AuthApplication core.AuthApplicationService
	// MessageResolver resolves policy-selected status messages for IDP UI rendering.
	MessageResolver localization.MessageResolver
	// PolicyDecision is the admission-enforcing application authority for Policy transports.
	PolicyDecision decisionservice.PreparedService
	// PolicyTransport resolves trusted HTTP protection evidence for the Policy boundary.
	PolicyTransport policyhttp.TransportEvidence
	// PluginRunner is the explicit process-owned native hook and backend runtime.
	PluginRunner *pluginruntime.Runner
	// Tolerate is the explicit boot-lifetime brute-force tolerance owner.
	Tolerate tolerate.Tolerate
	// HostServices is the immutable host implementation bundle for authn requests.
	HostServices core.AuthnHostServices
	// LDAPQueue is the explicit process-owned LDAP lookup queue.
	LDAPQueue core.LDAPRequestQueue
	// LDAPAuthQueue is the explicit process-owned LDAP authentication queue.
	LDAPAuthQueue core.LDAPAuthRequestQueue
	// RouteArtifacts owns immutable listener, template, and public-file material prepared before startup commit.
	RouteArtifacts *core.RouteArtifacts
	// CallerRateLimiter is the per-client-IP HTTP rate limiter shared with the global middleware; nil when disabled.
	CallerRateLimiter mdauth.CallerRateLimiter
	// SupportHistory is the process-owned historical diagnosis service; nil when no history source is configured.
	SupportHistory *supporthistory.Service
	// SupportOperations is the process-owned operational diagnostics service; nil when it is not enabled.
	SupportOperations *supportops.Service
	// SupportSegments keeps support answers above a transport bound; shared with the MCP endpoint.
	SupportSegments *supportapi.SegmentStore
	// ConfigControl is the process-owned reload manager behind the configuration routes; nil when not wired.
	ConfigControl *reloadfx.Manager
	// ManagedStore is the process-owned copy of the managed resource store; it reports no state when managed
	// resources are off.
	ManagedStore *managedstorefx.Service
	// ManagedClients is the process-owned service of the managed OIDC clients; nil where no caller can hold a
	// token or a session of such a client.
	ManagedClients *managedclient.Service
	// ManagedServiceProviders is the process-owned service of the managed SAML service providers; nil where no
	// login or logout of such a service provider is served.
	ManagedServiceProviders *managedsp.Service
	// ManagedLists is the process-owned service of the managed lists; nil where no consumer reads a list and
	// the management API does not serve them.
	ManagedLists *managedlist.Service
	// ManagedListStatus reports the references of the active configuration to lists that do not exist; nil
	// where managed lists are off.
	ManagedListStatus managedlist.StatusSource
	// SecretSourceStatus reports where the secret values of the active configuration come from; nil without
	// a generation store.
	SecretSourceStatus config.SecretSourceStatusSource

	// ClientResolver resolves the OIDC clients of Cfg from every owner. The composition root sets it, so all
	// identity providers over these dependencies share one; nil makes each provider build its own.
	ClientResolver clientregistry.ClientResolver

	// fileViews holds the views derived from the file clients of Cfg; BindFileViews sets it.
	fileViews *clientregistry.FileViews
}
