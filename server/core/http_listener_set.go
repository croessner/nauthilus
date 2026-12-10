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

package core

import (
	"fmt"
	"net"
	"net/http"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"github.com/gin-gonic/gin"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// RouteSetups groups the route-group callbacks of the HTTP stack. The composer calls only the callbacks whose
// listener role an engine serves.
type RouteSetups struct {
	Health      func(*gin.Engine)
	Metrics     func(*gin.Engine)
	Backchannel func(*gin.Engine)
	// IDPForTenant returns the IdP route setup of one tenant, or nil when the tenant serves no IdP routes.
	IDPForTenant func(tenant string) func(*gin.Engine)
}

// idpFor returns the IdP setup of tenant for a listener with the idp role, or nil.
func (r RouteSetups) idpFor(listener *config.HTTPListener, tenant string) func(*gin.Engine) {
	if r.IDPForTenant == nil || !listener.HasRole(config.HTTPListenerRoleIDP) {
		return nil
	}

	return r.IDPForTenant(tenant)
}

// BoundListener is one listener whose sockets are bound and whose server is ready to serve.
type BoundListener struct {
	listener *config.HTTPListener
	server   *http.Server
	stream   net.Listener
	packet   net.PacketConn
	h3       *http3.Server
}

// Listener returns the effective listener configuration.
func (b *BoundListener) Listener() *config.HTTPListener {
	return b.listener
}

// Addr returns the bound stream address, useful when the configured port is 0.
func (b *BoundListener) Addr() net.Addr {
	return b.stream.Addr()
}

// close releases the sockets of a listener that never started serving.
func (b *BoundListener) close() {
	if b.stream != nil {
		_ = b.stream.Close()
	}

	if b.packet != nil {
		_ = b.packet.Close()
	}
}

// bindListeners builds the handler and server of every effective listener and binds their sockets. On any error
// the sockets bound so far are released.
func (a *DefaultHTTPApp) bindListeners(routes RouteSetups) ([]*BoundListener, error) {
	listeners := a.cfg.GetServer().GetHTTPListeners()
	bound := make([]*BoundListener, 0, len(listeners))

	for _, listener := range listeners {
		item, err := a.bindListener(listener, routes)
		if err != nil {
			for _, previous := range bound {
				previous.close()
			}

			return nil, err
		}

		bound = append(bound, item)

		_ = level.Info(a.logger).Log(
			definitions.LogKeyMsg, "HTTP listener bound",
			definitions.LogKeyListener, listener.Name(),
			"address", item.Addr().String(),
			"roles", listener.Roles(),
			"tls", listener.TLS().IsEnabled(),
		)
	}

	return bound, nil
}

// bindListener prepares one listener: handler, server, TLS, stream socket and the optional HTTP/3 UDP socket.
func (a *DefaultHTTPApp) bindListener(listener *config.HTTPListener, routes RouteSetups) (*BoundListener, error) {
	server := a.HTTPServerFactory.New(a.listenerHandler(listener, routes), listener.Address())

	tlsConfig, err := a.TLSConfigurator.Build(listener)
	if err != nil {
		return nil, fmt.Errorf("HTTP listener %s TLS: %w", listener.Name(), err)
	}

	server.TLSConfig = tlsConfig

	bound := &BoundListener{listener: listener, server: server}

	if bound.stream, err = a.ProxyProvider.Listen(listener); err != nil {
		return nil, err
	}

	if !a.cfg.GetServer().IsHTTP3Enabled() || tlsConfig == nil {
		return bound, nil
	}

	if bound.packet, err = net.ListenPacket("udp", listener.Address()); err != nil {
		bound.close()

		return nil, fmt.Errorf("bind HTTP/3 listener %s on %s: %w", listener.Name(), listener.Address(), err)
	}

	bound.h3 = &http3.Server{Addr: listener.Address(), Handler: server.Handler, TLSConfig: tlsConfig, QUICConfig: &quic.Config{}}

	return bound, nil
}

// listenerHandler returns the request handler of one listener. A pinned listener gets one engine of its tenant,
// whatever the Host. IdP listeners of a deployment with named tenants or strict hosts get a Host dispatcher over one
// engine per tenant, plus an engine without IdP routes for unclaimed hosts under strict hosts; every other listener
// gets a single engine.
func (a *DefaultHTTPApp) listenerHandler(listener *config.HTTPListener, routes RouteSetups) http.Handler {
	if pinned := listener.PinnedTenant(); pinned != "" {
		return a.buildEngine(listener, tenancy.Scope{Tenant: pinned, Pinned: true}, routes)
	}

	tenants := config.TenantsOf(a.cfg)
	fallback := a.buildEngine(listener, tenancy.Scope{Tenant: config.DefaultTenantName}, routes)

	if !listener.HasRole(config.HTTPListenerRoleIDP) || !tenants.DispatchesHosts() {
		return fallback
	}

	if tenants.LeavesIDPWithoutHost() {
		_ = level.Warn(a.logger).Log(
			definitions.LogKeyMsg, "tenancy.strict_hosts leaves the IdP routes of this listener on no host: "+
				"the default tenant has no issuer, SAML entity ID or WebAuthn origin host and no tenant is configured",
			definitions.LogKeyListener, listener.Name(),
		)
	}

	engines := make(map[string]http.Handler, tenants.Len())
	for _, name := range tenants.Names() {
		engines[name] = a.buildEngine(listener, tenancy.Scope{Tenant: name, HostBound: true}, routes)
	}

	return tenancy.NewHostDispatcher(tenants, fallback, a.misdirectedEngine(listener, tenants, routes), engines)
}

// misdirectedEngine returns the engine for hosts that no tenant claims under strict hosts: the default-tenant engine
// of the listener without its IdP routes, so health, metrics and authentication routes stay reachable under any Host.
// It returns nil without strict hosts or when the listener serves nothing besides the IdP.
func (a *DefaultHTTPApp) misdirectedEngine(listener *config.HTTPListener, tenants *config.TenantSet, routes RouteSetups) http.Handler {
	restricted := listener.WithoutRole(config.HTTPListenerRoleIDP)
	if !tenants.StrictHosts() || len(restricted.Roles()) == 0 {
		return nil
	}

	return a.buildEngine(restricted, tenancy.Scope{Tenant: config.DefaultTenantName, Misdirected: true}, routes)
}

// buildEngine composes one gin engine for a listener with the route groups of the listener roles. binding carries
// the engine tenant and how it is bound; the listener name and default tenant are taken from the listener.
func (a *DefaultHTTPApp) buildEngine(listener *config.HTTPListener, binding tenancy.Scope, routes RouteSetups) *gin.Engine {
	composer := a.RouterComposer.ForListener(listener)
	router := composer.ComposeEngine()

	binding.Listener = listener.Name()
	binding.DefaultTenant = listener.DefaultTenant()

	router.Use(tenancy.Middleware(binding))

	composer.ApplyEarlyMiddlewares(router)
	composer.ApplyCoreMiddlewares(router)
	composer.RegisterRoutes(router, routes.Health, routes.Metrics, routes.idpFor(listener, binding.TenantName()), routes.Backchannel)

	return router
}
