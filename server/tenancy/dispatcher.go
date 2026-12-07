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

package tenancy

import (
	"net/http"

	"github.com/croessner/nauthilus/v4/server/config"
)

// HostDispatcher routes requests of an IdP listener to the engine of the tenant that owns the Host header. Only the
// Host header is used: X-Forwarded-Host is never trusted for tenant selection, so reverse proxies must preserve Host.
type HostDispatcher struct {
	tenants  *config.TenantSet
	fallback http.Handler
	engines  map[string]http.Handler
}

// NewHostDispatcher returns a dispatcher over the per-tenant engines. fallback serves hosts that no tenant owns
// unless the tenant set requires strict hosts.
func NewHostDispatcher(tenants *config.TenantSet, fallback http.Handler, engines map[string]http.Handler) *HostDispatcher {
	return &HostDispatcher{tenants: tenants, fallback: fallback, engines: engines}
}

// ServeHTTP selects the tenant engine by Host or rejects the request with 421 Misdirected Request.
func (d *HostDispatcher) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if handler := d.handlerFor(request.Host); handler != nil {
		handler.ServeHTTP(writer, request)

		return
	}

	http.Error(writer, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
}

// handlerFor returns the engine for host, the fallback for unowned hosts, or nil when the request is misdirected.
func (d *HostDispatcher) handlerFor(host string) http.Handler {
	if tenant, ok := d.tenants.ForHost(host); ok {
		return d.engines[tenant.Name()]
	}

	if d.tenants.StrictHosts() {
		return nil
	}

	return d.fallback
}
