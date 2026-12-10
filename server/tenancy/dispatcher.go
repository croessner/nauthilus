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
	tenants     *config.TenantSet
	fallback    http.Handler
	misdirected http.Handler
	engines     map[string]http.Handler
}

// NewHostDispatcher returns a dispatcher over the per-tenant engines, which is empty when strict hosts apply without
// named tenants. fallback serves the default tenant on hosts that no named tenant owns. With strict hosts,
// misdirected serves the hosts that neither a named tenant nor the default tenant claims; it carries no IdP routes,
// and a nil misdirected answers every such request with 421.
func NewHostDispatcher(tenants *config.TenantSet, fallback http.Handler, misdirected http.Handler, engines map[string]http.Handler) *HostDispatcher {
	return &HostDispatcher{tenants: tenants, fallback: fallback, misdirected: misdirected, engines: engines}
}

// ServeHTTP selects the engine by Host or rejects the request with 421 Misdirected Request.
func (d *HostDispatcher) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if handler := d.handlerFor(request.Host); handler != nil {
		handler.ServeHTTP(writer, request)

		return
	}

	http.Error(writer, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
}

// handlerFor returns the engine of the tenant that owns host, the default-tenant fallback for hosts it serves, or the
// misdirected handler, which is nil when the listener serves nothing host-independent.
func (d *HostDispatcher) handlerFor(host string) http.Handler {
	if tenant, ok := d.tenants.ForHost(host); ok {
		return d.engines[tenant.Name()]
	}

	if d.tenants.ServesDefaultTenant(host) {
		return d.fallback
	}

	return d.misdirected
}
