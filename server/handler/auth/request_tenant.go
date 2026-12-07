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

package auth

import (
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"github.com/gin-gonic/gin"
)

// resolveHTTPAuthTenant selects the tenant of one HTTP auth request: the configured tenant header, else the
// listener default, else the default tenant. A Host-bound engine owns its tenant, so a header naming another tenant
// is rejected, and an unknown tenant is rejected so a typo never falls back to another tenant's backends.
func resolveHTTPAuthTenant(ctx *gin.Context, cfg config.File) (string, bool) {
	scope, _ := tenancy.ScopeFrom(ctx.Request.Context())
	requested := decodedHTTPAuthHeader(ctx, cfg.GetServer().GetDefaultHTTPRequestHeader().GetTenant())
	name := scope.DefaultTenant

	switch {
	case scope.HostBound:
		if requested != "" && requested != scope.Tenant {
			return "", false
		}

		name = scope.Tenant
	case requested != "":
		name = requested
	}

	tenant, ok := config.ResolveTenant(cfg, name)
	if !ok {
		return "", false
	}

	return tenant.Name(), true
}
