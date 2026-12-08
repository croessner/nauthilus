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

package authority

import (
	"context"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"

	"google.golang.org/grpc/metadata"
)

// tenantContextKey keys the tenant an edge resolved for one authority call.
type tenantContextKey struct{}

// WithTenant returns a context whose authority calls carry tenant.
func WithTenant(ctx context.Context, tenant string) context.Context {
	return context.WithValue(ctx, tenantContextKey{}, tenant)
}

// appendTenantMetadata forwards a named tenant of ctx to the authority. The default tenant is never sent, so
// single-tenant edges keep the metadata that older authorities expect.
func appendTenantMetadata(ctx context.Context, md metadata.MD) {
	tenant, _ := ctx.Value(tenantContextKey{}).(string)
	if config.EffectiveTenantName(tenant) == config.DefaultTenantName {
		return
	}

	md.Set(definitions.GRPCMetadataTenant, tenant)
}
