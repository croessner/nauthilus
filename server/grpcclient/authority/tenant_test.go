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
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"

	"google.golang.org/grpc/metadata"
)

func TestAppendTenantMetadataForwardsOnlyNamedTenants(t *testing.T) {
	tests := []struct {
		ctx  context.Context
		name string
		want []string
	}{
		{name: "no tenant", ctx: context.Background(), want: nil},
		{name: "default tenant", ctx: WithTenant(context.Background(), config.DefaultTenantName), want: nil},
		{name: "named tenant", ctx: WithTenant(context.Background(), "acme"), want: []string{"acme"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			md := metadata.MD{}
			appendTenantMetadata(test.ctx, md)

			got := md.Get(definitions.GRPCMetadataTenant)
			if len(got) != len(test.want) || (len(got) == 1 && got[0] != test.want[0]) {
				t.Fatalf("tenant metadata = %v, want %v", got, test.want)
			}
		})
	}
}
