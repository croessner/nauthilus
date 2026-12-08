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

package grpcauthority

import (
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestResolveGRPCTenant(t *testing.T) {
	cfg := (&config.FileSettings{Server: &config.ServerSection{}}).
		WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{"acme": {"login.acme.test"}}))

	tests := []struct {
		name     string
		md       metadata.MD
		want     string
		wantCode codes.Code
	}{
		{name: "absent metadata", md: nil, want: config.DefaultTenantName, wantCode: codes.OK},
		{name: "named tenant", md: metadata.Pairs(definitions.GRPCMetadataTenant, "acme"), want: "acme", wantCode: codes.OK},
		{name: "unknown tenant", md: metadata.Pairs(definitions.GRPCMetadataTenant, "ghost"), wantCode: codes.InvalidArgument},
		{
			name:     "ambiguous tenant",
			md:       metadata.Pairs(definitions.GRPCMetadataTenant, "acme", definitions.GRPCMetadataTenant, "default"),
			wantCode: codes.InvalidArgument,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveGRPCTenant(t.Context(), cfg, test.md)
			if status.Code(err) != test.wantCode || got != test.want {
				t.Fatalf("resolveGRPCTenant() = %q, %v, want %q, %s", got, err, test.want, test.wantCode)
			}
		})
	}
}

func TestResolveGRPCTenantPinnedAuthority(t *testing.T) {
	settings := &config.FileSettings{Server: &config.ServerSection{}, Runtime: &config.RuntimeSection{}}
	settings.Runtime.Servers.GRPC.Authority.Tenant = "acme"

	cfg := settings.WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{
		"acme":  {"login.acme.test"},
		"other": {"login.other.test"},
	}))

	tests := []struct {
		name string
		md   metadata.MD
	}{
		{name: "absent metadata", md: nil},
		{name: "same tenant", md: metadata.Pairs(definitions.GRPCMetadataTenant, "acme")},
		{name: "another tenant", md: metadata.Pairs(definitions.GRPCMetadataTenant, "other")},
		{name: "unknown tenant", md: metadata.Pairs(definitions.GRPCMetadataTenant, "ghost")},
		{
			name: "ambiguous tenant",
			md:   metadata.Pairs(definitions.GRPCMetadataTenant, "other", definitions.GRPCMetadataTenant, "default"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveGRPCTenant(t.Context(), cfg, test.md)
			if err != nil || got != "acme" {
				t.Fatalf("resolveGRPCTenant() = %q, %v, want the pinned tenant acme", got, err)
			}
		})
	}
}

func TestResolveGRPCTenantPinnedToUnknownTenantFailsClosed(t *testing.T) {
	cfg := &config.FileSettings{Server: &config.ServerSection{}, Runtime: &config.RuntimeSection{}}
	cfg.Runtime.Servers.GRPC.Authority.Tenant = "ghost"

	got, err := resolveGRPCTenant(t.Context(), cfg, metadata.Pairs(definitions.GRPCMetadataTenant, "default"))
	if status.Code(err) != codes.FailedPrecondition || got != "" {
		t.Fatalf("resolveGRPCTenant() = %q, %v, want FailedPrecondition", got, err)
	}
}

func TestCloneIncomingMetadataDropsTenant(t *testing.T) {
	cloned := cloneIncomingMetadata(metadata.Pairs(definitions.GRPCMetadataTenant, "acme", "x-request-id", "1"))

	if _, present := cloned[definitions.GRPCMetadataTenant]; present || len(cloned["x-request-id"]) != 1 {
		t.Fatalf("cloned metadata = %v, want the tenant key removed and other keys kept", cloned)
	}
}
