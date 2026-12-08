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

package config

import (
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

// listenersConfig configures a public IdP listener and an internal auth listener bound to the acme tenant.
const listenersConfig = `runtime:
  servers:
    http:
      listeners:
        public:
          address: 0.0.0.0:9443
          roles: [idp, health]
        internal:
          address: 127.0.0.1:9080
          roles: [auth, metrics, health, pprof]
          default_tenant: acme
`

func TestImplicitHTTPListenerKeepsLegacyBehavior(t *testing.T) {
	cfg := loadFileSettingsFromContent(t, tenancyBaseConfig(t))

	listeners := cfg.GetServer().GetHTTPListeners()
	if len(listeners) != 1 {
		t.Fatalf("listener count = %d, want 1", len(listeners))
	}

	listener := listeners[0]
	assertEqual(t, "name", listener.Name(), DefaultHTTPListenerName)
	assertEqual(t, "address", listener.Address(), definitions.HTTPAddress)
	assertEqual(t, "roles", strings.Join(listener.Roles(), ","), "idp,auth,metrics,health,pprof")
	assertEqual(t, "default tenant", listener.DefaultTenant(), DefaultTenantName)
	assertEqual(t, "server address", cfg.GetServer().GetListenAddress(), definitions.HTTPAddress)
}

func TestExplicitHTTPListeners(t *testing.T) {
	cfg := loadFileSettingsFromContent(t, tenancyBaseConfig(t)+acmeTenantConfig+listenersConfig)

	listeners := cfg.GetServer().GetHTTPListeners()
	if len(listeners) != 2 {
		t.Fatalf("listener count = %d, want 2", len(listeners))
	}

	internal, public := listeners[0], listeners[1]
	assertEqual(t, "first listener", internal.Name(), "internal")
	assertEqual(t, "internal roles", strings.Join(internal.Roles(), ","), "auth,metrics,health,pprof")
	assertEqual(t, "internal default tenant", internal.DefaultTenant(), "acme")
	assertEqual(t, "public roles", strings.Join(public.Roles(), ","), "idp,health")
	assertEqual(t, "public address", public.Address(), "0.0.0.0:9443")
	assertEqual(t, "legacy address stays unset", cfg.GetServer().GetListenAddress(), "")
}

func TestHTTPListenerValidationErrors(t *testing.T) {
	tests := []struct {
		name      string
		listeners string
		want      string
	}{
		{
			name:      "top-level address",
			listeners: "runtime:\n  servers:\n    http:\n      address: 127.0.0.1:9080\n      listeners:\n        a: {address: 127.0.0.1:9081, roles: [auth]}\n",
			want:      "must not be set when listeners are configured",
		},
		{
			name:      "top-level TLS field",
			listeners: "runtime:\n  servers:\n    http:\n      tls:\n        min_tls_version: TLS1.3\n      listeners:\n        a: {address: 127.0.0.1:9081, roles: [auth]}\n",
			want:      "must not be set when listeners are configured; configure tls per listener",
		},
		{
			name:      "missing roles",
			listeners: "runtime:\n  servers:\n    http:\n      listeners:\n        a: {address: 127.0.0.1:9081}\n",
			want:      "at least one role is required",
		},
		{
			name:      "unknown role",
			listeners: "runtime:\n  servers:\n    http:\n      listeners:\n        a: {address: 127.0.0.1:9081, roles: [admin]}\n",
			want:      "unknown role",
		},
		{
			name: "two pprof listeners",
			listeners: "runtime:\n  servers:\n    http:\n      listeners:\n        a: {address: 127.0.0.1:9081, roles: [pprof]}\n" +
				"        b: {address: 127.0.0.1:9082, roles: [pprof]}\n",
			want: "at most one listener may carry the pprof role",
		},
		{
			name: "wildcard collision",
			listeners: "runtime:\n  servers:\n    http:\n      listeners:\n        a: {address: 0.0.0.0:9081, roles: [auth]}\n" +
				"        b: {address: 127.0.0.1:9081, roles: [health]}\n",
			want: "collides with",
		},
		{
			name:      "unknown default tenant",
			listeners: "runtime:\n  servers:\n    http:\n      listeners:\n        a: {address: 127.0.0.1:9081, roles: [auth], default_tenant: nobody}\n",
			want:      "references unknown tenant",
		},
		{
			name:      "unknown pinned tenant",
			listeners: "runtime:\n  servers:\n    http:\n      listeners:\n        a: {address: 127.0.0.1:9081, roles: [auth], tenant: nobody}\n",
			want:      "references unknown tenant",
		},
		{
			name:      "pinned tenant with default tenant",
			listeners: "runtime:\n  servers:\n    http:\n      listeners:\n        a: {address: 127.0.0.1:9081, roles: [auth], tenant: default, default_tenant: default}\n",
			want:      "must not be combined with tenant",
		},
		{
			name:      "unknown gRPC authority tenant",
			listeners: "runtime:\n  servers:\n    grpc:\n      authority:\n        tenant: nobody\n",
			want:      "references unknown tenant",
		},
		{
			name:      "tls without certificate",
			listeners: "runtime:\n  servers:\n    http:\n      listeners:\n        a: {address: 127.0.0.1:9081, roles: [auth], tls: {enabled: true}}\n",
			want:      "cert and key are required",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := handleFileFromContent(t, tenancyBaseConfig(t)+test.listeners)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("HandleFile() error = %v, want it to contain %q", err, test.want)
			}
		})
	}
}

func TestPinnedTenants(t *testing.T) {
	cfg := loadFileSettingsFromContent(t, tenancyBaseConfig(t)+acmeTenantConfig+`runtime:
  servers:
    http:
      listeners:
        pinned:
          address: 127.0.0.1:9080
          roles: [auth]
          tenant: acme
        open:
          address: 127.0.0.1:9081
          roles: [auth]
          default_tenant: acme
    grpc:
      authority:
        tenant: acme
`)

	listeners := cfg.GetServer().GetHTTPListeners()
	if len(listeners) != 2 {
		t.Fatalf("listener count = %d, want 2", len(listeners))
	}

	open, pinned := listeners[0], listeners[1]
	assertEqual(t, "pinned listener tenant", pinned.PinnedTenant(), "acme")
	assertEqual(t, "open listener tenant", open.PinnedTenant(), "")
	assertEqual(t, "open listener default tenant", open.DefaultTenant(), "acme")
	assertEqual(t, "gRPC authority tenant", GRPCAuthorityPinnedTenantOf(cfg), "acme")

	acme, _ := ResolveTenant(cfg, "acme")
	assertEqual(t, "gRPC authority tenant of a tenant view", GRPCAuthorityPinnedTenantOf(acme.View(cfg)), "acme")
}

func TestPinnedTenantsAreOptional(t *testing.T) {
	cfg := loadFileSettingsFromContent(t, tenancyBaseConfig(t))

	assertEqual(t, "implicit listener tenant", cfg.GetServer().GetHTTPListeners()[0].PinnedTenant(), "")
	assertEqual(t, "gRPC authority tenant", GRPCAuthorityPinnedTenantOf(cfg), "")
	assertEqual(t, "nil configuration", GRPCAuthorityPinnedTenantOf(nil), "")
}
