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

package backend

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/redis/go-redis/v9"
)

// TestWebAuthnUserCacheKeySeparatesTenants keeps the historic key for the default tenant and qualifies it for a
// named tenant, whose backend may resolve a different user with the same unique ID.
func TestWebAuthnUserCacheKeySeparatesTenants(t *testing.T) {
	cfg := &config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "nt:"}}}

	for _, tenant := range []string{"", config.DefaultTenantName} {
		if got := WebAuthnUserCacheKey(cfg, tenant, "alice"); got != "nt:webauthn:user:alice" {
			t.Fatalf("default tenant key = %q, want the historic key", got)
		}
	}

	if got := WebAuthnUserCacheKey(cfg, "acme", "alice"); got != "nt:webauthn:user:acme\x1falice" {
		t.Fatalf("tenant acme key = %q", got)
	}
}

// TestWebAuthnUserCacheDoesNotCrossTenants is the reproducer for colliding unique IDs: a user cached by one tenant
// must not be served to another tenant.
func TestWebAuthnUserCacheDoesNotCrossTenants(t *testing.T) {
	cfg := &config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "nt:"}}}
	config.SetTestFile(cfg)

	storage := miniredis.RunT(t)
	client := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: storage.Addr()}))
	ctx := context.Background()
	user := &User{ID: "alice", Name: "alice", DisplayName: "Alice of acme"}

	if err := SaveWebAuthnToRedis(ctx, log.GetLogger(), cfg, client, "acme", user, time.Minute); err != nil {
		t.Fatalf("SaveWebAuthnToRedis() error = %v", err)
	}

	if cached, err := GetWebAuthnFromRedis(ctx, cfg, log.GetLogger(), client, "other", "alice"); err == nil && cached != nil {
		t.Fatalf("tenant other received the WebAuthn user of tenant acme: %+v", cached)
	}

	if cached, err := GetWebAuthnFromRedis(ctx, cfg, log.GetLogger(), client, "acme", "alice"); err != nil || cached == nil {
		t.Fatalf("tenant acme lost its own WebAuthn user: %v", err)
	}

	if err := DeleteWebAuthnFromRedis(ctx, log.GetLogger(), cfg, client, "acme", "alice"); err != nil || len(storage.Keys()) != 0 {
		t.Fatalf("DeleteWebAuthnFromRedis() error = %v, keys left %q", err, storage.Keys())
	}
}

// TestGetCacheNamesFollowsTheGivenBackendOrder keeps the plugin cache namespaces of backends outside the tenant's
// backend order out of its cache lookups.
func TestGetCacheNamesFollowsTheGivenBackendOrder(t *testing.T) {
	plugin := &config.Backend{}
	if err := plugin.Set("plugin(directory.primary)"); err != nil {
		t.Fatalf("backend.Set() error = %v", err)
	}

	cfg := &config.FileSettings{Server: &config.ServerSection{Backends: []*config.Backend{plugin}}}

	if names := GetCacheNames(cfg, nil, "imap", definitions.CachePlugin, cfg.GetServer().GetBackends()); len(names) != 1 || names.GetStringSlice()[0] != PluginPasswordCacheName(plugin.GetName()) {
		t.Fatalf("global order cache names = %v, want the plugin namespace", names.GetStringSlice())
	}

	if names := GetCacheNames(cfg, nil, "imap", definitions.CachePlugin, nil); names.GetStringSlice()[0] != "__default__" {
		t.Fatalf("tenant order without the plugin = %v, want only the default name", names.GetStringSlice())
	}
}
