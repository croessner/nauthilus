// Copyright (C) 2026 Christian Roessner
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
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/redis/go-redis/v9"
)

// TestSaveUserDataToRedisDropsFieldsOfThePreviousEntry is the reproducer for values that survived an overwrite: a
// field the new backend result does not carry must not come back from the cache.
func TestSaveUserDataToRedisDropsFieldsOfThePreviousEntry(t *testing.T) {
	cfg := &config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{Prefix: "nt:"}}}
	config.SetTestFile(cfg)
	log.SetupLogging(definitions.LogLevelNone, false, false, false, "test")

	storage := miniredis.RunT(t)
	client := rediscli.NewTestClient(redis.NewClient(&redis.Options{Addr: storage.Addr()}))
	ctx := context.Background()
	key := "nt:ucp:__default__:alice"
	previous := &bktype.PositivePasswordCache{
		AccountField:      "mail",
		UniqueUserIDField: "entryUUID",
		Groups:            []string{"admins"},
		Attributes:        bktype.AttributeMapping{"mail": {"alice@example.test"}},
		Backend:           definitions.BackendLDAP,
	}
	current := &bktype.PositivePasswordCache{
		AccountField: "mail",
		Attributes:   bktype.AttributeMapping{"mail": {"alice@example.test"}},
		Backend:      definitions.BackendLDAP,
	}

	SaveUserDataToRedis(ctx, cfg, log.GetLogger(), client, "guid", key, time.Minute, previous)
	SaveUserDataToRedis(ctx, cfg, log.GetLogger(), client, "guid", key, time.Minute, current)

	loaded := &bktype.PositivePasswordCache{}
	if _, err := LoadCacheFromRedis(ctx, cfg, log.GetLogger(), client, key, loaded); err != nil {
		t.Fatalf("load cache: %v", err)
	}

	if loaded.UniqueUserIDField != "" || len(loaded.Groups) != 0 {
		t.Fatalf("stale fields returned: unique user ID field %q, groups %q", loaded.UniqueUserIDField, loaded.Groups)
	}

	if loaded.AccountField != "mail" || storage.TTL(key) != time.Minute {
		t.Fatalf("account field %q, ttl %v, want the new entry with its lifetime", loaded.AccountField, storage.TTL(key))
	}
}
