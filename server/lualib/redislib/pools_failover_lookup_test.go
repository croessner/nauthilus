package redislib

import (
	"context"
	"testing"

	lua "github.com/croessner/gopher-lua-jit"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

// TestFailoverPoolsAreFoundByName checks that Sentinel pools are found by name in both read modes:
// get_redis_connection must return a registered sentinel_replica pool, and a second registration
// under the same name must be rejected whatever mode it asks for.
func TestFailoverPoolsAreFoundByName(t *testing.T) {
	cfg := &config.FileSettings{Server: &config.ServerSection{}}

	tests := []struct {
		name       string
		mode       string
		secondMode string
	}{
		{name: "lookup_sentinel", mode: redisLuaPoolModeSentinel, secondMode: redisLuaPoolModeSentinelRO},
		{name: "lookup_sentinel_replica", mode: redisLuaPoolModeSentinelRO, secondMode: redisLuaPoolModeSentinel},
	}

	for _, test := range tests {
		t.Run(test.mode, func(t *testing.T) {
			L := lua.NewState()
			defer L.Close()

			L.PreloadModule(definitions.LuaModRedis, LoaderModRedis(context.Background(), cfg, nil))
			t.Cleanup(func() { removeFailoverPool(test.name) })

			L.SetGlobal("pool_name", lua.LString(test.name))
			L.SetGlobal("pool_mode", lua.LString(test.mode))
			L.SetGlobal("second_mode", lua.LString(test.secondMode))

			if err := L.DoString(`
				local nauthilus_redis = require("nauthilus_redis")
				register_result, register_err = nauthilus_redis.register_redis_pool(pool_name, pool_mode, {})
				conn, conn_err = nauthilus_redis.get_redis_connection(pool_name)
				_, duplicate_err = nauthilus_redis.register_redis_pool(pool_name, second_mode, {})
			`); err != nil {
				t.Fatalf("Lua pool calls failed: %v", err)
			}

			if got := L.GetGlobal("register_err"); got != lua.LNil {
				t.Fatalf("register_redis_pool() error = %v", got)
			}

			if got := L.GetGlobal("conn_err"); got != lua.LNil {
				t.Fatalf("get_redis_connection() error = %v", got)
			}

			if _, ok := L.GetGlobal("conn").(*lua.LUserData); !ok {
				t.Fatalf("get_redis_connection() returned %v, want a connection", L.GetGlobal("conn"))
			}

			if got := L.GetGlobal("duplicate_err"); got == lua.LNil {
				t.Fatalf("second register_redis_pool(%q) with mode %q was accepted", test.name, test.secondMode)
			}
		})
	}
}

// removeFailoverPool closes and forgets the failover pools registered under name in both read modes.
func removeFailoverPool(name string) {
	for _, readOnly := range []bool{false, true} {
		key := failoverPool{name: name, readOnly: readOnly}

		if client, okay := redisFailoverPools[key]; okay {
			_ = client.Close()

			delete(redisFailoverPools, key)
		}
	}
}
