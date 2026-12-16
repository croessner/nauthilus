package rediscli

import (
	"log/slog"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/stretchr/testify/assert"
)

// TestSentinelReadsUseMaster guards issue #518: a Sentinel setup must read from the current master.
// A single replica-only failover client spans several replicas, so scripts loaded through it reach
// only one of them and EVALSHA fails with NOSCRIPT on the others. Static replica addresses next to
// Sentinel are ignored as well, because they can point to a stale topology after a failover.
func TestSentinelReadsUseMaster(t *testing.T) {
	tests := []struct {
		name      string
		addresses []string
		replica   config.Replica
	}{
		{name: "one sentinel", addresses: []string{"127.0.0.1:26379"}},
		{name: "three sentinels", addresses: []string{"127.0.0.1:26379", "127.0.0.1:26380", "127.0.0.1:26381"}},
		{
			name:      "sentinels with static replicas",
			addresses: []string{"127.0.0.1:26379", "127.0.0.1:26380"},
			replica:   config.Replica{Address: "127.0.0.1:6380", Addresses: []string{"127.0.0.1:6381"}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.FileSettings{
				Server: &config.ServerSection{
					Redis: config.Redis{
						Replica: test.replica,
						Sentinels: config.Sentinels{
							Master:    "mymaster",
							Addresses: test.addresses,
						},
					},
				},
			}

			clt := &redisClient{cfg: cfg, logger: slog.New(slog.DiscardHandler)}

			clt.newRedisClient(&cfg.Server.Redis)
			clt.newRedisReplicaClient(&cfg.Server.Redis)

			t.Cleanup(func() { closeRedisClientHandles(clt) })

			assert.Same(t, clt.GetWriteHandle(), clt.GetReadHandle(), "Sentinel reads must use the master handle")
			assert.Empty(t, clt.GetReadHandles(), "Sentinel setups must not create replica read handles")
		})
	}
}

// closeRedisClientHandles closes the write handle and every read handle that a test client built.
func closeRedisClientHandles(clt *redisClient) {
	_ = clt.GetWriteHandle().Close()

	for _, handle := range clt.GetReadHandles() {
		_ = handle.Close()
	}
}
