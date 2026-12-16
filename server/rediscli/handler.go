// Copyright (C) 2024 Christian Rößner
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

package rediscli

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"math/rand"
	"sync"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/secret"

	"github.com/redis/go-redis/v9"
)

var (
	// RedisClients provides an interface to interact with Redis, supporting methods for initialization and handle management.
	client   Client
	clientMu sync.Mutex
)

// GetClient returns the client installed by dependency injection or a test seam.
// It never constructs a client from ambient configuration.
func GetClient() Client {
	clientMu.Lock()
	defer clientMu.Unlock()

	return client
}

// Client defines an interface for interacting with a Redis client with methods for initialization and handle retrieval.
type Client interface {
	// GetWriteHandle retrieves the Redis client's write handle for operations requiring write access.
	GetWriteHandle() redis.UniversalClient

	// GetReadHandle retrieves a Redis client's read handle, supporting multiple read handles for load balancing.
	GetReadHandle() redis.UniversalClient

	// GetReadHandles returns all distinct read handles. This is used to upload Lua scripts
	// to every node (including replicas) so that EvalSha works on read handles as well.
	GetReadHandles() []redis.UniversalClient

	// GetWritePipeline returns a Redis pipeline for batching write operations.
	GetWritePipeline() redis.Pipeliner

	// GetReadPipeline returns a Redis pipeline for batching read operations.
	GetReadPipeline() redis.Pipeliner

	// Close releases all resources associated with the client, including write and read handles, and closes any open connections.
	Close()

	// GetSecurityManager returns the security manager for Redis.
	GetSecurityManager() *SecurityManager
}

// redisClient represents a Redis client with separate handles for write and read operations.
// It implements methods to initialize and retrieve these handles.
type redisClient struct {
	cfg       config.File
	logger    *slog.Logger
	tlsConfig *tls.Config

	// writeHandle represents the primary Redis client used for write operations within the redisClient structure.
	writeHandle redis.UniversalClient

	// readHandle is a map that associates Redis server addresses with their corresponding read-only Redis client instances.
	readHandle map[string]redis.UniversalClient

	// securityManager handles encryption and decryption of sensitive data.
	securityManager *SecurityManager
}

var _ Client = (*redisClient)(nil)

// NewClientWithDeps creates and returns a new instance of a Redis client that implements the Client interface
// using injected dependencies.
//
// This is the DI-owned construction path. It must not call
// `config.GetFile()` or use `log.Logger` internally.
func NewClientWithDeps(cfg config.File, logger *slog.Logger) (Client, error) {
	if cfg == nil {
		return nil, fmt.Errorf("redis configuration is nil")
	}

	if logger == nil {
		return nil, fmt.Errorf("redis logger is nil")
	}

	redisCfg := cfg.GetServer().GetRedis()

	tlsConfig, err := redisTLSOptions(cfg, redisCfg.GetTLS())
	if err != nil {
		return nil, fmt.Errorf("build Redis TLS configuration: %w", err)
	}

	newClient := &redisClient{
		cfg:       cfg,
		logger:    logger,
		tlsConfig: tlsConfig,
	}

	newClient.securityManager = NewSecurityManager(redisCfg.GetEncryptionSecret())
	newClient.newRedisClient(redisCfg)
	newClient.newRedisReplicaClient(redisCfg)

	// Enable Redis latency monitoring by setting latency-monitor-threshold
	// This is required for the LATENCY LATEST command to return meaningful data
	if writeHandle := newClient.GetWriteHandle(); writeHandle != nil {
		// Set a reasonable threshold (100ms) to capture slow commands
		// Use a bounded context to prevent hanging and ensure we don't hit batching issues
		// although 'config' is now skipped by batching hook.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := writeHandle.Do(ctx, "CONFIG", "SET", "latency-monitor-threshold", "100").Err()

		cancel()

		if err != nil {
			// Log the error but continue - the command might not be supported in all Redis versions
			// or the user might not have permission to run CONFIG commands
			level.Warn(logger).Log(
				definitions.LogKeyMsg, "Failed to enable Redis latency monitoring",
				"error", err,
			)
		}
	}

	return newClient, nil
}

// newRedisClient initializes the redisClient by setting its write handle based on the provided Redis configuration.
func (clt *redisClient) newRedisClient(redisCfg *config.Redis) {
	if len(redisCfg.GetCluster().GetAddresses()) > 0 {
		clt.SetWriteHandle(newRedisClusterClient(clt.cfg, clt.logger, redisCfg, clt.tlsConfig))
	} else if usesSentinel(redisCfg) {
		clt.SetWriteHandle(newRedisFailoverClient(clt.cfg, clt.logger, redisCfg, clt.tlsConfig))
	} else {
		if redisCfg.GetStandaloneMaster().GetAddress() == "" {
			panic("no Redis master address provided")
		}

		clt.SetWriteHandle(newRedisClient(clt.cfg, clt.logger, redisCfg, redisCfg.Master.Address, clt.tlsConfig))
	}
}

// usesSentinel reports whether the configuration selects a Sentinel-managed master.
func usesSentinel(redisCfg *config.Redis) bool {
	return len(redisCfg.GetSentinel().GetAddresses()) > 0 && redisCfg.GetSentinel().GetMasterName() != ""
}

// warnIgnoredSentinelReplicas tells operators that static replica addresses have no effect next to Sentinel.
func (clt *redisClient) warnIgnoredSentinelReplicas(redisCfg *config.Redis) {
	replica := redisCfg.GetStandaloneReplica()

	if replica.GetAddress() == "" && len(replica.GetAddresses()) == 0 {
		return
	}

	level.Warn(clt.logger).Log(
		definitions.LogKeyMsg, "Ignoring storage.redis.replica addresses because Sentinel is configured; reads use the Sentinel master",
	)
}

// newRedisReplicaClient initializes read handles for Redis replicas based on the configuration, supporting multiple setups.
func (clt *redisClient) newRedisReplicaClient(redisCfg *config.Redis) {
	if len(redisCfg.GetCluster().GetAddresses()) > 0 {
		// For Redis Cluster, create a read-only client for read operations
		clusterCfg := redisCfg.GetCluster()

		// Only create a separate read client if RouteReadsToReplicas is enabled in the configuration
		if clusterCfg.GetReadOnly() || clusterCfg.GetRouteReadsToReplicas() {
			// Create a virtual address to represent the cluster
			clusterAddress := "cluster:" + clusterCfg.GetAddresses()[0]

			// Create a new cluster client with ReadOnly set to true
			readOnlyClient := newRedisClusterClientReadOnly(clt.cfg, clt.logger, redisCfg, clt.tlsConfig)

			// Add the read-only client as a read handle
			clt.AddReadHandle(clusterAddress, readOnlyClient)
		}

		return
	}

	// Sentinel setups read from the current master through the write handle. Sentinel addresses
	// provide master discovery and failover only; a replica-only failover client would spread one
	// handle over several replicas, whose script caches differ (issue #518). Static replica
	// addresses are ignored as well, because they do not follow a Sentinel failover.
	if usesSentinel(redisCfg) {
		clt.warnIgnoredSentinelReplicas(redisCfg)

		return
	}

	// Deprecated
	if redisCfg.GetStandaloneReplica().GetAddress() != "" {
		if redisCfg.GetStandaloneMaster().GetAddress() != redisCfg.GetStandaloneReplica().GetAddress() {
			clt.AddReadHandle(redisCfg.GetStandaloneReplica().GetAddress(), newRedisClient(clt.cfg, clt.logger, redisCfg, redisCfg.GetStandaloneReplica().GetAddress(), clt.tlsConfig))
		}
	}

	if len(redisCfg.GetStandaloneReplica().GetAddresses()) > 0 {
		for _, address := range redisCfg.GetStandaloneReplica().GetAddresses() {
			if address != redisCfg.GetStandaloneMaster().GetAddress() {
				clt.AddReadHandle(address, newRedisClient(clt.cfg, clt.logger, redisCfg, address, clt.tlsConfig))
			}
		}
	}
}

// SetWriteHandle sets the write handle for the redisClient to the provided redis.UniversalClient instance.
func (clt *redisClient) SetWriteHandle(handle redis.UniversalClient) {
	clt.writeHandle = handle
}

// AddReadHandle adds a read handle for the specified address to the redisClient's readHandle map.
func (clt *redisClient) AddReadHandle(address string, handle redis.UniversalClient) {
	if clt.readHandle == nil {
		clt.readHandle = make(map[string]redis.UniversalClient)
	}

	clt.readHandle[address] = handle
}

// GetWriteHandle returns the Redis client's write handle, which is used for operations requiring write access.
func (clt *redisClient) GetWriteHandle() redis.UniversalClient {
	return clt.writeHandle
}

// GetReadHandles returns all distinct read handles for script distribution.
func (clt *redisClient) GetReadHandles() []redis.UniversalClient {
	if clt.readHandle == nil {
		return nil
	}

	handles := make([]redis.UniversalClient, 0, len(clt.readHandle))

	for _, handle := range clt.readHandle {
		if handle != clt.writeHandle {
			handles = append(handles, handle)
		}
	}

	return handles
}

// GetReadHandle returns a read handle from the redisClient, shuffling among available read handles if multiple exist.
func (clt *redisClient) GetReadHandle() redis.UniversalClient {
	var addresses []string

	if clt.readHandle == nil {
		if clt.writeHandle != nil {
			return clt.writeHandle
		}

		return nil
	}

	for address := range clt.readHandle {
		addresses = append(addresses, address)
	}

	if len(addresses) == 1 {
		return clt.readHandle[addresses[0]]
	}

	rand.Shuffle(len(addresses), func(i, j int) {
		addresses[i], addresses[j] = addresses[j], addresses[i]
	})

	return clt.readHandle[addresses[0]]
}

// GetWritePipeline returns a Redis pipeline for batching write operations.
func (clt *redisClient) GetWritePipeline() redis.Pipeliner {
	if clt.writeHandle != nil {
		return clt.writeHandle.Pipeline()
	}

	return nil
}

// GetReadPipeline returns a Redis pipeline for batching read operations.
func (clt *redisClient) GetReadPipeline() redis.Pipeliner {
	readHandle := clt.GetReadHandle()
	if readHandle != nil {
		return readHandle.Pipeline()
	}

	return nil
}

// Close terminates all active connections held by the redisClient, including both write and read handles.
func (clt *redisClient) Close() {
	if clt.writeHandle != nil {
		_ = clt.writeHandle.Close()
	}

	if clt.readHandle != nil {
		for _, handle := range clt.readHandle {
			_ = handle.Close()
		}
	}
}

// GetSecurityManager returns the security manager for the redisClient.
func (clt *redisClient) GetSecurityManager() *SecurityManager {
	return clt.securityManager
}

// testClient is a concrete implementation of the Client interface using a Redis UniversalClient.
type testClient struct {
	client          redis.UniversalClient
	securityManager *SecurityManager
}

// GetWriteHandle returns the Redis UniversalClient used for write operations.
func (tc *testClient) GetWriteHandle() redis.UniversalClient {
	return tc.client
}

// GetReadHandle retrieves the Redis UniversalClient instance for read operations.
func (tc *testClient) GetReadHandle() redis.UniversalClient {
	return tc.client
}

// GetReadHandles returns an empty slice because the test client uses the same handle for both reads and writes.
func (tc *testClient) GetReadHandles() []redis.UniversalClient {
	return nil
}

// GetWritePipeline returns a Redis pipeline for batching write operations.
func (tc *testClient) GetWritePipeline() redis.Pipeliner {
	if tc.client != nil {
		return tc.client.Pipeline()
	}

	return nil
}

// GetReadPipeline returns a Redis pipeline for batching read operations.
func (tc *testClient) GetReadPipeline() redis.Pipeliner {
	if tc.client != nil {
		return tc.client.Pipeline()
	}

	return nil
}

// Close terminates the connection managed by the testClient's Redis UniversalClient.
func (tc *testClient) Close() {
	_ = tc.client.Close()
}

// GetSecurityManager returns the security manager for the testClient.
func (tc *testClient) GetSecurityManager() *SecurityManager {
	if tc.securityManager == nil {
		tc.securityManager = NewSecurityManager(secret.Value{})
	}

	return tc.securityManager
}

var _ Client = (*testClient)(nil)

// NewTestClient initializes and returns a new testClient instance, implementing the Client interface using the provided Redis client.
func NewTestClient(db *redis.Client) Client {
	return NewTestClientWithSecurity(db, nil)
}

// NewTestClientForHandle wraps any Redis handle, for example a cluster client, for tests without publishing
// it as the process-wide client.
func NewTestClientForHandle(handle redis.UniversalClient) Client {
	return &testClient{client: handle}
}

// NewTestClientWithSecurity publishes a test client and returns that same instance independently of concurrent publishers.
func NewTestClientWithSecurity(db *redis.Client, sm *SecurityManager) Client {
	injected := &testClient{
		client:          db,
		securityManager: sm,
	}

	clientMu.Lock()
	client = injected
	clientMu.Unlock()

	return injected
}
