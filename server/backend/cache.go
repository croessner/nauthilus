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

// Package backend provides backend functionality.
package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/security"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"

	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/sync/singleflight"
)

var (
	accountSF singleflight.Group
	cacheSF   singleflight.Group
)

// loadEncryptedStringSliceField decrypts and decodes one cached string-list field.
func loadEncryptedStringSliceField(hashValues map[string]string, fieldName string, securityManager *security.Manager) ([]string, error) {
	fieldValue, ok := hashValues[fieldName]
	if !ok || fieldValue == "" {
		return nil, nil
	}

	decryptedValue, _ := securityManager.Decrypt(fieldValue)

	var values []string
	if err := json.Unmarshal([]byte(decryptedValue), &values); err != nil {
		return nil, err
	}

	return values, nil
}

// storeEncryptedStringSliceField encodes and encrypts one string-list cache field.
func storeEncryptedStringSliceField(hashFields map[string]any, fieldName string, values []string, securityManager *security.Manager) error {
	if len(values) == 0 {
		return nil
	}

	serialized, err := json.Marshal(values)
	if err != nil {
		return err
	}

	rawValue := string(serialized)
	hashFields[fieldName] = rawValue

	if encryptedValue, encErr := securityManager.Encrypt(rawValue); encErr == nil {
		hashFields[fieldName] = encryptedValue
	}

	return nil
}

// LookupUserAccountFromRedis returns the user account value from the user Redis hash.
func LookupUserAccountFromRedis(ctx context.Context, cfg config.File, redisClient rediscli.Client, username, protocol, oidcClientID string) (accountName string, err error) {
	// Tracing span for a user account lookup in the generic backend layer
	tr := monittrace.New("nauthilus/backend")
	sctx, sp := tr.Start(ctx, "backend.lookup_user_account",
		attribute.String("username", username),
		attribute.String("protocol", protocol),
		attribute.String("oidc_client_id", oidcClientID),
	)

	defer sp.End()

	key := rediscli.GetUserHashKey(cfg.GetServer().GetRedis().GetPrefix(), username)

	defer stats.GetMetrics().GetRedisReadCounter().Inc()

	// Use span context for Redis read deadline
	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(sctx, cfg)
	defer cancel()

	field := accountcache.GetAccountMappingField(username, protocol, oidcClientID)

	accountName, err = redisClient.GetReadHandle().HGet(dCtx, key, field).Result()
	if err != nil {
		if !errors.Is(err, redis.Nil) {
			// Record real Redis errors (not a miss)
			sp.RecordError(err)

			return
		}

		err = nil
	}

	sp.SetAttributes(attribute.Bool("found", accountName != ""))

	return
}

// LoadCacheFromRedisWithSF is a wrapper around LoadCacheFromRedis that uses singleflight to avoid redundant Redis lookups.
func LoadCacheFromRedisWithSF(ctx context.Context, cfg config.File, logger *slog.Logger, redisClient rediscli.Client, key string, ucp *bktype.PositivePasswordCache) (isRedisErr bool, err error) {
	type result struct {
		isRedisErr bool
		ucp        *bktype.PositivePasswordCache
	}

	val, err, _ := cacheSF.Do(key, func() (any, error) {
		resUCP := &bktype.PositivePasswordCache{}

		isRErr, loadErr := LoadCacheFromRedis(ctx, cfg, logger, redisClient, key, resUCP)
		if loadErr != nil {
			return nil, loadErr
		}

		return &result{isRedisErr: isRErr, ucp: resUCP}, nil
	})
	if err != nil {
		return false, err
	}

	res := val.(*result)
	*ucp = *res.ucp // Copy scalar values

	// Deep copy attributes map to avoid shared mutation between concurrent requests
	ucp.Attributes = res.ucp.Attributes.Clone()
	ucp.Groups = slices.Clone(res.ucp.Groups)
	ucp.GroupDistinguishedNames = slices.Clone(res.ucp.GroupDistinguishedNames)

	return res.isRedisErr, nil
}

// LoadCacheFromRedis retrieves cache data from Redis Hash based on a provided key and populates the given structure.
// It increments Redis read metrics and logs errors or debug information appropriately during the operation.
// Returns whether the error originated from Redis and any encountered error during retrieval or unmarshaling.
func LoadCacheFromRedis(ctx context.Context, cfg config.File, logger *slog.Logger, redisClient rediscli.Client, key string, ucp *bktype.PositivePasswordCache) (isRedisErr bool, err error) {
	defer stats.GetMetrics().GetRedisReadCounter().Inc()

	hashValues, isRedisErr, err := loadPositiveCacheHash(ctx, cfg, logger, redisClient, key)
	if err != nil {
		return isRedisErr, err
	}

	if isRedisErr {
		return true, nil
	}

	if err := loadPositiveCacheBackend(logger, hashValues, ucp); err != nil {
		return false, err
	}

	sm := redisClient.GetSecurityManager()
	loadPositiveCacheSimpleFields(hashValues, sm, ucp)

	if err := loadPositiveCacheAttributes(logger, hashValues, sm, ucp); err != nil {
		return false, err
	}

	if err := loadPositiveCacheGroupFields(logger, hashValues, sm, ucp); err != nil {
		return false, err
	}

	util.DebugModuleWithCfg(ctx, cfg, logger,
		definitions.DbgCache,
		definitions.LogKeyMsg, "Load password history from redis", "type", fmt.Sprintf("%T", *ucp))

	return false, nil
}

// loadPositiveCacheHash reads all Redis hash fields for a positive password cache entry.
func loadPositiveCacheHash(
	ctx context.Context,
	cfg config.File,
	logger *slog.Logger,
	redisClient rediscli.Client,
	key string,
) (map[string]string, bool, error) {
	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, cfg)
	defer cancel()

	hashValues, err := redisClient.GetReadHandle().HGetAll(dCtx, key).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, true, nil
		}

		level.Error(logger).Log(
			definitions.LogKeyMsg, "Failed to get cache from redis",
			definitions.LogKeyError, err,
		)

		return nil, true, err
	}

	if len(hashValues) == 0 {
		return nil, true, nil
	}

	return hashValues, false, nil
}

// loadPositiveCacheBackend parses the cached backend enum.
func loadPositiveCacheBackend(logger *slog.Logger, hashValues map[string]string, ucp *bktype.PositivePasswordCache) error {
	backendStr, ok := hashValues["backend"]
	if !ok {
		return nil
	}

	backendInt, err := strconv.ParseInt(backendStr, 10, 8)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyMsg, "Failed to parse backend value",
			definitions.LogKeyError, err,
		)

		return err
	}

	ucp.Backend = definitions.Backend(backendInt)

	return nil
}

// loadPositiveCacheSimpleFields copies scalar cache fields into the positive cache object.
func loadPositiveCacheSimpleFields(hashValues map[string]string, sm *rediscli.SecurityManager, ucp *bktype.PositivePasswordCache) {
	if payload, ok := hashValues["plugin_result"]; ok {
		ucp.PluginResult, _ = sm.Decrypt(payload)
	}
	if password, ok := hashValues["password"]; ok {
		ucp.Password, _ = sm.Decrypt(password)
	}

	if accountField, ok := hashValues["account_field"]; ok {
		ucp.AccountField = accountField
	}

	if totpSecretField, ok := hashValues["totp_secret_field"]; ok {
		ucp.TOTPSecretField, _ = sm.Decrypt(totpSecretField)
	}

	if totpRecoveryField, ok := hashValues["totp_recovery_field"]; ok {
		ucp.TOTPRecoveryField, _ = sm.Decrypt(totpRecoveryField)
	}

	if uniqueUserIDField, ok := hashValues["webauth_userid_field"]; ok {
		ucp.UniqueUserIDField = uniqueUserIDField
	}

	if displayNameField, ok := hashValues["display_name_field"]; ok {
		ucp.DisplayNameField = displayNameField
	}

	if backendName, ok := hashValues["backend_name"]; ok {
		ucp.BackendName = backendName
	}
}

// loadPositiveCacheAttributes decrypts and unmarshals cached attribute mappings.
func loadPositiveCacheAttributes(
	logger *slog.Logger,
	hashValues map[string]string,
	sm *rediscli.SecurityManager,
	ucp *bktype.PositivePasswordCache,
) error {
	attributesJSON, ok := hashValues["attributes"]
	if !ok || attributesJSON == "" {
		ucp.Attributes = make(bktype.AttributeMapping)

		return nil
	}

	decryptedAttributesJSON, _ := sm.Decrypt(attributesJSON)

	var attributes bktype.AttributeMapping
	if err := json.Unmarshal([]byte(decryptedAttributesJSON), &attributes); err != nil {
		level.Error(logger).Log(
			definitions.LogKeyMsg, "Failed to unmarshal attributes",
			definitions.LogKeyError, err,
		)

		return err
	}

	ucp.Attributes = attributes

	return nil
}

// loadPositiveCacheGroupFields loads cached group and distinguished-name slices.
func loadPositiveCacheGroupFields(
	logger *slog.Logger,
	hashValues map[string]string,
	sm *rediscli.SecurityManager,
	ucp *bktype.PositivePasswordCache,
) error {
	groups, err := loadPositiveCacheStringSlice(logger, hashValues, "groups", "Failed to unmarshal groups", sm)
	if err != nil {
		return err
	}

	groupDistinguishedNames, err := loadPositiveCacheStringSlice(logger, hashValues, "group_dns", "Failed to unmarshal group_dns", sm)
	if err != nil {
		return err
	}

	ucp.Groups = groups
	ucp.GroupDistinguishedNames = groupDistinguishedNames

	return nil
}

// loadPositiveCacheStringSlice decrypts and unmarshals one cached string-slice field.
func loadPositiveCacheStringSlice(
	logger *slog.Logger,
	hashValues map[string]string,
	fieldName string,
	logMessage string,
	sm *rediscli.SecurityManager,
) ([]string, error) {
	values, err := loadEncryptedStringSliceField(hashValues, fieldName, sm)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyMsg, logMessage,
			definitions.LogKeyError, err,
		)

		return nil, err
	}

	return values, nil
}

// SaveUserDataToRedis is a generic routine to store a cache object on Redis using Redis Hash for better memory efficiency.
// It stores each field of the PositivePasswordCache structure as a separate hash field, with complex fields serialized as JSON.
func SaveUserDataToRedis(ctx context.Context, cfg config.File, logger *slog.Logger, redisClient rediscli.Client, guid string, key string, ttl time.Duration, cache *bktype.PositivePasswordCache) {
	util.DebugModuleWithCfg(ctx, cfg, logger,
		definitions.DbgCache,
		definitions.LogKeyGUID, guid,
		definitions.LogKeyMsg, "Save password history to redis", "type", fmt.Sprintf("%T", *cache),
	)

	sm := redisClient.GetSecurityManager()

	hashFields, ok := buildPositiveCacheHashFields(logger, guid, cache, sm)
	if !ok {
		return
	}

	defer stats.GetMetrics().GetRedisWriteCounter().Inc()

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, cfg)
	defer cancel()

	fieldsSet, err := replaceExpiringHash(dCtx, redisClient, key, hashFields, ttl)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Failed to store password history to redis",
			definitions.LogKeyError, err,
		)

		return
	}

	result := fmt.Sprintf("Fields set: %d", fieldsSet)

	util.DebugModuleWithCfg(ctx, cfg, logger,
		definitions.DbgCache,
		definitions.LogKeyGUID, guid,
		"redis", result)
}

// replaceExpiringHash stores fields as the complete hash at key and returns how many fields were set. The entry
// builders omit empty values, so the previous hash is removed in the same transaction; otherwise an omitted field
// would keep its old value and get a new lifetime.
func replaceExpiringHash(
	ctx context.Context,
	redisClient rediscli.Client,
	key string,
	fields map[string]any,
	ttl time.Duration,
) (int64, error) {
	pipe := redisClient.GetWriteHandle().TxPipeline()
	pipe.Del(ctx, key)
	fieldsSet := pipe.HSet(ctx, key, fields)
	pipe.Expire(ctx, key, ttl)

	if _, err := pipe.Exec(ctx); err != nil {
		return 0, err
	}

	return fieldsSet.Val(), nil
}

// buildPositiveCacheHashFields builds the Redis hash payload for a positive password cache entry.
func buildPositiveCacheHashFields(
	logger *slog.Logger,
	guid string,
	cache *bktype.PositivePasswordCache,
	sm *rediscli.SecurityManager,
) (map[string]any, bool) {
	hashFields := make(map[string]any)
	hashFields["backend"] = int(cache.Backend)

	addPositiveCacheSimpleHashFields(hashFields, cache, sm)

	if !addPositiveCacheAttributesHashField(logger, guid, hashFields, cache, sm) {
		return nil, false
	}

	if !addPositiveCacheStringSliceHashField(logger, guid, hashFields, "groups", cache.Groups, "Failed to marshal groups", sm) {
		return nil, false
	}

	if !addPositiveCacheStringSliceHashField(logger, guid, hashFields, "group_dns", cache.GroupDistinguishedNames, "Failed to marshal group_dns", sm) {
		return nil, false
	}

	return hashFields, true
}

// addPositiveCacheSimpleHashFields adds scalar cache values to the Redis hash payload.
func addPositiveCacheSimpleHashFields(hashFields map[string]any, cache *bktype.PositivePasswordCache, sm *rediscli.SecurityManager) {
	if cache.PluginResult != "" {
		hashFields["plugin_result"], _ = sm.Encrypt(cache.PluginResult)
	}
	if cache.Password != "" {
		hashFields["password"], _ = sm.Encrypt(cache.Password)
	}

	if cache.AccountField != "" {
		hashFields["account_field"] = cache.AccountField
	}

	if cache.TOTPSecretField != "" {
		hashFields["totp_secret_field"], _ = sm.Encrypt(cache.TOTPSecretField)
	}

	if cache.TOTPRecoveryField != "" {
		hashFields["totp_recovery_field"], _ = sm.Encrypt(cache.TOTPRecoveryField)
	}

	if cache.UniqueUserIDField != "" {
		hashFields["webauth_userid_field"] = cache.UniqueUserIDField
	}

	if cache.DisplayNameField != "" {
		hashFields["display_name_field"] = cache.DisplayNameField
	}

	if cache.BackendName != "" {
		hashFields["backend_name"] = cache.BackendName
	}
}

// addPositiveCacheAttributesHashField marshals and encrypts attribute mappings for Redis.
func addPositiveCacheAttributesHashField(
	logger *slog.Logger,
	guid string,
	hashFields map[string]any,
	cache *bktype.PositivePasswordCache,
	sm *rediscli.SecurityManager,
) bool {
	if len(cache.Attributes) == 0 {
		return true
	}

	attributesJSON, err := json.Marshal(cache.Attributes)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Failed to marshal attributes",
			definitions.LogKeyError, err,
		)

		return false
	}

	hashFields["attributes"] = string(attributesJSON)
	if encryptedAttributesJSON, err := sm.Encrypt(hashFields["attributes"].(string)); err == nil {
		hashFields["attributes"] = encryptedAttributesJSON
	}

	return true
}

// addPositiveCacheStringSliceHashField marshals and encrypts one string-slice field for Redis.
func addPositiveCacheStringSliceHashField(
	logger *slog.Logger,
	guid string,
	hashFields map[string]any,
	fieldName string,
	values []string,
	logMessage string,
	sm *rediscli.SecurityManager,
) bool {
	if err := storeEncryptedStringSliceField(hashFields, fieldName, values, sm); err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, logMessage,
			definitions.LogKeyError, err,
		)

		return false
	}

	return true
}

// cacheNamer is a minimal interface implemented by protocol configs that expose a cache name.
// Both LDAPSearchProtocol and LuaSearchProtocol provide GetCacheName().
type cacheNamer interface {
	GetCacheName() (string, error)
}

// collectCacheNames iterates over provided names, resolves protocol via get(),
// and, if a non-empty cache name is available, adds it to out.
func collectCacheNames(
	names []string,
	requestedProtocol string,
	get func(requested, name string) (cacheNamer, error),
	out config.StringSet,
) {
	for _, name := range names {
		proto, _ := get(requestedProtocol, name)
		if proto == nil {
			continue
		}

		if cacheName, _ := proto.GetCacheName(); cacheName != "" {
			out.Set(cacheName)
		}
	}
}

// GetCacheNames retrieves LDAP/Lua protocol cache names and the namespaces of the native plugin instances in
// backendOrder, which is the backend order of the request tenant (or the global order for administrative work).
// If no cache names are found, a default cache name "__default__" is returned.
func GetCacheNames(cfg config.File, channel Channel, requestedProtocol string, backends definitions.CacheNameBackend, backendOrder []*config.Backend) (cacheNames config.StringSet) {
	cacheNames = config.NewStringSet()

	if includesCacheBackend(backends, definitions.CacheLDAP) && channel != nil && channel.GetLdapChannel() != nil {
		collectCacheNames(
			channel.GetLdapChannel().GetPoolNames(),
			requestedProtocol,
			func(req, pool string) (cacheNamer, error) {
				return cfg.GetLDAPSearchProtocol(req, pool)
			},
			cacheNames,
		)
	}

	if includesCacheBackend(backends, definitions.CacheLua) && channel != nil && channel.GetLuaChannel() != nil {
		collectCacheNames(
			channel.GetLuaChannel().GetBackendNames(),
			requestedProtocol,
			func(req, backend string) (cacheNamer, error) {
				return cfg.GetLuaSearchProtocol(req, backend)
			},
			cacheNames,
		)
	}

	if includesCacheBackend(backends, definitions.CachePlugin) {
		collectPluginCacheNames(backendOrder, cacheNames)
	}

	if len(cacheNames) == 0 {
		cacheNames.Set("__default__")
	}

	return
}

// includesCacheBackend reports whether a cache-name selection covers the backend kind.
func includesCacheBackend(selection definitions.CacheNameBackend, kind definitions.CacheNameBackend) bool {
	return selection == definitions.CacheAll || selection == kind
}

// collectPluginCacheNames adds the cache namespace of every native plugin instance in backendOrder.
func collectPluginCacheNames(backendOrder []*config.Backend, out config.StringSet) {
	for _, entry := range backendOrder {
		if entry != nil && entry.Get() == definitions.BackendPlugin {
			out.Set(PluginPasswordCacheName(entry.GetName()))
		}
	}
}

// webAuthnUserKeyPrefix is the key segment of cached WebAuthn users.
const webAuthnUserKeyPrefix = "webauthn:user:"

// WebAuthnUserCacheKey returns the Redis key of the cached WebAuthn user uniqueUserID in tenant. Tenants may resolve
// the same unique ID from different backends, so a named tenant qualifies the key; the default tenant keeps the
// historic key.
func WebAuthnUserCacheKey(cfg config.File, tenant string, uniqueUserID string) string {
	return cfg.GetServer().GetRedis().GetPrefix() + webAuthnUserKeyPrefix + accountcache.TenantScoped(tenant, uniqueUserID)
}

// GetWebAuthnFromRedis retrieves a User object of tenant from Redis Hash using the provided unique user ID.
// Returns the User object or an error if retrieval or unmarshaling fails.
func GetWebAuthnFromRedis(ctx context.Context, cfg config.File, logger *slog.Logger, redisClient rediscli.Client, tenant string, uniqueUserID string) (user *User, err error) {
	key := WebAuthnUserCacheKey(cfg, tenant, uniqueUserID)

	defer stats.GetMetrics().GetRedisReadCounter().Inc()

	dCtx, cancel := util.GetCtxWithDeadlineRedisRead(ctx, cfg)
	defer cancel()

	// Get all fields from the hash
	hashValues, err := redisClient.GetReadHandle().HGetAll(dCtx, key).Result()
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyMsg, "Failed to get WebAuthn user from redis",
			definitions.LogKeyError, err,
		)

		return nil, err
	}

	// If the hash is empty, treat it as a Redis nil error
	if len(hashValues) == 0 {
		err = redis.Nil

		return nil, err
	}

	// Create a new user object
	user = &User{}

	// Set simple fields
	if id, ok := hashValues["id"]; ok {
		user.ID = id
	} else {
		// Use the uniqueUserID if id field is not present
		user.ID = uniqueUserID
	}

	if name, ok := hashValues["name"]; ok {
		user.Name = name
	}

	if displayName, ok := hashValues["display_name"]; ok {
		user.DisplayName = displayName
	}

	sm := redisClient.GetSecurityManager()

	// Parse credentials JSON
	if credentialsJSON, ok := hashValues["credentials"]; ok && credentialsJSON != "" {
		decryptedCredentialsJSON, _ := sm.Decrypt(credentialsJSON)

		var credentials []mfa.PersistentCredential
		if err = json.Unmarshal([]byte(decryptedCredentialsJSON), &credentials); err != nil {
			level.Error(logger).Log(
				definitions.LogKeyMsg, "Failed to unmarshal credentials",
				definitions.LogKeyError, err,
			)

			return nil, err
		}

		user.Credentials = credentials
	} else {
		// Initialize empty credentials slice if not present
		user.Credentials = []mfa.PersistentCredential{}
	}

	return user, nil
}

// SaveWebAuthnToRedis saves a user's WebAuthn credentials of tenant to Redis with a specified TTL using Redis Hash.
// Returns an error if serialization or Redis storage operation fails.
func SaveWebAuthnToRedis(ctx context.Context, logger *slog.Logger, cfg config.File, redisClient rediscli.Client, tenant string, user *User, ttl time.Duration) error {
	key := WebAuthnUserCacheKey(cfg, tenant, user.ID)

	// Create a map for the hash fields
	hashFields := make(map[string]any)

	// Add simple fields
	hashFields["id"] = user.ID
	hashFields["name"] = user.Name
	hashFields["display_name"] = user.DisplayName

	// Serialize the credentials as JSON since it's a complex slice
	if len(user.Credentials) > 0 {
		credentialsJSON, err := json.Marshal(user.Credentials)
		if err != nil {
			level.Error(logger).Log(
				definitions.LogKeyMsg, "Failed to marshal credentials",
				definitions.LogKeyError, err,
			)

			return err
		}

		sm := redisClient.GetSecurityManager()
		hashFields["credentials"] = string(credentialsJSON)

		if encryptedCredentialsJSON, err := sm.Encrypt(hashFields["credentials"].(string)); err == nil {
			hashFields["credentials"] = encryptedCredentialsJSON
		}
	}

	defer stats.GetMetrics().GetRedisWriteCounter().Inc()

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, cfg)
	defer cancel()

	fieldsSet, err := replaceExpiringHash(dCtx, redisClient, key, hashFields, ttl)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyMsg, "Failed to store WebAuthn user to redis",
			definitions.LogKeyError, err,
		)

		return err
	}

	result := fmt.Sprintf("Fields set: %d", fieldsSet)

	util.DebugModuleWithCfg(ctx, cfg, logger, definitions.DbgCache, "redis", result)

	return nil
}

// DeleteWebAuthnFromRedisInAllTenants removes the cached WebAuthn users of uniqueUserIDs in every tenant. Tenants may
// resolve a user from the same backend, so a credential change there must reach the cache of each of them. The keys
// go out in one pipeline, because passkey logins run this on the request path for every tenant.
func DeleteWebAuthnFromRedisInAllTenants(ctx context.Context, logger *slog.Logger, cfg config.File, redisClient rediscli.Client, uniqueUserIDs ...string) error {
	keys := webAuthnUserCacheKeysInAllTenants(cfg, uniqueUserIDs)
	if len(keys) == 0 {
		return nil
	}

	defer stats.GetMetrics().GetRedisWriteCounter().Add(float64(len(keys)))

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, cfg)
	defer cancel()

	_, err := redisClient.GetWriteHandle().Pipelined(dCtx, func(pipe redis.Pipeliner) error {
		for _, key := range keys {
			pipe.Del(dCtx, key)
		}

		return nil
	})
	if err != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyMsg, "Failed to delete WebAuthn users from redis",
			definitions.LogKeyError, err,
		)
	}

	return err
}

// webAuthnUserCacheKeysInAllTenants returns the distinct cache keys of uniqueUserIDs in every configured tenant.
func webAuthnUserCacheKeysInAllTenants(cfg config.File, uniqueUserIDs []string) []string {
	tenants := (accountcache.TenantSelection{}).Names(cfg)
	keys := make([]string, 0, len(uniqueUserIDs)*len(tenants))
	seen := make(map[string]struct{}, cap(keys))

	for _, uniqueUserID := range uniqueUserIDs {
		if uniqueUserID == "" {
			continue
		}

		for _, tenant := range tenants {
			key := WebAuthnUserCacheKey(cfg, tenant, uniqueUserID)
			if _, ok := seen[key]; ok {
				continue
			}

			seen[key] = struct{}{}
			keys = append(keys, key)
		}
	}

	return keys
}

// DeleteWebAuthnFromRedis removes a cached WebAuthn user entry of tenant by unique user ID.
func DeleteWebAuthnFromRedis(ctx context.Context, logger *slog.Logger, cfg config.File, redisClient rediscli.Client, tenant string, uniqueUserID string) error {
	if uniqueUserID == "" {
		return nil
	}

	key := WebAuthnUserCacheKey(cfg, tenant, uniqueUserID)

	defer stats.GetMetrics().GetRedisWriteCounter().Inc()

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, cfg)
	defer cancel()

	if err := redisClient.GetWriteHandle().Del(dCtx, key).Err(); err != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyMsg, "Failed to delete WebAuthn user from redis",
			definitions.LogKeyError, err,
		)

		return err
	}

	return nil
}

// GetUserAccountFromCache fetches the user account name from Redis cache using the provided username.
// Logs errors and increments Redis read counter. Returns an empty string if the account name is not found or an error occurs.
func GetUserAccountFromCache(ctx context.Context, cfg config.File, logger *slog.Logger, redisClient rediscli.Client, accountCache *accountcache.Manager, username, protocol, oidcClientID, guid string) (accountName string) {
	// First try in-process account cache when enabled
	if acc, ok := accountCache.Get(username, protocol, oidcClientID); ok && acc != "" {
		return acc
	}

	sfKey := accountcache.GetAccountMappingField(username, protocol, oidcClientID)

	// Use singleflight to avoid redundant Redis lookups for the same user under high concurrency
	val, err, _ := accountSF.Do(sfKey, func() (any, error) {
		res, lookupErr := LookupUserAccountFromRedis(ctx, cfg, redisClient, username, protocol, oidcClientID)
		if lookupErr != nil {
			return "", lookupErr
		}

		if res != "" {
			// Store positive result in in-process cache
			accountCache.Set(cfg, username, protocol, oidcClientID, res)
		}

		return res, nil
	})
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Failed to get user account from cache",
			definitions.LogKeyError, err,
		)

		return ""
	}

	return val.(string)
}

// ResolveAccountIdentifier resolves an identifier that may be either a username or an account name.
// It first tries to look up a mapping in the USER hash; if not found, it treats the identifier as an account name.
func ResolveAccountIdentifier(ctx context.Context, cfg config.File, logger *slog.Logger, redisClient rediscli.Client, identifier, protocol, oidcClientID, guid string) (accountName string) {
	var err error

	// Try to resolve username -> account name mapping
	accountName, err = LookupUserAccountFromRedis(ctx, cfg, redisClient, identifier, protocol, oidcClientID)
	if err != nil {
		level.Error(logger).Log(
			definitions.LogKeyGUID, guid,
			definitions.LogKeyMsg, "Failed to resolve account identifier",
			definitions.LogKeyError, err)
	}

	// If no mapping exists, assume the provided identifier is already an account name
	if accountName == "" {
		accountName = identifier
	}

	return accountName
}
