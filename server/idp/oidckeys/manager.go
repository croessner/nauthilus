// Package oidckeys provides oidckeys functionality.
package oidckeys

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/signing"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/redis/go-redis/v9"
	"github.com/segmentio/ksuid"
)

const (
	// RedisKeyOIDCKeys is an exported package constant.
	RedisKeyOIDCKeys = "oidc:keys"
	// RedisKeyOIDCActive is an exported package constant.
	RedisKeyOIDCActive = "oidc:active_kid"
	// RedisKeyOIDCEdActive stores the active EdDSA OIDC signing key identifier.
	RedisKeyOIDCEdActive = "oidc:active_ed_kid"
	// RedisKeyOIDCEdKeys stores EdDSA OIDC signing key material.
	RedisKeyOIDCEdKeys = "oidc:ed_keys"
)

// ErrKeyStoreUnavailable reports that the Redis key store could not be read. It is never a statement that
// a key does not exist, so token validation must not reject a token because of it.
var ErrKeyStoreUnavailable = errors.New("OIDC key store unavailable")

// GeneratedRSAKeyBits is the size of the RSA signing keys that rotation generates. 3072 bits is the base size that
// current guidance names for signing roots; existing and configured keys keep their size.
const GeneratedRSAKeyBits = 3072

// KeyMetadata stores metadata about an OIDC signing key.
type KeyMetadata struct {
	ID        string    `json:"id"`
	PEM       string    `json:"pem"`
	Algorithm string    `json:"algorithm,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// SigningKeyEntry holds a parsed signing key with its algorithm and public key.
type SigningKeyEntry struct {
	Signer    signing.Signer
	Algorithm string
	PublicKey crypto.PublicKey
}

// Manager handles OIDC signing keys.
type Manager struct {
	deps             *deps.Deps
	artifacts        *config.ArtifactSnapshot
	verificationKeys *verificationKeyCache
}

// NewManager creates a new Manager.
func NewManager(d *deps.Deps) *Manager {
	artifacts, _ := config.ArtifactSnapshotFor(d.Cfg)

	return &Manager{deps: d, artifacts: artifacts, verificationKeys: newVerificationKeyCache(VerificationKeyCacheTTL)}
}

func (m *Manager) redisReadContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return util.GetCtxWithDeadlineRedisRead(ctx, m.deps.Cfg)
}

func (m *Manager) redisWriteContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return util.GetCtxWithDeadlineRedisWrite(ctx, m.deps.Cfg)
}

// GetActiveSigner returns the current active signer for the given algorithm.
// If algorithm is empty, it defaults to RS256.
func (m *Manager) GetActiveSigner(ctx context.Context, algorithm string) (signing.Signer, error) {
	if algorithm == "" || algorithm == signing.AlgorithmRS256 {
		return m.getActiveRSASigner(ctx)
	}

	if algorithm == signing.AlgorithmEdDSA {
		return m.getActiveEdDSASigner(ctx)
	}

	return nil, fmt.Errorf("unsupported signing algorithm: %s", algorithm)
}

// getActiveRSASigner returns the current active RSA signer.
func (m *Manager) getActiveRSASigner(ctx context.Context) (signing.Signer, error) {
	key, kid, err := m.GetActiveKey(ctx)
	if err != nil {
		return nil, err
	}

	return signing.NewRS256Signer(key, kid), nil
}

// getActiveEdDSASigner returns the current active EdDSA signer.
func (m *Manager) getActiveEdDSASigner(ctx context.Context) (signing.Signer, error) {
	readCtx, cancel := m.redisReadContext(ctx)
	kid, err := m.deps.Redis.GetReadHandle().Get(readCtx, m.redisPrefix()+RedisKeyOIDCEdActive).Result()

	cancel()

	if err == nil && kid != "" {
		signer, err := m.edDSASignerFromRedis(ctx, kid)
		if err == nil {
			return signer, nil
		}
	}

	if m.deps.Cfg.GetIDP().OIDC.AutoKeyRotation {
		signer, err := m.generatedEdDSASigner(ctx)
		if err == nil {
			return signer, nil
		}
	}

	if signer, ok := m.staticEdDSASigner(); ok {
		return signer, nil
	}

	return nil, fmt.Errorf("no active EdDSA signing key found")
}

// edDSASignerFromRedis loads an EdDSA signer by key id from Redis.
func (m *Manager) edDSASignerFromRedis(ctx context.Context, kid string) (signing.Signer, error) {
	pemData, err := m.getEncryptedEdKeyFromRedis(ctx, kid)
	if err != nil {
		return nil, err
	}

	return newEdDSASignerFromPEM(pemData, kid)
}

// generatedEdDSASigner creates and loads a fresh EdDSA signer.
func (m *Manager) generatedEdDSASigner(ctx context.Context) (signing.Signer, error) {
	kid, err := m.GenerateNewEdKey(ctx)
	if err != nil {
		return nil, err
	}

	return m.edDSASignerFromRedis(ctx, kid)
}

// staticEdDSASigner returns the active static EdDSA signer from configuration.
func (m *Manager) staticEdDSASigner() (signing.Signer, bool) {
	for _, sk := range m.deps.Cfg.GetIDP().OIDC.SigningKeys {
		if sk.Active && sk.GetAlgorithm() == signing.AlgorithmEdDSA {
			content, err := m.staticKeyContent(sk)
			if err != nil {
				continue
			}

			signer, err := newEdDSASignerFromPEM(content, sk.ID)
			if err != nil {
				continue
			}

			return signer, true
		}
	}

	return nil, false
}

// newEdDSASignerFromPEM parses Ed25519 key material and wraps it in an EdDSA signer.
func newEdDSASignerFromPEM(pemData string, kid string) (signing.Signer, error) {
	edKey, err := signing.ParseEd25519PrivateKeyPEM(pemData)
	if err != nil {
		return nil, err
	}

	return signing.NewEdDSASigner(edKey, kid), nil
}

// GetActiveKey returns the current active RSA private key and its ID.
func (m *Manager) GetActiveKey(ctx context.Context) (*rsa.PrivateKey, string, error) {
	// 1. Try to get active key from Redis
	readCtx, cancel := m.redisReadContext(ctx)
	kid, err := m.deps.Redis.GetReadHandle().Get(readCtx, m.redisPrefix()+RedisKeyOIDCActive).Result()

	cancel()

	if err == nil && kid != "" {
		pemData, err := m.getEncryptedKeyFromRedis(ctx, kid)
		if err == nil {
			key, err := m.pemToPrivateKey(pemData)
			if err == nil {
				return key, kid, nil
			}
		}
	}

	// 2. If auto-rotation is enabled and no active key in Redis, generate one
	if m.deps.Cfg.GetIDP().OIDC.AutoKeyRotation {
		kid, err = m.GenerateNewKey(ctx)
		if err == nil {
			pemData, err := m.getEncryptedKeyFromRedis(ctx, kid)
			if err == nil {
				key, err := m.pemToPrivateKey(pemData)
				if err == nil {
					return key, kid, nil
				}
			}
		}
	}

	// 3. Fallback to static configuration
	signingKey, signingKeyID, err := m.activeStaticKeyContent()
	if err == nil && signingKey != "" {
		key, err := m.pemToPrivateKey(signingKey)
		if err == nil {
			return key, signingKeyID, nil
		}
	}

	return nil, "", fmt.Errorf("no active OIDC signing key found")
}

// GetAllKeys returns all valid RSA signing keys (for JWKS).
func (m *Manager) GetAllKeys(ctx context.Context) (map[string]*rsa.PrivateKey, error) {
	keys := make(map[string]*rsa.PrivateKey)

	// 1. Load RSA keys from static configuration
	oidcCfg := m.deps.Cfg.GetIDP().OIDC

	for _, sk := range oidcCfg.SigningKeys {
		if sk.GetAlgorithm() != signing.AlgorithmRS256 {
			continue
		}

		content, err := m.staticKeyContent(sk)
		if err == nil {
			key, err := m.pemToPrivateKey(content)
			if err == nil {
				keys[sk.ID] = key
			}
		}
	}

	// 2. Load from Redis
	keys, err := m.loadRSAKeysFromRedis(ctx, keys)
	if err != nil {
		return keys, nil
	}

	return keys, nil
}

// GetAllEdKeys returns all valid Ed25519 signing keys (for JWKS).
func (m *Manager) GetAllEdKeys(ctx context.Context) (map[string]ed25519.PrivateKey, error) {
	keys := make(map[string]ed25519.PrivateKey)

	// 1. Load Ed25519 keys from static configuration
	oidcCfg := m.deps.Cfg.GetIDP().OIDC

	for _, sk := range oidcCfg.SigningKeys {
		if sk.GetAlgorithm() != signing.AlgorithmEdDSA {
			continue
		}

		content, err := m.staticKeyContent(sk)
		if err == nil {
			key, err := signing.ParseEd25519PrivateKeyPEM(content)
			if err == nil {
				keys[sk.ID] = key
			}
		}
	}

	// 2. Load from Redis
	keys, err := m.loadEdKeysFromRedis(ctx, keys)
	if err != nil {
		return keys, nil
	}

	return keys, nil
}

// keyByIDNotFoundError reports a key that neither Redis nor the static configuration holds. When the Redis
// lookup itself failed, the key may well exist, so the store failure is returned instead of a verdict.
func keyByIDNotFoundError(algorithm string, kid string, redisErr error) error {
	if errors.Is(redisErr, ErrKeyStoreUnavailable) {
		return fmt.Errorf("%s key with kid %s could not be loaded: %w", algorithm, kid, redisErr)
	}

	return fmt.Errorf("%s key with kid %s not found", algorithm, kid)
}

// unexpiredKeyMetadata loads the Redis metadata of one key of algorithm and rejects expired key material.
func (m *Manager) unexpiredKeyMetadata(ctx context.Context, algorithm string, kid string) (*KeyMetadata, error) {
	hashKey, label := keyStoreFor(algorithm)

	meta, err := m.getKeyMetadataFromRedisHash(ctx, kid, hashKey)
	if err != nil {
		return nil, err
	}

	if isExpired(meta, time.Now()) {
		return nil, fmt.Errorf("%s key with kid %s is expired", label, kid)
	}

	return meta, nil
}

// keyStoreFor returns the Redis hash and diagnostic label that hold keys of algorithm.
func keyStoreFor(algorithm string) (string, string) {
	if algorithm == signing.AlgorithmEdDSA {
		return RedisKeyOIDCEdKeys, "EdDSA"
	}

	return RedisKeyOIDCKeys, "RSA"
}

func (m *Manager) getStaticRSAKeyByID(kid string) (*rsa.PrivateKey, error) {
	content, err := m.staticKeyContentByID(kid, signing.AlgorithmRS256)
	if err != nil {
		return nil, err
	}

	return m.pemToPrivateKey(content)
}

func (m *Manager) getStaticEdKeyByID(kid string) (ed25519.PrivateKey, error) {
	content, err := m.staticKeyContentByID(kid, signing.AlgorithmEdDSA)
	if err != nil {
		return nil, err
	}

	return signing.ParseEd25519PrivateKeyPEM(content)
}

func (m *Manager) staticKeyContentByID(kid string, algorithm string) (string, error) {
	oidcCfg := m.deps.Cfg.GetIDP().OIDC

	for _, sk := range oidcCfg.SigningKeys {
		if sk.ID != kid || sk.GetAlgorithm() != algorithm {
			continue
		}

		return m.staticKeyContent(sk)
	}

	return "", fmt.Errorf("%s key with kid %s not found", algorithm, kid)
}

// activeStaticKeyContent returns the first active exact static signing key and its identifier.
func (m *Manager) activeStaticKeyContent() (string, string, error) {
	for _, key := range m.deps.Cfg.GetIDP().OIDC.SigningKeys {
		if !key.Active {
			continue
		}

		content, err := m.staticKeyContent(key)
		if err != nil {
			return "", "", err
		}

		return content, key.ID, nil
	}

	return "", "", fmt.Errorf("no signing key configured")
}

// staticKeyContent resolves inline material or immutable candidate-captured file bytes.
func (m *Manager) staticKeyContent(key config.OIDCKey) (string, error) {
	if !key.Key.IsZero() {
		return config.GetContent(key.Key, "")
	}

	if key.KeyFile == "" {
		return "", nil
	}

	if m == nil || m.artifacts == nil {
		return "", fmt.Errorf("read OIDC signing key: %w", config.ErrArtifactNotCaptured)
	}

	raw, err := m.artifacts.ReadFile(key.KeyFile)
	if err != nil {
		return "", fmt.Errorf("read OIDC signing key: %w", err)
	}

	content := string(raw)
	clear(raw)

	return content, nil
}

// loadRSAKeysFromRedis loads RSA keys from Redis into the provided map.
func (m *Manager) loadRSAKeysFromRedis(ctx context.Context, keys map[string]*rsa.PrivateKey) (map[string]*rsa.PrivateKey, error) {
	return loadKeysFromRedis(ctx, m, keys, RedisKeyOIDCKeys, m.pemToPrivateKey)
}

// loadEdKeysFromRedis loads Ed25519 keys from Redis into the provided map.
func (m *Manager) loadEdKeysFromRedis(ctx context.Context, keys map[string]ed25519.PrivateKey) (map[string]ed25519.PrivateKey, error) {
	return loadKeysFromRedis(ctx, m, keys, RedisKeyOIDCEdKeys, signing.ParseEd25519PrivateKeyPEM)
}

// loadKeysFromRedis decrypts Redis key metadata and parses non-expired key material.
func loadKeysFromRedis[T any](
	ctx context.Context,
	manager *Manager,
	keys map[string]T,
	redisHashKey string,
	parseKey func(string) (T, error),
) (map[string]T, error) {
	readCtx, cancel := manager.redisReadContext(ctx)
	redisKeys, err := manager.deps.Redis.GetReadHandle().HGetAll(readCtx, manager.redisPrefix()+redisHashKey).Result()

	cancel()

	if err != nil {
		return keys, err
	}

	sm := manager.deps.Redis.GetSecurityManager()
	now := time.Now()

	for kid, encryptedData := range redisKeys {
		meta, err := manager.decryptMetadata(sm, encryptedData)
		if err != nil || isExpired(meta, now) {
			continue
		}

		key, err := parseKey(meta.PEM)
		if err == nil {
			keys[kid] = key
		}
	}

	return keys, nil
}

// GenerateNewKey generates a new RSA key, stores it in Redis and sets it as active.
func (m *Manager) GenerateNewKey(ctx context.Context) (string, error) {
	level.Info(m.deps.Logger).Log("msg", "generating new OIDC RSA signing key", "bits", GeneratedRSAKeyBits)

	key, err := rsa.GenerateKey(rand.Reader, GeneratedRSAKeyBits)
	if err != nil {
		return "", fmt.Errorf("failed to generate RSA key: %w", err)
	}

	kid := ksuid.New().String()
	pemData := m.rsaPrivateKeyToPEM(key)

	return m.storeKeyInRedis(ctx, kid, pemData, signing.AlgorithmRS256, RedisKeyOIDCKeys, RedisKeyOIDCActive)
}

// GenerateNewEdKey generates a new Ed25519 key, stores it in Redis and sets it as active.
func (m *Manager) GenerateNewEdKey(ctx context.Context) (string, error) {
	level.Info(m.deps.Logger).Log("msg", "generating new OIDC Ed25519 signing key")

	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("failed to generate Ed25519 key: %w", err)
	}

	kid := ksuid.New().String()

	pemData, err := m.ed25519PrivateKeyToPEM(privKey)
	if err != nil {
		return "", fmt.Errorf("failed to encode Ed25519 key to PEM: %w", err)
	}

	return m.storeKeyInRedis(ctx, kid, pemData, signing.AlgorithmEdDSA, RedisKeyOIDCEdKeys, RedisKeyOIDCEdActive)
}

// storeKeyInRedis stores a key in Redis and sets it as active.
func (m *Manager) storeKeyInRedis(ctx context.Context, kid, pemData, algorithm, hashKey, activeKey string) (string, error) {
	now := time.Now()
	expiresAt := now.Add(m.keyMaxAge())

	metadata := KeyMetadata{
		ID:        kid,
		PEM:       pemData,
		Algorithm: algorithm,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}

	jsonData, err := json.Marshal(metadata)
	if err != nil {
		return "", err
	}

	sm := m.deps.Redis.GetSecurityManager()

	encryptedData, err := sm.Encrypt(string(jsonData))
	if err != nil {
		return "", err
	}

	prefix := m.redisPrefix()

	writeCtx, cancel := m.redisWriteContext(ctx)
	defer cancel()

	// Store in Redis
	err = m.deps.Redis.GetWriteHandle().HSet(writeCtx, prefix+hashKey, kid, encryptedData).Err()
	if err != nil {
		return "", fmt.Errorf("failed to store key in Redis: %w", err)
	}

	// Rotation changed the key store; no Manager in this process may keep serving earlier lookups.
	invalidateVerificationKeys()

	// Set as active
	err = m.deps.Redis.GetWriteHandle().Set(writeCtx, prefix+activeKey, kid, 0).Err()
	if err != nil {
		return "", fmt.Errorf("failed to set active key in Redis: %w", err)
	}

	return kid, nil
}

func (m *Manager) getEncryptedKeyFromRedis(ctx context.Context, kid string) (string, error) {
	return m.getEncryptedKeyFromRedisHash(ctx, kid, RedisKeyOIDCKeys)
}

func (m *Manager) getEncryptedEdKeyFromRedis(ctx context.Context, kid string) (string, error) {
	return m.getEncryptedKeyFromRedisHash(ctx, kid, RedisKeyOIDCEdKeys)
}

func (m *Manager) getEncryptedKeyFromRedisHash(ctx context.Context, kid, hashKey string) (string, error) {
	meta, err := m.getKeyMetadataFromRedisHash(ctx, kid, hashKey)
	if err != nil {
		return "", err
	}

	return meta.PEM, nil
}

func (m *Manager) getKeyMetadataFromRedisHash(ctx context.Context, kid, hashKey string) (*KeyMetadata, error) {
	readCtx, cancel := m.redisReadContext(ctx)
	encryptedData, err := m.deps.Redis.GetReadHandle().HGet(readCtx, m.redisPrefix()+hashKey, kid).Result()

	cancel()

	if errors.Is(err, redis.Nil) {
		return nil, err
	}

	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyStoreUnavailable, err)
	}

	sm := m.deps.Redis.GetSecurityManager()

	return m.decryptMetadata(sm, encryptedData)
}

func (m *Manager) rsaPrivateKeyToPEM(key *rsa.PrivateKey) string {
	block := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}

	return string(pem.EncodeToMemory(block))
}

func (m *Manager) ed25519PrivateKeyToPEM(key ed25519.PrivateKey) (string, error) {
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}

	block := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pkcs8Bytes,
	}

	return string(pem.EncodeToMemory(block)), nil
}

func (m *Manager) pemToPrivateKey(pemData string) (*rsa.PrivateKey, error) {
	return signing.ParseRSAPrivateKeyPEM(pemData)
}

// decryptMetadata decrypts and unmarshals key metadata.
func (m *Manager) decryptMetadata(sm interface{ Decrypt(string) (string, error) }, encryptedData string) (*KeyMetadata, error) {
	jsonData, err := sm.Decrypt(encryptedData)
	if err != nil {
		return nil, err
	}

	var meta KeyMetadata

	if err := json.Unmarshal([]byte(jsonData), &meta); err != nil {
		return nil, err
	}

	return &meta, nil
}

// isExpired checks if a key metadata entry is expired.
func isExpired(meta *KeyMetadata, now time.Time) bool {
	return !meta.ExpiresAt.IsZero() && now.After(meta.ExpiresAt)
}

// isRetired reports whether a non-active key has passed its stored expiry or the current key_max_age. The age
// check also retires keys an earlier release stored with a longer lifetime than the configured maximum.
func isRetired(meta *KeyMetadata, now time.Time, maxAge time.Duration) bool {
	return isExpired(meta, now) || (!meta.CreatedAt.IsZero() && now.After(meta.CreatedAt.Add(maxAge)))
}

// keyMaxAge returns the effective maximum age of generated signing keys, including the config default.
func (m *Manager) keyMaxAge() time.Duration {
	return m.deps.Cfg.GetIDP().OIDC.GetKeyMaxAge()
}

// rotationInterval returns how often the active key is replaced. A configured interval that is not shorter than
// key_max_age would let the active key expire before its replacement, so rotation then happens at half the
// maximum age: the active key never expires, and retired keys stay verifiable for the other half.
func (m *Manager) rotationInterval() time.Duration {
	interval := m.deps.Cfg.GetIDP().OIDC.GetKeyRotationInterval()

	if maxAge := m.keyMaxAge(); interval >= maxAge {
		return maxAge / 2
	}

	return interval
}

// redisPrefix returns the Redis key prefix.
func (m *Manager) redisPrefix() string {
	return m.deps.Cfg.GetServer().GetRedis().GetPrefix()
}

// StartRotationJob starts a background job that periodically checks and rotates the signing key.
func (m *Manager) StartRotationJob(ctx context.Context) {
	if !m.deps.Cfg.GetIDP().OIDC.AutoKeyRotation {
		return
	}

	level.Info(m.deps.Logger).Log("msg", "starting OIDC key rotation background job")

	interval := m.rotationInterval()
	if configured := m.deps.Cfg.GetIDP().OIDC.GetKeyRotationInterval(); interval != configured {
		level.Warn(m.deps.Logger).Log(
			"msg", "OIDC key rotation interval is not shorter than key_max_age; rotating at half the maximum age",
			"key_rotation_interval", configured, "key_max_age", m.keyMaxAge(), "effective_interval", interval,
		)
	}

	ticker := time.NewTicker(interval)

	go func() {
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.RotateKeys(ctx)
			}
		}
	}()

	// Also run rotation check immediately on start
	go m.RotateKeys(ctx)
}

// RotateKeys checks if the active keys need rotation and generates new ones if necessary.
func (m *Manager) RotateKeys(ctx context.Context) {
	if !m.deps.Cfg.GetIDP().OIDC.AutoKeyRotation {
		return
	}

	m.rotateKeyType(ctx, RedisKeyOIDCActive, RedisKeyOIDCKeys, "RSA", m.GenerateNewKey)
	m.rotateKeyType(ctx, RedisKeyOIDCEdActive, RedisKeyOIDCEdKeys, "EdDSA", m.GenerateNewEdKey)

	// Cleanup old keys
	m.CleanupOldKeys(ctx)
}

// rotateKeyType checks and rotates a specific key type.
func (m *Manager) rotateKeyType(ctx context.Context, activeRedisKey, hashRedisKey, label string, generateFn func(context.Context) (string, error)) {
	prefix := m.redisPrefix()
	readCtx, cancel := m.redisReadContext(ctx)

	activeKID, err := m.deps.Redis.GetReadHandle().Get(readCtx, prefix+activeRedisKey).Result()

	cancel()

	if err != nil && !errors.Is(err, redis.Nil) {
		level.Error(m.deps.Logger).Log("msg", "failed to get active kid from Redis", "algorithm", label, "error", err)

		return
	}

	if activeKID != "" {
		sm := m.deps.Redis.GetSecurityManager()
		readCtx, cancel := m.redisReadContext(ctx)

		encryptedData, _ := m.deps.Redis.GetReadHandle().HGet(readCtx, prefix+hashRedisKey, activeKID).Result()

		cancel()

		meta, err := m.decryptMetadata(sm, encryptedData)
		if err == nil {
			if time.Since(meta.CreatedAt) < m.rotationInterval() {
				return
			}
		}
	}

	// Need rotation
	_, err = generateFn(ctx)
	if err != nil {
		level.Error(m.deps.Logger).Log("msg", "failed to rotate OIDC signing key", "algorithm", label, "error", err)
	} else {
		level.Info(m.deps.Logger).Log("msg", "OIDC signing key rotated successfully", "algorithm", label)
	}
}

// CleanupOldKeys removes expired keys from Redis.
func (m *Manager) CleanupOldKeys(ctx context.Context) {
	m.cleanupKeysInHash(ctx, RedisKeyOIDCKeys, RedisKeyOIDCActive)
	m.cleanupKeysInHash(ctx, RedisKeyOIDCEdKeys, RedisKeyOIDCEdActive)
}

// cleanupKeysInHash removes expired keys from a specific Redis hash.
func (m *Manager) cleanupKeysInHash(ctx context.Context, hashKey, activeKey string) {
	prefix := m.redisPrefix()
	readCtx, cancel := m.redisReadContext(ctx)

	redisKeys, err := m.deps.Redis.GetReadHandle().HGetAll(readCtx, prefix+hashKey).Result()

	cancel()

	if err != nil {
		return
	}

	readCtx, cancel = m.redisReadContext(ctx)
	activeKID, _ := m.deps.Redis.GetReadHandle().Get(readCtx, prefix+activeKey).Result()

	cancel()

	sm := m.deps.Redis.GetSecurityManager()
	now := time.Now()
	maxAge := m.keyMaxAge()

	for kid, encryptedData := range redisKeys {
		if kid == activeKID {
			continue
		}

		meta, err := m.decryptMetadata(sm, encryptedData)
		if err != nil {
			continue
		}

		if isRetired(meta, now, maxAge) {
			writeCtx, cancel := m.redisWriteContext(ctx)
			m.deps.Redis.GetWriteHandle().HDel(writeCtx, prefix+hashKey, kid)
			cancel()
			invalidateVerificationKeys()
			level.Info(m.deps.Logger).Log("msg", "cleaned up expired OIDC signing key", "kid", kid)
		}
	}
}
