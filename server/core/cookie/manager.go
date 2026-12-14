// Copyright (C) 2025 Christian Rößner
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

// Package cookie provides secure encrypted cookie management for storing
// sensitive session data in a single encrypted browser cookie.
package cookie

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/gob"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
)

const (
	cookieMetaMaxAgeKey                 = "__nauthilus_meta_max_age"
	webAuthnCeremonyCookieMaxAgeSeconds = 5 * 60
)

func init() {
	// Register types that will be stored in the cookie map.
	gob.Register(map[string]any{})
	gob.Register([]string{})
	gob.Register([]byte{})
	gob.Register(time.Time{})
	gob.Register(time.Duration(0))
}

// Manager defines the interface for secure cookie storage operations.
// All session data is stored in a single encrypted cookie.
type Manager interface {
	// Set stores a key-value pair in the cookie data.
	Set(key string, value any)

	// Get retrieves a value by key from the cookie data.
	// Returns nil and false if the key does not exist.
	Get(key string) (any, bool)

	// Delete removes a key from the cookie data.
	Delete(key string)

	// Clear removes all data from the cookie.
	Clear()

	// Save persists the encrypted cookie to the response.
	Save(ctx *gin.Context) error

	// Load reads and decrypts the cookie from the request.
	// If the cookie does not exist or cannot be decoded, it initializes empty data.
	Load(ctx *gin.Context) error

	// GetString retrieves a string value by key, returning the default if not found or wrong type.
	GetString(key string, defaultValue string) string

	// GetInt retrieves an int value by key, returning the default if not found or wrong type.
	GetInt(key string, defaultValue int) int

	// GetInt64 retrieves an int64 value by key, returning the default if not found or wrong type.
	GetInt64(key string, defaultValue int64) int64

	// GetUint8 retrieves a uint8 value by key, returning the default if not found or wrong type.
	GetUint8(key string, defaultValue uint8) uint8

	// GetBool retrieves a bool value by key, returning the default if not found or wrong type.
	GetBool(key string, defaultValue bool) bool

	// GetStringSlice retrieves a []string value by key, returning the default if not found or wrong type.
	GetStringSlice(key string, defaultValue []string) []string

	// GetDuration retrieves a time.Duration value by key, returning the default if not found or wrong type.
	GetDuration(key string, defaultValue time.Duration) time.Duration

	// GetBytes retrieves a []byte value by key, returning the default if not found or wrong type.
	GetBytes(key string, defaultValue []byte) []byte

	// Debug logs the current cookie data with sensitive values masked.
	Debug(ctx *gin.Context, logger *slog.Logger, msg string)

	// HasKey checks if a key exists in the cookie data.
	HasKey(key string) bool

	// SetMaxAge sets the maximum age of the cookie in seconds.
	SetMaxAge(maxAge int)

	// ComputeHMAC returns an HMAC-SHA256 tag for the given data using the codec's auth key.
	// Used for defense-in-depth integrity checks on security-critical session values.
	ComputeHMAC(data []byte) []byte
}

// WebAuthnCeremonyReferenceState is the browser's dedicated reference plus any
// legacy primary-cookie remnant that must only be inspected for cleanup.
type WebAuthnCeremonyReferenceState struct {
	Dedicated string
	Legacy    string
}

// WebAuthnCeremonyReferenceStateManager exposes both browser representations
// without making the legacy representation available through Manager.Get.
type WebAuthnCeremonyReferenceStateManager interface {
	WebAuthnCeremonyReferenceState() WebAuthnCeremonyReferenceState
}

// SecureManager implements Manager using ChaCha20-Poly1305 for encryption.
type SecureManager struct {
	codec      *SecureCodec
	cfg        config.File
	cookieName string
	data       map[string]any
	path       string
	maxAge     int
	revision   uint64
	savedAt    uint64
	hadCookie  bool
	hasSaved   bool
	env        config.Environment
}

const maxSecureCookieHeaderBytes = 3800

// sensitiveKeys lists keys whose values should be masked in debug output unless developer mode is enabled.
var sensitiveKeys = map[string]bool{
	"totp_secret":               true,
	"totp_url":                  true,
	"totp_pending_registration": true,
	"totp_operation_id":         true,
	"auth_result":               true,
	"auth_result_hmac":          true,
	"idp_auth_outcome":          true,
	"idp_auth_outcome_hmac":     true,
	"password":                  true,
	"secret":                    true,
	"remote_backend_ref_token":  true,
	"recovery_codes":            true,
	"recovery_operation_id":     true,
}

// NewSecureManager creates a new encrypted cookie manager.
// The secret is used to derive encryption and authentication keys via SHA256.
// The cfg parameter provides access to debug module configuration.
func NewSecureManager(secret []byte, cookieName string, cfg config.File, env config.Environment) *SecureManager {
	codec := NewSecureCodec(secret)

	return &SecureManager{
		codec:      codec,
		cfg:        cfg,
		cookieName: cookieName,
		data:       make(map[string]any),
		path:       "/",
		maxAge:     0, // Session cookie by default
		env:        env,
	}
}

// Set stores a key-value pair in the cookie data.
func (m *SecureManager) Set(key string, value any) {
	m.data[key] = value
	m.revision++
}

// Get retrieves a value by key from the cookie data.
func (m *SecureManager) Get(key string) (any, bool) {
	val, ok := m.data[key]

	return val, ok
}

// Delete removes a key from the cookie data.
func (m *SecureManager) Delete(key string) {
	delete(m.data, key)
	m.revision++
}

// Clear removes all data from the cookie.
func (m *SecureManager) Clear() {
	m.data = make(map[string]any)
	m.revision++
}

// Save persists the encrypted cookie to the response.
func (m *SecureManager) Save(ctx *gin.Context) error {
	if m.hasSaved && m.savedAt == m.revision {
		return nil
	}

	secure := util.ShouldSetSecureCookie()

	// If no user-visible session data exists, don't create a new cookie.
	// When a cookie existed on request (or an explicit delete was requested),
	// emit a deletion cookie to remove stale state client-side.
	if m.maxAge < 0 || !m.hasUserData() {
		if m.hadCookie || m.maxAge < 0 {
			http.SetCookie(ctx.Writer, &http.Cookie{
				Name:     m.cookieName,
				Value:    "",
				Path:     m.path,
				MaxAge:   -1,
				Secure:   secure,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
			m.hadCookie = false
		}

		m.markSaved()

		return nil
	}

	encoded, err := m.codec.Encode(m.cookieName, m.data)
	if err != nil {
		return fmt.Errorf("failed to encode cookie: %w", err)
	}

	responseCookie := &http.Cookie{
		Name:     m.cookieName,
		Value:    encoded,
		Path:     m.path,
		MaxAge:   m.maxAge,
		Secure:   secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}

	if len(responseCookie.String()) > maxSecureCookieHeaderBytes {
		slog.Default().Warn("secure session cookie exceeds supported size limit",
			"cookie_bytes", len(responseCookie.String()),
			"limit_bytes", maxSecureCookieHeaderBytes,
		)

		return fmt.Errorf("secure session cookie exceeds supported size limit (%d bytes)", maxSecureCookieHeaderBytes)
	}

	http.SetCookie(ctx.Writer, responseCookie)

	m.hadCookie = true

	if m.cookieName == definitions.WebAuthnCeremonyCookieName {
		stats.GetMetrics().GetWebAuthnCeremonyReferenceCookieBytes().Observe(float64(len(responseCookie.String())))
	}

	m.markSaved()

	return nil
}

// markSaved records the session revision emitted by the current response.
func (m *SecureManager) markSaved() {
	m.savedAt = m.revision
	m.hasSaved = true
}

// Load reads and decrypts the cookie from the request.
func (m *SecureManager) Load(ctx *gin.Context) error {
	m.revision = 0
	m.savedAt = 0
	m.hasSaved = false

	cookies := ctx.Request.CookiesNamed(m.cookieName)
	if len(cookies) == 0 {
		m.hadCookie = false
		// No cookie exists, start with empty data.
		m.data = make(map[string]any)

		return nil
	}

	m.hadCookie = true

	for _, cookie := range cookies {
		var data map[string]any

		if err := m.codec.Decode(m.cookieName, cookie.Value, &data); err != nil {
			continue
		}

		m.data = data
		m.restoreCookieMeta()

		return nil
	}

	// All matching cookies are invalid, tampered, or expired; start fresh.
	m.data = make(map[string]any)

	return nil
}

// GetString retrieves a string value by key, returning the default if not found or wrong type.
func (m *SecureManager) GetString(key string, defaultValue string) string {
	val, ok := m.data[key]
	if !ok {
		return defaultValue
	}

	if s, ok := val.(string); ok {
		return s
	}

	return defaultValue
}

// GetInt retrieves an int value by key, returning the default if not found or wrong type.
// Returns defaultValue if the stored int64 value would overflow the int type.
func (m *SecureManager) GetInt(key string, defaultValue int) int {
	val, ok := m.data[key]
	if !ok {
		return defaultValue
	}

	switch v := val.(type) {
	case int:
		return v
	case int64:
		if v >= math.MinInt && v <= math.MaxInt {
			return int(v)
		}

		return defaultValue
	case int32:
		return int(v)
	default:
		return defaultValue
	}
}

// GetInt64 retrieves an int64 value by key, returning the default if not found or wrong type.
func (m *SecureManager) GetInt64(key string, defaultValue int64) int64 {
	val, ok := m.data[key]
	if !ok {
		return defaultValue
	}

	switch v := val.(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case int32:
		return int64(v)
	default:
		return defaultValue
	}
}

// GetUint8 retrieves a uint8 value by key, returning the default if not found or wrong type.
func (m *SecureManager) GetUint8(key string, defaultValue uint8) uint8 {
	val, ok := m.data[key]
	if !ok {
		return defaultValue
	}

	switch v := val.(type) {
	case uint8:
		return v
	case int:
		if v >= 0 && v <= 255 {
			return uint8(v)
		}

		return defaultValue
	case int64:
		if v >= 0 && v <= 255 {
			return uint8(v)
		}

		return defaultValue
	default:
		return defaultValue
	}
}

// GetBool retrieves a bool value by key, returning the default if not found or wrong type.
func (m *SecureManager) GetBool(key string, defaultValue bool) bool {
	val, ok := m.data[key]
	if !ok {
		return defaultValue
	}

	if b, ok := val.(bool); ok {
		return b
	}

	return defaultValue
}

// GetStringSlice retrieves a []string value by key, returning the default if not found or wrong type.
func (m *SecureManager) GetStringSlice(key string, defaultValue []string) []string {
	val, ok := m.data[key]
	if !ok {
		return defaultValue
	}

	if s, ok := val.([]string); ok {
		return s
	}

	return defaultValue
}

// GetDuration retrieves a time.Duration value by key, returning the default if not found or wrong type.
func (m *SecureManager) GetDuration(key string, defaultValue time.Duration) time.Duration {
	val, ok := m.data[key]
	if !ok {
		return defaultValue
	}

	switch v := val.(type) {
	case time.Duration:
		return v
	case int64:
		return time.Duration(v)
	case int:
		return time.Duration(v)
	default:
		return defaultValue
	}
}

// GetBytes retrieves a []byte value by key, returning the default if not found or wrong type.
func (m *SecureManager) GetBytes(key string, defaultValue []byte) []byte {
	val, ok := m.data[key]
	if !ok {
		return defaultValue
	}

	if b, ok := val.([]byte); ok {
		return b
	}

	return defaultValue
}

// Debug logs the current cookie data with sensitive values masked.
func (m *SecureManager) Debug(ctx *gin.Context, logger *slog.Logger, msg string) {
	if logger == nil || m.cfg == nil {
		return
	}

	devMode := m.env != nil && m.env.GetDevMode()
	masked := m.maskSensitiveValues(devMode)

	util.DebugModule(
		ctx.Request.Context(),
		m.cfg,
		logger,
		definitions.DbgCookie,
		"msg", msg,
		"cookie_data", fmt.Sprintf("%v", masked),
	)
}

// maskSensitiveValues returns a copy of the data map with sensitive values masked.
func (m *SecureManager) maskSensitiveValues(devMode bool) map[string]any {
	result := make(map[string]any, len(m.data))

	for k, v := range m.data {
		if m.isInternalKey(k) {
			continue
		}

		if !devMode && m.isSensitiveKey(k) {
			result[k] = secret.Redacted
		} else {
			result[k] = v
		}
	}

	return result
}

// isSensitiveKey checks if a key should be masked in debug output.
func (m *SecureManager) isSensitiveKey(key string) bool {
	lowerKey := strings.ToLower(key)

	if sensitiveKeys[lowerKey] {
		return true
	}

	// Check for partial matches.
	for sensitive := range sensitiveKeys {
		if strings.Contains(lowerKey, sensitive) {
			return true
		}
	}

	return false
}

// SetMaxAge sets the maximum age of the cookie in seconds.
// Use 0 for session cookies, negative values to delete.
// This also updates the codec's maxAge to ensure the internal timestamp
// validation is consistent with the browser cookie lifetime.
func (m *SecureManager) SetMaxAge(maxAge int) {
	m.maxAge = maxAge
	m.codec.SetMaxAge(maxAge)
	m.revision++

	if maxAge > 0 {
		m.data[cookieMetaMaxAgeKey] = maxAge

		return
	}

	delete(m.data, cookieMetaMaxAgeKey)
}

// SetPath sets the cookie path.
func (m *SecureManager) SetPath(path string) {
	m.path = path
	m.revision++
}

// HasKey checks if a key exists in the cookie data.
func (m *SecureManager) HasKey(key string) bool {
	_, ok := m.data[key]

	return ok
}

// Keys returns all keys currently stored in the cookie.
func (m *SecureManager) Keys() []string {
	keys := make([]string, 0, len(m.data))

	for k := range m.data {
		if m.isInternalKey(k) {
			continue
		}

		keys = append(keys, k)
	}

	return keys
}

func (m *SecureManager) restoreCookieMeta() {
	maxAge := m.GetInt(cookieMetaMaxAgeKey, 0)
	if maxAge > 0 {
		m.maxAge = maxAge
		m.codec.SetMaxAge(maxAge)

		return
	}

	delete(m.data, cookieMetaMaxAgeKey)
}

func (m *SecureManager) isInternalKey(key string) bool {
	return key == cookieMetaMaxAgeKey
}

func (m *SecureManager) hasUserData() bool {
	for key := range m.data {
		if !m.isInternalKey(key) {
			return true
		}
	}

	return false
}

// ComputeHMAC returns an HMAC-SHA256 tag for the given data using the codec's auth key.
func (m *SecureManager) ComputeHMAC(data []byte) []byte {
	mac := hmac.New(sha256.New, m.codec.authKey)
	mac.Write(data)

	return mac.Sum(nil)
}

// Compile-time interface verification.
var _ Manager = (*SecureManager)(nil)

// Middleware creates a gin middleware that loads the secure data cookie at the start
// of the request and saves it after the handler chain completes.
// The CookieManager is stored in the gin.Context under CtxSecureDataKey.
func Middleware(secret []byte, cfg config.File, env config.Environment) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		mgr := newBrowserSessionManager(secret, cfg, env)
		writer := newDeferredHeaderWriter(ctx.Writer, func() error {
			return mgr.Save(ctx)
		})
		ctx.Writer = writer

		// Load existing cookie data.
		_ = mgr.Load(ctx)

		// Store manager in context for handler access.
		ctx.Set(definitions.CtxSecureDataKey, mgr)

		// Process request.
		ctx.Next()

		// Save cookie before the first response header is committed. A handler
		// without a response body still reaches this explicit finalization path.
		if err := writer.commit(); err != nil && !writer.Written() {
			writer.failClosed()
		}
	}
}

// browserSessionManager keeps the primary session and the canonical WebAuthn
// reference in independently encrypted cookies while preserving the Manager contract.
type browserSessionManager struct {
	primary  Manager
	ceremony Manager
}

// newBrowserSessionManager constructs the ordered primary and ceremony managers.
func newBrowserSessionManager(secret []byte, cfg config.File, env config.Environment) *browserSessionManager {
	ceremony := NewSecureManager(secret, definitions.WebAuthnCeremonyCookieName, cfg, env)
	ceremony.SetMaxAge(webAuthnCeremonyCookieMaxAgeSeconds)

	return &browserSessionManager{
		primary:  NewSecureManager(secret, definitions.SecureDataCookieName, cfg, env),
		ceremony: ceremony,
	}
}

// Set stores ceremony references only in the dedicated manager.
func (m *browserSessionManager) Set(key string, value any) {
	if key == definitions.SessionKeyWebAuthnCeremony {
		m.primary.Delete(key)
		m.ceremony.Set(key, value)

		return
	}

	m.primary.Set(key, value)
}

// Get returns ceremony references only from the canonical dedicated cookie.
func (m *browserSessionManager) Get(key string) (any, bool) {
	if key == definitions.SessionKeyWebAuthnCeremony {
		return m.ceremony.Get(key)
	}

	return m.primary.Get(key)
}

// Delete removes ceremony references from both browser representations.
func (m *browserSessionManager) Delete(key string) {
	m.primary.Delete(key)

	if key == definitions.SessionKeyWebAuthnCeremony {
		m.ceremony.Delete(key)
	}
}

// Clear removes both primary session state and the dedicated ceremony reference.
func (m *browserSessionManager) Clear() {
	m.primary.Clear()
	m.ceremony.Clear()
}

// Save persists the primary manager before the dedicated ceremony manager.
func (m *browserSessionManager) Save(ctx *gin.Context) error {
	if err := m.primary.Save(ctx); err != nil {
		return err
	}

	return m.ceremony.Save(ctx)
}

// Load reads the primary and dedicated cookies so legacy remnants can be purged.
func (m *browserSessionManager) Load(ctx *gin.Context) error {
	if err := m.primary.Load(ctx); err != nil {
		return err
	}

	return m.ceremony.Load(ctx)
}

// GetString returns a dedicated ceremony value or a primary non-ceremony value.
func (m *browserSessionManager) GetString(key string, defaultValue string) string {
	value, ok := m.Get(key)
	if !ok {
		return defaultValue
	}

	result, ok := value.(string)
	if !ok {
		return defaultValue
	}

	return result
}

// GetInt delegates non-ceremony integer values to the primary manager.
func (m *browserSessionManager) GetInt(key string, defaultValue int) int {
	return m.primary.GetInt(key, defaultValue)
}

// GetInt64 delegates non-ceremony integer values to the primary manager.
func (m *browserSessionManager) GetInt64(key string, defaultValue int64) int64 {
	return m.primary.GetInt64(key, defaultValue)
}

// GetUint8 delegates non-ceremony integer values to the primary manager.
func (m *browserSessionManager) GetUint8(key string, defaultValue uint8) uint8 {
	return m.primary.GetUint8(key, defaultValue)
}

// GetBool delegates non-ceremony boolean values to the primary manager.
func (m *browserSessionManager) GetBool(key string, defaultValue bool) bool {
	return m.primary.GetBool(key, defaultValue)
}

// GetStringSlice delegates non-ceremony string slices to the primary manager.
func (m *browserSessionManager) GetStringSlice(key string, defaultValue []string) []string {
	return m.primary.GetStringSlice(key, defaultValue)
}

// GetDuration delegates non-ceremony durations to the primary manager.
func (m *browserSessionManager) GetDuration(key string, defaultValue time.Duration) time.Duration {
	return m.primary.GetDuration(key, defaultValue)
}

// GetBytes delegates non-ceremony byte slices to the primary manager.
func (m *browserSessionManager) GetBytes(key string, defaultValue []byte) []byte {
	return m.primary.GetBytes(key, defaultValue)
}

// Debug logs only primary data so opaque ceremony references are never exposed.
func (m *browserSessionManager) Debug(ctx *gin.Context, logger *slog.Logger, msg string) {
	m.primary.Debug(ctx, logger, msg)
}

// HasKey checks only the canonical dedicated representation for ceremony state.
func (m *browserSessionManager) HasKey(key string) bool {
	if key == definitions.SessionKeyWebAuthnCeremony {
		return m.ceremony.HasKey(key)
	}

	return m.primary.HasKey(key)
}

// SetMaxAge keeps the ceremony lifetime fixed except during explicit deletion.
func (m *browserSessionManager) SetMaxAge(maxAge int) {
	m.primary.SetMaxAge(maxAge)

	if maxAge < 0 {
		m.ceremony.SetMaxAge(maxAge)
	}
}

// ComputeHMAC preserves the primary session integrity contract.
func (m *browserSessionManager) ComputeHMAC(data []byte) []byte {
	return m.primary.ComputeHMAC(data)
}

// WebAuthnCeremonyReferenceState separates the canonical dedicated reference
// from a legacy primary-cookie remnant that callers may purge but never consume.
func (m *browserSessionManager) WebAuthnCeremonyReferenceState() WebAuthnCeremonyReferenceState {
	return WebAuthnCeremonyReferenceState{
		Dedicated: m.ceremony.GetString(definitions.SessionKeyWebAuthnCeremony, ""),
		Legacy:    m.primary.GetString(definitions.SessionKeyWebAuthnCeremony, ""),
	}
}

var _ Manager = (*browserSessionManager)(nil)
var _ WebAuthnCeremonyReferenceStateManager = (*browserSessionManager)(nil)

// deferredHeaderWriter persists session state before Gin commits a response.
type deferredHeaderWriter struct {
	gin.ResponseWriter
	beforeCommit func() error
	committed    bool
	commitErr    error
}

// newDeferredHeaderWriter wraps one response with a one-time pre-commit hook.
func newDeferredHeaderWriter(writer gin.ResponseWriter, beforeCommit func() error) *deferredHeaderWriter {
	return &deferredHeaderWriter{ResponseWriter: writer, beforeCommit: beforeCommit}
}

// commit executes the session save exactly once.
func (w *deferredHeaderWriter) commit() error {
	if w == nil {
		return nil
	}

	if w.committed {
		return w.commitErr
	}

	w.committed = true
	if w.beforeCommit == nil {
		return nil
	}

	w.commitErr = w.beforeCommit()

	return w.commitErr
}

// failClosed commits an internal error without preserving redirect headers.
func (w *deferredHeaderWriter) failClosed() {
	if w == nil || w.ResponseWriter == nil {
		return
	}

	w.ResponseWriter.Header().Del("Location")

	if !w.Written() {
		w.ResponseWriter.WriteHeader(http.StatusInternalServerError)
		w.ResponseWriter.WriteHeaderNow()
	}
}

// WriteHeader delegates buffered status selection to Gin. Session state is
// persisted only when the response is actually committed.
func (w *deferredHeaderWriter) WriteHeader(code int) {
	if w.commitErr != nil {
		return
	}

	w.ResponseWriter.WriteHeader(code)
}

// Write persists session state before writing a response body.
func (w *deferredHeaderWriter) Write(data []byte) (int, error) {
	if err := w.commit(); err != nil {
		w.failClosed()

		return 0, err
	}

	return w.ResponseWriter.Write(data)
}

// WriteString persists session state before writing a string response body.
func (w *deferredHeaderWriter) WriteString(value string) (int, error) {
	if err := w.commit(); err != nil {
		w.failClosed()

		return 0, err
	}

	return w.ResponseWriter.WriteString(value)
}

// WriteHeaderNow persists session state before forcing response headers out.
func (w *deferredHeaderWriter) WriteHeaderNow() {
	if err := w.commit(); err != nil {
		w.failClosed()

		return
	}

	w.ResponseWriter.WriteHeaderNow()
}

// Flush persists session state before flushing a streaming response.
func (w *deferredHeaderWriter) Flush() {
	if err := w.commit(); err != nil {
		w.failClosed()
	}

	w.ResponseWriter.Flush()
}

// GetManager retrieves the CookieManager from the gin.Context.
// Returns nil if the middleware was not applied.
func GetManager(ctx *gin.Context) Manager {
	if v, exists := ctx.Get(definitions.CtxSecureDataKey); exists {
		if mgr, ok := v.(Manager); ok {
			return mgr
		}
	}

	return nil
}

// MustGetManager retrieves the CookieManager from the gin.Context.
// Panics if the middleware was not applied.
func MustGetManager(ctx *gin.Context) Manager {
	mgr := GetManager(ctx)
	if mgr == nil {
		panic("cookie.MustGetManager: CookieManager not found in context; ensure cookie.Middleware is applied")
	}

	return mgr
}
