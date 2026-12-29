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

package pluginapi

import (
	"context"
	"time"
)

// BackendAuthRequest is passed to backend password verification.
type BackendAuthRequest struct {
	Snapshot    RequestSnapshot
	Runtime     RuntimeContext
	Credentials CredentialProvider
	Username    string
}

// AccountListRequest is passed to backend account-list operations.
type AccountListRequest struct {
	Snapshot RequestSnapshot
	Runtime  RuntimeContext
	Username string
}

// AccountListResult describes accounts returned by a backend plugin.
type AccountListResult struct {
	Status   *StatusMessage
	Accounts []string
	Facts    []PolicyFact
}

// Backend verifies credentials and lists accounts for one backend component.
type Backend interface {
	Name() string
	VerifyPassword(context.Context, BackendAuthRequest) (BackendResult, error)
	ListAccounts(context.Context, AccountListRequest) (AccountListResult, error)
}

// PositivePasswordCacheBackend declares that successful password results depend only on
// credential and identity, remain valid for the operator TTL, and may skip VerifyPassword
// side effects on cache hits. Additional identity inputs require PositivePasswordCacheScopeBackend.
// The operator must also enable plugins.modules[].positive_password_cache.
type PositivePasswordCacheBackend interface {
	PositivePasswordCacheable() bool
}

// PositivePasswordCacheScopeBackend binds cache reuse to additional identity inputs, such
// as a tenant header used to resolve short usernames. The scope must be deterministic,
// side-effect-free and contain no secrets. It must include every additional input that
// can change the result. Returning false bypasses both positive caches for this request.
// The canonical account remains the Redis key; this scope guards reuse of that account.
// Implementations must also declare PositivePasswordCacheBackend and require operator
// opt-in. Live policy, time-dependent decisions and mandatory side effects are not cacheable.
type PositivePasswordCacheScopeBackend interface {
	PositivePasswordCacheScope(RequestSnapshot) (scope string, cacheable bool)
}

// TOTPBeginRequest starts a backend-owned TOTP registration flow.
type TOTPBeginRequest struct {
	Snapshot       RequestSnapshot
	Runtime        RuntimeContext
	IdempotencyKey string
	Username       string
}

// TOTPBeginResult returns backend-owned TOTP registration state.
type TOTPBeginResult struct {
	Status                *StatusMessage
	BackendServer         *BackendServerRef
	ExpiresAt             time.Time
	PendingRegistrationID string
	OTPAuthURL            string
}

// TOTPFinishRequest completes a backend-owned TOTP registration flow.
type TOTPFinishRequest struct {
	Snapshot              RequestSnapshot
	Runtime               RuntimeContext
	IdempotencyKey        string
	Username              string
	PendingRegistrationID string
	Code                  string
}

// TOTPFinishResult describes the result of completing TOTP registration.
type TOTPFinishResult struct {
	Status        *StatusMessage
	BackendServer *BackendServerRef
	Verified      bool
}

// TOTPVerifyRequest verifies a TOTP code against a backend.
type TOTPVerifyRequest struct {
	Snapshot RequestSnapshot
	Runtime  RuntimeContext
	Username string
	Code     string
}

// TOTPVerifyResult describes a TOTP verification result.
type TOTPVerifyResult struct {
	Status        *StatusMessage
	BackendServer *BackendServerRef
	Verified      bool
}

// TOTPDeleteRequest removes TOTP state from a backend.
type TOTPDeleteRequest struct {
	Snapshot       RequestSnapshot
	Runtime        RuntimeContext
	IdempotencyKey string
	Username       string
}

// TOTPBackend is implemented by backends that own TOTP operations.
type TOTPBackend interface {
	BeginTOTP(context.Context, TOTPBeginRequest) (TOTPBeginResult, error)
	FinishTOTP(context.Context, TOTPFinishRequest) (TOTPFinishResult, error)
	VerifyTOTP(context.Context, TOTPVerifyRequest) (TOTPVerifyResult, error)
	DeleteTOTP(context.Context, TOTPDeleteRequest) error
}

// RecoveryCodeGenerateRequest asks a backend to generate recovery codes.
type RecoveryCodeGenerateRequest struct {
	Snapshot       RequestSnapshot
	Runtime        RuntimeContext
	IdempotencyKey string
	Username       string
	Count          uint32
}

// RecoveryCodeGenerateResult returns newly generated recovery codes.
type RecoveryCodeGenerateResult struct {
	Status        *StatusMessage
	BackendServer *BackendServerRef
	Codes         []string
}

// RecoveryCodeUseRequest asks a backend to consume one recovery code.
type RecoveryCodeUseRequest struct {
	Snapshot       RequestSnapshot
	Runtime        RuntimeContext
	IdempotencyKey string
	Username       string
	Code           string
}

// RecoveryCodeUseResult describes recovery-code consumption.
type RecoveryCodeUseResult struct {
	Status        *StatusMessage
	BackendServer *BackendServerRef
	Valid         bool
	Remaining     int
}

// RecoveryCodeDeleteRequest asks a backend to remove recovery codes.
type RecoveryCodeDeleteRequest struct {
	Snapshot       RequestSnapshot
	Runtime        RuntimeContext
	IdempotencyKey string
	Username       string
}

// RecoveryCodeBackend is implemented by backends that own TOTP recovery codes.
type RecoveryCodeBackend interface {
	GenerateRecoveryCodes(context.Context, RecoveryCodeGenerateRequest) (RecoveryCodeGenerateResult, error)
	UseRecoveryCode(context.Context, RecoveryCodeUseRequest) (RecoveryCodeUseResult, error)
	DeleteRecoveryCodes(context.Context, RecoveryCodeDeleteRequest) error
}

// WebAuthnCredential carries API-level WebAuthn credential metadata.
type WebAuthnCredential struct {
	LastUsed      time.Time
	ID            []byte
	PublicKey     []byte
	Transports    []string
	AAGUID        string
	Attestation   string
	Authenticator string
	// Name is the device name the user gave the credential in the self-service portal.
	Name string
	// RPID is the WebAuthn relying party ID the credential was registered for. Store it with the credential and
	// return it unchanged; it is empty for credentials stored before Nauthilus recorded it.
	RPID           string
	SignCount      uint32
	BackupState    bool
	BackupEligible bool
}

// WebAuthnListRequest asks a backend for WebAuthn credentials.
type WebAuthnListRequest struct {
	Snapshot RequestSnapshot
	Runtime  RuntimeContext
	Username string
}

// WebAuthnListResult returns WebAuthn credentials.
type WebAuthnListResult struct {
	Status        *StatusMessage
	BackendServer *BackendServerRef
	Credentials   []WebAuthnCredential
}

// WebAuthnSaveRequest asks a backend to save one WebAuthn credential.
type WebAuthnSaveRequest struct {
	Snapshot   RequestSnapshot
	Runtime    RuntimeContext
	Username   string
	Credential WebAuthnCredential
}

// WebAuthnUpdateRequest asks a backend to replace one WebAuthn credential.
type WebAuthnUpdateRequest struct {
	Snapshot      RequestSnapshot
	Runtime       RuntimeContext
	Username      string
	OldCredential WebAuthnCredential
	NewCredential WebAuthnCredential
}

// WebAuthnDeleteRequest asks a backend to delete one WebAuthn credential.
type WebAuthnDeleteRequest struct {
	Snapshot     RequestSnapshot
	Runtime      RuntimeContext
	Username     string
	CredentialID []byte
}

// WebAuthnBackend is implemented by backends that own WebAuthn credentials.
type WebAuthnBackend interface {
	ListWebAuthnCredentials(context.Context, WebAuthnListRequest) (WebAuthnListResult, error)
	SaveWebAuthnCredential(context.Context, WebAuthnSaveRequest) error
	UpdateWebAuthnCredential(context.Context, WebAuthnUpdateRequest) error
	DeleteWebAuthnCredential(context.Context, WebAuthnDeleteRequest) error
}

// PublicMFAStateRequest asks a backend for public MFA metadata.
type PublicMFAStateRequest struct {
	Snapshot        RequestSnapshot
	Runtime         RuntimeContext
	Username        string
	IncludeWebAuthn bool
}

// PublicMFAStateResult contains public MFA metadata safe for identity edges.
type PublicMFAStateResult struct {
	Status              *StatusMessage
	BackendServer       *BackendServerRef
	WebAuthnCredentials []WebAuthnCredential
	RecoveryCodeCount   int
	HasTOTP             bool
	HasWebAuthn         bool
}

// PublicMFAStateBackend is implemented by backends that can read public MFA state.
type PublicMFAStateBackend interface {
	PublicMFAState(context.Context, PublicMFAStateRequest) (PublicMFAStateResult, error)
}

// AppPasswordAccount names the account whose app passwords a backend reads or changes.
type AppPasswordAccount struct {
	// Username is the login name of the request.
	Username string

	// Account is the canonical account name, if Nauthilus knows it.
	Account string

	// UniqueUserID binds the operation to one identity, if Nauthilus knows such an ID.
	UniqueUserID string
}

// AppPasswordListRequest asks a backend for the stored app password records of one account.
type AppPasswordListRequest struct {
	Snapshot RequestSnapshot
	Runtime  RuntimeContext
	Account  AppPasswordAccount

	// Login is set while an app password is checked. The backend then returns records only if the account may log in,
	// because VerifyPassword does not check a password for this login.
	Login bool
}

// AppPasswordListResult returns the records exactly as they were stored.
type AppPasswordListResult struct {
	Records []string
}

// AppPasswordAddRequest stores one record. Storing a record that already exists must succeed without a change.
type AppPasswordAddRequest struct {
	Snapshot RequestSnapshot
	Runtime  RuntimeContext
	Account  AppPasswordAccount
	Record   string
}

// AppPasswordDeleteRequest deletes the given records. Records that no longer exist are ignored.
type AppPasswordDeleteRequest struct {
	Snapshot RequestSnapshot
	Runtime  RuntimeContext
	Account  AppPasswordAccount
	Records  []string
}

// AppPasswordBackend is implemented by backends that store app passwords. Records are opaque text: Nauthilus creates
// and checks them, and they contain a hash, never the password.
type AppPasswordBackend interface {
	ListAppPasswords(context.Context, AppPasswordListRequest) (AppPasswordListResult, error)
	AddAppPassword(context.Context, AppPasswordAddRequest) error
	DeleteAppPasswords(context.Context, AppPasswordDeleteRequest) error
}
