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

// Package definitions provides definitions functionality.
package definitions

import "time"

// Cookie names for HTTP cookies stored in the browser.
const (
	// SecureDataCookieName is the name of the encrypted secure data cookie.
	// This is the primary cookie used for all session data storage.
	SecureDataCookieName = "nauthilus_secure_data"

	// WebAuthnCeremonyCookieName is the encrypted cookie dedicated to one opaque ceremony reference.
	WebAuthnCeremonyCookieName = "nauthilus_webauthn_ceremony"

	// LanguageCookieName is the name of the plain language preference cookie.
	// It stores only the selected language tag (e.g. "en", "de").
	LanguageCookieName = "nauthilus_lang"

	// LastMFAMethodCookieName is the plain preference cookie that remembers the last verified second factor
	// (totp, webauthn or recovery) so that the MFA selection page can recommend it.
	LastMFAMethodCookieName = "last_mfa_method"

	// DevCookieName is the name of the cookie used by the DevUI for development purposes.
	DevCookieName = "nauthilus_dev"

	// DevCookieSecret is the static secret used for the DevUI cookie.
	// This is intentionally a simple static value as DevUI is only for development.
	DevCookieSecret = "nauthilus-dev-secret-key-32bytes!"
)

// Session keys used within the encrypted session/cookie storage.
// These keys identify values stored in the session, not separate browser cookies.
const (
	// SessionKeyAccount refers to the user's account identifier.
	SessionKeyAccount = "account"

	// SessionKeyHaveTOTP indicates whether the user already has a TOTP secret.
	SessionKeyHaveTOTP = "already_have_totp"

	// SessionKeyHaveWebAuthn indicates whether the user already has a WebAuthn credential.
	SessionKeyHaveWebAuthn = "already_have_webauthn"

	// SessionKeyHaveRecoveryCodes indicates whether the user already has recovery codes.
	SessionKeyHaveRecoveryCodes = "already_have_recovery_codes"

	// SessionKeyTOTPURL holds the otpauth:// URL during TOTP registration.
	SessionKeyTOTPURL = "totp_url"

	// SessionKeyUserBackend records which backend authenticated the user (e.g. LDAP/Lua).
	SessionKeyUserBackend = "user_backend"

	// SessionKeyUserBackendName is the logical name of the user backend.
	SessionKeyUserBackendName = "user_backend_name"

	// SessionKeyRemoteBackendRefType stores the authority-backed backend type echo.
	SessionKeyRemoteBackendRefType = "remote_backend_ref_type"

	// SessionKeyRemoteBackendRefName stores the authority-backed backend name echo.
	SessionKeyRemoteBackendRefName = "remote_backend_ref_name"

	// SessionKeyRemoteBackendRefProtocol stores the authority-backed backend protocol echo.
	SessionKeyRemoteBackendRefProtocol = "remote_backend_ref_protocol"

	// SessionKeyRemoteBackendRefAuthority stores the issuing authority name.
	SessionKeyRemoteBackendRefAuthority = "remote_backend_ref_authority"

	// SessionKeyRemoteBackendRefToken stores the opaque authority backend-reference token.
	SessionKeyRemoteBackendRefToken = "remote_backend_ref_token"

	// SessionKeyMFAFactorRemoteBackendRefType stores the factor account authority-backed backend type echo.
	SessionKeyMFAFactorRemoteBackendRefType = "mfa_factor_remote_backend_ref_type"

	// SessionKeyMFAFactorRemoteBackendRefName stores the factor account authority-backed backend name echo.
	SessionKeyMFAFactorRemoteBackendRefName = "mfa_factor_remote_backend_ref_name"

	// SessionKeyMFAFactorRemoteBackendRefProtocol stores the factor account authority-backed backend protocol echo.
	SessionKeyMFAFactorRemoteBackendRefProtocol = "mfa_factor_remote_backend_ref_protocol"

	// SessionKeyMFAFactorRemoteBackendRefAuthority stores the factor account issuing authority name.
	SessionKeyMFAFactorRemoteBackendRefAuthority = "mfa_factor_remote_backend_ref_authority"

	// SessionKeyMFAFactorRemoteBackendRefToken stores the factor account opaque authority backend-reference token.
	SessionKeyMFAFactorRemoteBackendRefToken = "mfa_factor_remote_backend_ref_token"

	// SessionKeyUniqueUserID stores a backend-specific unique user identifier.
	SessionKeyUniqueUserID = "unique_userid"

	// SessionKeyDisplayName stores a human-friendly display name for the user.
	SessionKeyDisplayName = "display_name"

	// SessionKeyLang is deprecated and kept only for cleanup of old session data.
	// New language persistence uses LanguageCookieName exclusively.
	SessionKeyLang = "lang"

	// SessionKeyUsername stores the supplied username during the login flow.
	SessionKeyUsername = "username"

	// SessionKeyMFAAccount stores the canonical account that becomes the final session after MFA succeeds.
	SessionKeyMFAAccount = "mfa_account"

	// SessionKeyMFADisplayName stores the canonical display name that becomes the final session after MFA succeeds.
	SessionKeyMFADisplayName = "mfa_display_name"

	// SessionKeyMFAFactorAccount stores the account whose MFA factor is verified.
	SessionKeyMFAFactorAccount = "mfa_factor_account"

	// SessionKeyMFAFactorUniqueUserID stores the unique identifier whose WebAuthn factor is verified.
	SessionKeyMFAFactorUniqueUserID = "mfa_factor_unique_userid"

	// SessionKeyMFAFactorDisplayName stores the display name for the account whose MFA factor is verified.
	SessionKeyMFAFactorDisplayName = "mfa_factor_display_name"

	// SessionKeyAuthResult stores the authentication outcome (uint8 AuthResult).
	SessionKeyAuthResult = "auth_result"

	// SessionKeyAuthResultHMAC stores the HMAC-SHA256 integrity tag for the auth result.
	// Binds auth_result to username and timestamp to prevent internal tampering.
	SessionKeyAuthResultHMAC = "auth_result_hmac"

	// SessionKeyLoginError stores a login error message to be displayed on the login page.
	// Used when redirecting back to /login after MFA verification fails due to wrong initial credentials.
	SessionKeyLoginError = "login_error"

	// SessionKeyIDPAuthStatusMessage stores the fallback text for a policy-selected IDP auth failure.
	SessionKeyIDPAuthStatusMessage = "idp_auth_status_message"

	// SessionKeyIDPAuthStatusI18NKey stores the i18n key for a policy-selected IDP auth failure.
	SessionKeyIDPAuthStatusI18NKey = "idp_auth_status_i18n_key"

	// SessionKeyIDPAuthStatusLanguage stores the policy-selected response language for a policy-selected IDP auth failure.
	SessionKeyIDPAuthStatusLanguage = "idp_auth_status_language"

	// SessionKeySubject stores the OIDC subject if computed in-session.
	SessionKeySubject = "subject"

	// SessionKeyRememberTTL stores the TTL for the "remember me" option.
	SessionKeyRememberTTL = "remember_ttl"

	// SessionKeyMFAMulti indicates whether multiple MFA methods are available for selection.
	SessionKeyMFAMulti = "mfa_multi"

	// SessionKeyRegistration is used during WebAuthn device registration.
	SessionKeyRegistration = "webauthn_registration"

	// SessionKeyWebAuthnCeremony stores the opaque reference to server-side WebAuthn ceremony data.
	SessionKeyWebAuthnCeremony = "webauthn_ceremony"

	// SessionKeyTOTPSecret temporarily holds a locally generated TOTP setup secret during flow.
	SessionKeyTOTPSecret = "totp_secret"

	// SessionKeyTOTPPendingRegistration stores an authority-owned pending TOTP registration token.
	SessionKeyTOTPPendingRegistration = "totp_pending_registration"

	// SessionKeyTOTPOperationID stores the idempotency key for the active TOTP registration step.
	SessionKeyTOTPOperationID = "totp_operation_id"

	// SessionKeyRecoveryCodes temporarily holds locally generated recovery codes during registration.
	SessionKeyRecoveryCodes = "recovery_codes"

	// SessionKeyRecoveryCodesRemoteGenerated records that recovery codes were generated and persisted by authority.
	SessionKeyRecoveryCodesRemoteGenerated = "recovery_codes_remote_generated"

	// SessionKeyRecoveryOperationID stores the idempotency key for the active recovery-code operation.
	SessionKeyRecoveryOperationID = "recovery_operation_id"

	// SessionKeyRecoveryCodesSaved indicates the recovery codes have been persisted in the backend.
	SessionKeyRecoveryCodesSaved = "recovery_codes_saved"

	// SessionKeyProtocol stores the network protocol used during authentication.
	SessionKeyProtocol = "protocol"

	// SessionKeyOIDCClients stores a list of OIDC client IDs the user is logged into.
	SessionKeyOIDCClients = "oidc_clients"

	// SessionKeyOIDCConsentExpiries stores per-client consent expiry timestamps as JSON map.
	// Format example: {"client-a":1735689600,"client-b":1738291200} (unix seconds).
	SessionKeyOIDCConsentExpiries = "oidc_consent_expiries"

	// SessionKeyIDPFlowType stores the type of IDP flow (oidc or saml).
	SessionKeyIDPFlowType = "idp_flow_type"

	// SessionKeyIDPFlowID stores the opaque flow identifier used as reference to external state.
	SessionKeyIDPFlowID = "idp_flow_id"

	// SessionKeyIDPAuthOutcome stores the first-factor outcome for the active IDP flow.
	// Values are managed by the flow FSM (e.g. unknown, ok, fail_latched).
	SessionKeyIDPAuthOutcome = "idp_auth_outcome"

	// SessionKeyIDPAuthOutcomeHMAC stores the HMAC-SHA256 integrity tag for idp_auth_outcome.
	// Binds auth_outcome to flow_id and timestamp to prevent tampering.
	SessionKeyIDPAuthOutcomeHMAC = "idp_auth_outcome_hmac"

	// SessionKeyIDPClientID stores the OIDC client_id for the current flow.
	SessionKeyIDPClientID = "idp_client_id"
	// SessionKeyIDPRequiredMFALevel stores the resolved OIDC MFA floor for the current flow.
	SessionKeyIDPRequiredMFALevel = "idp_required_mfa_level"

	// SessionKeyIDPRedirectURI stores the validated redirect_uri for OIDC flows.
	SessionKeyIDPRedirectURI = "idp_redirect_uri"

	// SessionKeyIDPScope stores the requested OIDC scopes.
	SessionKeyIDPScope = "idp_scope"

	// SessionKeyIDPState stores the OIDC state parameter.
	SessionKeyIDPState = "idp_state"

	// SessionKeyIDPNonce stores the OIDC nonce parameter.
	SessionKeyIDPNonce = "idp_nonce"

	// SessionKeyIDPResponseType stores the OIDC response_type parameter.
	SessionKeyIDPResponseType = "idp_response_type"

	// SessionKeyIDPPrompt stores the OIDC prompt parameter.
	SessionKeyIDPPrompt = "idp_prompt"

	// SessionKeyIDPCodeChallenge stores the OIDC PKCE code_challenge parameter.
	SessionKeyIDPCodeChallenge = "idp_code_challenge"

	// SessionKeyIDPCodeChallengeMethod stores the OIDC PKCE code_challenge_method parameter.
	SessionKeyIDPCodeChallengeMethod = "idp_code_challenge_method"

	// SessionKeyIDPSAMLRequest stores the serialized SAML AuthnRequest for SAML flows.
	SessionKeyIDPSAMLRequest = "idp_saml_request"

	// SessionKeyIDPSAMLRelayState stores the SAML RelayState parameter.
	SessionKeyIDPSAMLRelayState = "idp_saml_relay_state"

	// SessionKeyIDPSAMLEntityID stores the SAML SP EntityID.
	SessionKeyIDPSAMLEntityID = "idp_saml_entity_id"

	// SessionKeyIDPOriginalURL stores the original request URL for resuming the flow after login.
	SessionKeyIDPOriginalURL = "idp_original_url"

	// SessionKeyIDPResumeFallbackURL stores a bounded local resume target for MFA step-up recovery.
	SessionKeyIDPResumeFallbackURL = "idp_resume_fallback_url"

	// SessionKeyIDPResumeFallbackAt stores when the MFA step-up fallback was created.
	SessionKeyIDPResumeFallbackAt = "idp_resume_fallback_at"

	// SessionKeyDeviceCode stores the device code string during the device code MFA flow.
	SessionKeyDeviceCode = "device_code"

	// SessionKeyOIDCGrantType stores the specific OIDC grant type (e.g. authorization_code, device_code)
	// to distinguish sub-flows within the ProtoOIDC protocol.
	SessionKeyOIDCGrantType = "oidc_grant_type"

	// SessionKeyMFACompleted indicates whether MFA verification was successfully completed.
	SessionKeyMFACompleted = "mfa_completed"

	// SessionKeyMFAMethod stores the MFA method used (e.g. totp, webauthn, passwordless, recovery).
	SessionKeyMFAMethod = "mfa_method"

	// SessionKeyMFAAssuranceAt stores the Unix timestamp for the most recent MFA assurance.
	SessionKeyMFAAssuranceAt = "mfa_assurance_at"

	// SessionKeyMFAAssuranceMethod stores the MFA method for the most recent assurance.
	SessionKeyMFAAssuranceMethod = "mfa_assurance_method"

	// SessionKeyMFAAssuranceLevel stores the numeric assurance level for the most recent MFA assurance.
	SessionKeyMFAAssuranceLevel = "mfa_assurance_level"

	// SessionKeyMFAAssuranceScope stores the protocol/client scope for the most recent MFA assurance.
	SessionKeyMFAAssuranceScope = "mfa_assurance_scope"

	// SessionKeyRequireMFAFlow indicates that the user must register missing MFA methods
	// before the IDP flow can be completed.
	SessionKeyRequireMFAFlow = "require_mfa_flow"

	// SessionKeyRequireMFAPending holds the MFA methods still requiring registration,
	// encoded as a comma-separated string (e.g. "totp,webauthn" or "webauthn").
	SessionKeyRequireMFAPending = "require_mfa_pending"

	// SessionKeyRequireMFAParentFlowID stores the original IDP flow id while the
	// temporary require_mfa sub-flow is active.
	SessionKeyRequireMFAParentFlowID = "require_mfa_parent_flow_id"
)

// FxStopTimeout defines the total time budget for `fx.App.Stop(...)` in `server/main.go`.
const FxStopTimeout = 10 * time.Second

// FxShutdownWaitTimeout defines the best-effort budget for shutdown waits in `registerRuntimeLifecycle`.
//
// It is intentionally shorter than FxStopTimeout to avoid consuming the full shutdown budget.
const FxShutdownWaitTimeout = 3 * time.Second

// FxShutdownStatsFlushTimeout defines the best-effort time budget for `core.SaveStatsToRedis(...)` during shutdown.
const FxShutdownStatsFlushTimeout = 2 * time.Second

// FxShutdownTelemetryTimeout defines the best-effort time budget for telemetry shutdown.
const FxShutdownTelemetryTimeout = 2 * time.Second

// ReloadOperationTimeout defines the maximum time budget for one reload operation.
const ReloadOperationTimeout = 30 * time.Second

// RestartOperationTimeout defines the maximum time budget for one restart operation.
const RestartOperationTimeout = 30 * time.Second

// RestartRedisReadyTimeout defines the best-effort time budget for Redis readiness during an in-process restart.
//
// It is intentionally shorter than RestartOperationTimeout to avoid keeping HTTP down for the full restart budget
// when Redis is temporarily unavailable.
const RestartRedisReadyTimeout = 10 * time.Second

// BackendMonitoringReloadTimeout defines the maximum time budget for restarting backend monitoring during reload.
//
// It is intentionally short because backend monitoring is best-effort and should not block the overall reload.
const BackendMonitoringReloadTimeout = 2 * time.Second

// LuaLDAPReplyTimeout caps the time a Lua-initiated LDAP call may wait for an LDAP reply.
//
// This prevents HTTP requests from hanging indefinitely when Lua subject sources perform LDAP calls
// and the underlying LDAP workers are unavailable or stuck.
const LuaLDAPReplyTimeout = 5 * time.Second

// LDAP error metric vocabulary shared by the LDAP pool (writer) and the support diagnostics (reader) of the
// ldap_errors_total counter.
const (
	// LDAPErrorOpSearch labels failed directory searches.
	LDAPErrorOpSearch = "search"

	// LDAPErrorOpModify labels failed directory modifications.
	LDAPErrorOpModify = "modify"

	// LDAPErrorOpBind labels failed user binds.
	LDAPErrorOpBind = "bind"

	// LDAPResultCodeInvalidCredentials is the decimal LDAP result code (49) with which a directory rejects the
	// password of a user bind. It is an answer about the client, not a fault of the directory.
	LDAPResultCodeInvalidCredentials = "49"
)

// Backend failure vocabulary shared by its writers and the support diagnostics (reader).
const (
	// PluginCallResultError labels a native plugin call that returned an error (plugin_calls_total).
	PluginCallResultError = "error"

	// PluginCallResultPanic labels a native plugin call that panicked.
	PluginCallResultPanic = "panic"

	// PluginCallResultTimeout labels a native plugin call that exceeded its deadline.
	PluginCallResultTimeout = "timeout"

	// LuaBackendPoolKeyPrefix prefixes the VM pool key of a Lua backend; the suffix is the backend name
	// (lua_vm_replaced_total key label).
	LuaBackendPoolKeyPrefix = "backend:"
)

// StatusClientClosedRequest is a non-standard HTTP status used by some proxies (e.g. Nginx) to indicate
// the client closed the connection before the server could send a response.
// Useful for logging/metrics when ctx.Request.Context() is canceled.
const StatusClientClosedRequest = 499

// MsgClientClosedRequest is a human-readable message for client-closed requests.
const MsgClientClosedRequest = "Client Closed Request"

// LogKeyLeadership is the log attribute name for recording singleflight role (leader/follower) in large logs.
const LogKeyLeadership = "leadership"

// Scope constants for OIDC Bearer token authentication (client_credentials flow).
// These replace the legacy JWT role constants.
const (
	// ScopeAdmin grants full administrative access to the backchannel API.
	ScopeAdmin = "nauthilus:admin"

	// ScopePolicyEvaluate grants access to Policy evaluation operations.
	ScopePolicyEvaluate = "nauthilus:policy_evaluate"

	// ScopePolicyDiagnostics grants access to Policy diagnostic operations.
	ScopePolicyDiagnostics = "nauthilus:policy_diagnostics"

	// ScopeSecurity grants read and write access to the security controls: brute-force listings and flushes,
	// cache flushes, and OIDC session administration. It includes ScopeSecurityRead and ScopeSecurityWrite.
	ScopeSecurity = "nauthilus:security"

	// ScopeSecurityRead grants read-only access to security state: brute-force listings, OIDC session listings,
	// and the status of asynchronous security jobs.
	ScopeSecurityRead = "nauthilus:security_read"

	// ScopeSecurityWrite grants mutations of security state: cache and brute-force flushes, OIDC session
	// deletion, and the status of the asynchronous jobs these start.
	ScopeSecurityWrite = "nauthilus:security_write"

	// ScopeConfigRead grants read access to the configuration state of the process: the active generation and
	// the result of the last reload. It releases no configuration content.
	ScopeConfigRead = "nauthilus:config_read"

	// ScopeConfigWrite grants configuration control: validating and reloading the configuration document.
	// ScopeSecurity does not include it.
	ScopeConfigWrite = "nauthilus:config_write"

	// ScopeAuthenticate is the base scope required for all backchannel API access.
	ScopeAuthenticate = "nauthilus:authenticate"

	// ScopeLookupIdentity grants access to trusted identity lookup operations.
	ScopeLookupIdentity = "nauthilus:lookup_identity"

	// ScopeListAccounts grants access to the list-accounts mode.
	ScopeListAccounts = "nauthilus:list_accounts"

	// ScopeMFARead grants access to read public MFA state.
	ScopeMFARead = "nauthilus:mfa_read"

	// ScopeMFAVerify grants access to verify MFA material.
	ScopeMFAVerify = "nauthilus:mfa_verify"

	// ScopeMFAWrite grants access to mutate MFA material.
	ScopeMFAWrite = "nauthilus:mfa_write"

	// ScopeWebAuthnRead grants access to read public WebAuthn credential state.
	ScopeWebAuthnRead = "nauthilus:webauthn_read"

	// ScopeWebAuthnWrite grants access to mutate WebAuthn credential state.
	ScopeWebAuthnWrite = "nauthilus:webauthn_write"

	// ScopeAppPasswordRead grants access to list app passwords; neither passwords nor hashes are part of the list.
	ScopeAppPasswordRead = "nauthilus:app_password_read"

	// ScopeAppPasswordWrite grants access to create and delete app passwords. Whoever creates one can log in with it.
	ScopeAppPasswordWrite = "nauthilus:app_password_write"

	// ScopeAttributeRead grants access to released identity attributes.
	ScopeAttributeRead = "nauthilus:attribute_read"

	// ScopeHistoryRead grants support access to the complete recorded authentication history and brute-force bans.
	ScopeHistoryRead = "nauthilus:history_read"

	// ScopeHistoryDetail grants the same complete history access as ScopeHistoryRead; it is kept so existing
	// grants keep working.
	ScopeHistoryDetail = "nauthilus:history_detail"

	// ScopeOperationsRead grants support access to read-only operational diagnostics.
	ScopeOperationsRead = "nauthilus:operations_read"
)

// HostedResourceScopes lists the scopes a hosted resource may gate. They are read-only support scopes that only a
// grant for a hosted resource carries to its resource server.
var HostedResourceScopes = []string{ScopeHistoryRead, ScopeHistoryDetail, ScopeOperationsRead}

const (
	// LogKeyGUID represents the session identifier used in log entries.
	LogKeyGUID = "session"

	// LogKeyExternalSession represents an upstream session identifier supplied by the caller.
	LogKeyExternalSession = "external_session"

	// LogKeyHealthCheck indicates that the request was created by an internal backend health check.
	LogKeyHealthCheck = "health_check"

	// LogKeyTempFailReason names the bounded cause of a temporary authentication failure.
	LogKeyTempFailReason = "tempfail_reason"

	// LogKeyPolicyCheckpoint names the authn policy checkpoint that produced a decision.
	LogKeyPolicyCheckpoint = "checkpoint"

	// LogKeyPolicyStatusCode names the decision status code of an authn policy evaluation.
	LogKeyPolicyStatusCode = "status_code"

	// LogKeyPolicySet names the policy set that produced a decision.
	LogKeyPolicySet = "policy_set"

	// LogKeyPolicyRule names the policy rule that produced a decision.
	LogKeyPolicyRule = "policy_rule"

	// LogKeyPolicyOutcome names the outcome marker of the selected policy decision.
	LogKeyPolicyOutcome = "outcome_marker"

	// LogKeySkippedProviders lists the providers a failed backend left without input, as "instance:reason" entries.
	LogKeySkippedProviders = "skipped_providers"

	// LogKeyTempFailError carries the first technical error that explains a temporary authentication failure.
	LogKeyTempFailError = "tempfail_error"

	// LogKeyMsg represents the message content in log entries.
	LogKeyMsg = "msg"

	// LogKeyError represents the log key for logging error messages or errors in the application.
	LogKeyError = "error"

	// GRPCMetadataTenant carries the tenant of an authority call. The edge forwards the tenant it resolved there.
	GRPCMetadataTenant = "x-nauthilus-tenant"

	// LogKeyTenant names the tenant that owns a request or a per-tenant runtime object.
	LogKeyTenant = "tenant"

	// LogKeyListener names the HTTP listener that accepted a request or was bound.
	LogKeyListener = "listener"

	// LogKeyInstance represents instance identification in log entries.
	LogKeyInstance = "instance"

	// LogKeyProtocol represents the network protocol used, logged in log entries.
	LogKeyProtocol = "protocol"

	// LogKeyOIDCCID represents the log key for OpenID Connect Client ID.
	LogKeyOIDCCID = "oidc_cid"

	// LogKeySAMLEntityID represents the log key for SAML Service Provider Entity ID.
	LogKeySAMLEntityID = "saml_entity_id"

	// LogKeyLocalIP represents the local IP address, logged in log entries.
	LogKeyLocalIP = "local_ip"

	// LogKeyPort identifies the port where an operation occurred.
	LogKeyPort = "port"

	// LogKeyTLSSecure represents whether a TLS secure connection is being used, logged in log entries.
	LogKeyTLSSecure = "tls_protocol"

	// LogKeyTLSCipher represents the cipher used in the TLS connection, logged in log entries.
	LogKeyTLSCipher = "tls_cipher"

	// LogKeySSL represents the raw SSL/TLS presence flag supplied by a structured auth request.
	LogKeySSL = "ssl"

	// LogKeySSLSessionID represents the SSL/TLS session identifier.
	LogKeySSLSessionID = "ssl_session_id"

	// LogKeySSLClientVerify represents the SSL/TLS client certificate verification status.
	LogKeySSLClientVerify = "ssl_client_verify"

	// LogKeySSLClientDN represents the SSL/TLS client certificate distinguished name.
	LogKeySSLClientDN = "ssl_client_dn"

	// LogKeySSLClientCN represents the SSL/TLS client certificate common name.
	LogKeySSLClientCN = "ssl_client_cn"

	// LogKeySSLIssuer represents the SSL/TLS issuer field.
	LogKeySSLIssuer = "ssl_issuer"

	// LogKeySSLClientNotBefore represents the SSL/TLS client certificate not-before timestamp.
	LogKeySSLClientNotBefore = "ssl_client_notbefore"

	// LogKeySSLClientNotAfter represents the SSL/TLS client certificate not-after timestamp.
	LogKeySSLClientNotAfter = "ssl_client_notafter"

	// LogKeySSLSubjectDN represents the SSL/TLS subject distinguished name.
	LogKeySSLSubjectDN = "ssl_subject_dn"

	// LogKeySSLIssuerDN represents the SSL/TLS issuer distinguished name.
	LogKeySSLIssuerDN = "ssl_issuer_dn"

	// LogKeySSLClientSubjectDN represents the SSL/TLS client certificate subject distinguished name.
	LogKeySSLClientSubjectDN = "ssl_client_subject_dn"

	// LogKeySSLClientIssuerDN represents the SSL/TLS client certificate issuer distinguished name.
	LogKeySSLClientIssuerDN = "ssl_client_issuer_dn"

	// LogKeySSLSerial represents the SSL/TLS certificate serial number.
	LogKeySSLSerial = "ssl_serial"

	// LogKeySSLFingerprint represents the SSL/TLS certificate fingerprint.
	LogKeySSLFingerprint = "ssl_fingerprint"

	// LogKeyAuthLoginAttempt represents the incoming authentication attempt ordinal.
	LogKeyAuthLoginAttempt = "auth_login_attempt"

	// LogKeyAuthMethod represents the authentication method used for a session.
	LogKeyAuthMethod = "auth_method"

	// LogKeyUsername represents the username being used for authentication during a session.
	LogKeyUsername = "username"

	// LogKeyClientIP represents the IP address of the client.
	LogKeyClientIP = "client_ip"

	// LogKeyClientPort represents the port number of the client.
	LogKeyClientPort = "client_port"

	// LogKeyClientHost represents the hostname of the client.
	LogKeyClientHost = "client_host"

	// LogKeyLoginAttempts represents the number of current password retry attempts.
	LogKeyLoginAttempts = "current_password_retries"

	// LogKeyUserAgent represents the user-agent string of the client.
	LogKeyUserAgent = "user_agent"

	// LogKeyClientID represents the unique client ID.
	LogKeyClientID = "client_id"

	// LogKeyPasswordsAccountSeen represents the number of passwords seen for an account.
	LogKeyPasswordsAccountSeen = "account_passwords_seen"

	// LogKeyPasswordsTotalSeen represents the total number of passwords seen.
	LogKeyPasswordsTotalSeen = "total_passwords_seen"

	// LogKeyUsedPassdbBackend represents the backend used for password database operations.
	LogKeyUsedPassdbBackend = "passdb_backend"

	// LogKeyBruteForce indicates whether a brute force attempt has been detected.
	LogKeyBruteForce = "brute_force"

	// LogKeyBruteForceName represents the name of the bucket used for brute force detection.
	LogKeyBruteForceName = "brute_force_bucket"

	// LogKeyEnvironmentName represents the environment control or source that produced the decision.
	LogKeyEnvironmentName = "environment"

	// LogKeyStatusMessage represents a status message for an operation.
	LogKeyStatusMessage = "status_message"

	// LogKeyFailureReason represents a machine-readable failure reason for an operation.
	LogKeyFailureReason = "failure_reason"

	// LogKeyBFRWP indicates whether an authentication failure used the Repeating Wrong Password (RWP) allowance.
	LogKeyBFRWP = "bf_rwp"

	// LogKeyBFAffinity names the account-affinity pass-through decision of a request behind an active ban.
	LogKeyBFAffinity = "bf_affinity"

	// LogKeyStatus represents the general status (like authentication) for logging.
	LogKeyStatus = "authenticated"

	// LogKeyAuthorized represents whether the request was authorized by subject analysis (authz). It defaults to
	// true and turns false when a Lua or native subject source rejects the request or fails, or when a native subject
	// source runs after an unverified credential.
	LogKeyAuthorized = "authz"

	// LogKeyAuthenticatedBool is a boolean that reflects the credential check of the request (authn).
	// This complements LogKeyStatus (string: ok/fail/tempfail), which reports the final access decision, and is
	// always present in final logs. For authn requests it reports the host-frozen credential verdict:
	//   - true when the backend or the positive authentication cache verified the credential, also when a later
	//     subject or policy rejection denies access (authenticated=fail authz=false authn=true);
	//   - false for wrong or empty credentials, for technical backend failures, when a later host-owned step such
	//     as the password cache update failed, and when the request was rejected before the credential check.
	// No-auth lookups (mode=no-auth) report the backend lookup verdict without any password check.
	// Subject sources and plugin patches cannot raise it.
	LogKeyAuthenticatedBool = "authn"

	// LogKeyMode represents the mode of the operation.
	LogKeyMode = "mode"

	// LogKeyBackendName is the log entry key for specifying the name of the backend in use.
	LogKeyBackendName = "backend_name"

	// LogKeyRateLimitReason represents the reason for a 429 Too Many Requests response.
	LogKeyRateLimitReason = "ratelimit_reason"

	// LogKeyURIPath represents the URI path of a request.
	LogKeyURIPath = "uri_path"

	// LogKeyMethod represents the HTTP method for request logging.
	LogKeyMethod = "http_method"

	// LogKeyHTTPStatus represents the HTTP status code for logging.
	LogKeyHTTPStatus = "http_status"

	// LogKeyLatency represents the latency of a network operation for performance logging.
	LogKeyLatency = "latency"

	// LogKeySubjectLatency represents the latency of subject source operations for performance logging.
	LogKeySubjectLatency = "subject_latency"

	// LogKeyRejectedSubjectSources contains a comma-separated list of subject sources that rejected the request.
	LogKeyRejectedSubjectSources = "subject_rejected_sources"

	// LogKeySubjectResults contains a compact mapping of subject source name to result status: ok, fail, or unknown(n).
	LogKeySubjectResults = "subject_results"

	// LogKeyEnvironmentLatency represents the latency of environment source operations for performance logging.
	LogKeyEnvironmentLatency = "environment_latency"

	// LogKeyStatsAlloc represents the stats for allocations logged.
	LogKeyStatsAlloc = "stats_alloc"

	// LogKeyStatsHeapAlloc represents the heap allocations in memory stats logging.
	LogKeyStatsHeapAlloc = "stats_heap_alloc"

	// LogKeyStatsHeapInUse represents heap memory currently in use for memory stats logging.
	LogKeyStatsHeapInUse = "stats_heap_in_use"

	// LogKeyStatsHeapIdle represents heap memory currently idling for memory stats logging.
	LogKeyStatsHeapIdle = "stats_heap_idle"

	// LogKeyStatsStackInUse represents stack memory currently in use for memory stats logging.
	LogKeyStatsStackInUse = "stats_stack_in_use"

	// LogKeyStatsStackSys represents system level stats about the program's stack.
	LogKeyStatsStackSys = "stats_stack_sys"

	// LogKeyStatsSys represents general system level stats about the program.
	LogKeyStatsSys = "stats_sys"

	// LogKeyStatsTotalAlloc represents total allocation in memory stats logging.
	LogKeyStatsTotalAlloc = "stats_total_alloc"

	// LogKeyStatsNumGC indicates the number of GC runs.
	LogKeyStatsNumGC = "stats_num_gc"

	// LogKeyStatsMallocs represents the number of allocations done by 'malloc' system call
	LogKeyStatsMallocs = "stats_mallocs"

	// LogKeyStatsFrees represents the number of deallocations done by 'free' system call
	LogKeyStatsFrees = "stats_frees"

	// LogKeyStatsHeapSys represents the heap stats of a system
	LogKeyStatsHeapSys = "stats_heap_sys"

	// LogKeyStatsHeapReleased represents the amount of heap memory released back to the OS
	LogKeyStatsHeapReleased = "stats_heap_released"

	// LogKeyStatsGCSys represents stats about the Go runtime's garbage collector
	LogKeyStatsGCSys = "stats_gc_sys"

	// LogKeyLDAPPoolName represents the name of the LDAP pool
	LogKeyLDAPPoolName = "pool"

	// LogKeyBackendServer represents the IP address of the backend server.
	LogKeyBackendServer = "backend_server"

	// NotAvailable is used when data for a particular field is not available.
	NotAvailable = "N/A"
)

const (

	// Localhost represents the hostname for the local machine. It is a constant with the value "localhost".
	Localhost = "localhost"

	// Localhost4 is a shorthand for IPv4 localhost address
	Localhost4 = "127.0.0.1"

	// Localhost6 is a shorthand for IPv6 localhost address
	Localhost6 = "::1"

	// HTTPAddress is the default address for the HTTP server
	HTTPAddress = "127.0.0.1:9080"

	// PasswordFail is the message when user authentication fails
	PasswordFail = "Invalid login or password"

	// TempFailDefault is the default temporary failure message
	TempFailDefault = "Temporary server problem, try again later"

	// TempFailNoTLS is the failure message when TLS encryption is required but not provided
	TempFailNoTLS = "TLS transport encryption required"

	// TempFailEmptyUser is the failure message when no username is provided
	TempFailEmptyUser = "No username given"

	// TempFailCode is the SMTP error code for a temporary failure
	TempFailCode = "451 4.3.0"

	// InstanceName is the name of the server instance
	InstanceName = "nauthilus"

	// LanguageResourcesPath is the default path for language resources.
	LanguageResourcesPath = "server/resources"

	// HTMLStaticContentPath is the default path for HTML static content.
	HTMLStaticContentPath = "static/templates"

	// DefaultLanguage is the default language for the application.
	DefaultLanguage = "en"

	// DNSResolveTimeout is the default DNS resolver timeout.
	DNSResolveTimeout = 5

	// DNSLookupAttempts is the default maximum number of queries sent for one DNS lookup.
	DNSLookupAttempts = 3

	// DNSPoolMaxUses is the default number of queries after which a pooled DNS socket is replaced.
	DNSPoolMaxUses = 256

	// SMTPBackendAddress is the default SMTP backend address
	SMTPBackendAddress = Localhost4

	// SMTPBackendPort is the default SMTP backend port
	SMTPBackendPort = 5871

	// IMAPBackendAddress is the default IMAP backend address
	IMAPBackendAddress = Localhost4

	// IMAPBackendPort is the default IMAP backend port
	IMAPBackendPort = 9931

	// POP3BackendAddress is the default POP3 backend address
	POP3BackendAddress = Localhost4

	// POP3BackendPort is the default POP3 backend port
	POP3BackendPort = 9951

	// WaitDelay is the default delay (in seconds) between reconnection attempts
	WaitDelay = 10

	// MaxLoginAttempts is the maximum allowed number of login attempts
	MaxLoginAttempts = 15

	// LDAPIdlePoolSize is the number of idle connections in LDAP connection pool
	LDAPIdlePoolSize = 2

	// LDAPMaxRetries is the maximum number of retries for a failed LDAP operation
	LDAPMaxRetries = 9

	// DurationMaxPeriod defines the maximum allowable time duration, set to a period of one year (24 * 365 * time.Hour).
	DurationMaxPeriod = 24 * 365 * time.Hour

	// RedisPosCacheTTL is the expiry time (in seconds) for positive cache entries in Redis
	RedisPosCacheTTL = 3600

	// RedisNegCacheTTL is the expiry time (in seconds) for negative cache entries in Redis
	RedisNegCacheTTL = 3600

	// StatsDelay is the delay (in seconds) between collecting statistical data
	StatsDelay = 60

	// BackendServerMonitoringDelay is the delay (in seconds) between keep-alive checks
	BackendServerMonitoringDelay = 10

	// LDAPConnectTimeout is the connection timeout (in seconds) for the LDAP server
	LDAPConnectTimeout = 30

	// MaxChannelSize is the maximum size of message channels
	MaxChannelSize = 500

	// MaxActionWorkers is the maximum number of action workers
	MaxActionWorkers = 10

	// DefaultNumberOfWorkers defines the default number of workers to be used if no specific value is provided.
	DefaultNumberOfWorkers = 10

	// MaxConcurrentRequests represents the maximum number of simultaneous connections allowed.
	MaxConcurrentRequests = 3000

	// MaxPasswordHistoryEntries defines the maximum number of previous passwords to store for history and validation purposes.
	MaxPasswordHistoryEntries = 100
)

const (
	// MetaUserAccount is a constant string used as a meta key for referencing a user account in various contexts.
	MetaUserAccount = "__nauthilus_meta_user_account__"
)

const (
	// LogLevelNone is the iota constant representing no logs
	LogLevelNone = iota

	// LogLevelError is the iota constant for error logs
	LogLevelError

	// LogLevelWarn is the iota constant for warning logs
	LogLevelWarn

	// LogLevelNotice is the iota constant representing notice-level logs, typically used for normal but significant events.
	LogLevelNotice

	// LogLevelInfo is the iota constant for info logs
	LogLevelInfo

	// LogLevelDebug is the iota constant for debug logs
	LogLevelDebug
)

const (
	// BackendUnknown represents an unknown backend
	BackendUnknown Backend = iota

	// BackendCache represents a Cache backend
	BackendCache

	// BackendLDAP represents an LDAP backend
	BackendLDAP

	// BackendLua represents a Lua backend
	BackendLua

	// BackendTest represents a test backend
	BackendTest

	// BackendLocalCache represents backend credential reuse from the positive in-memory cache.
	BackendLocalCache

	// BackendRemote represents a remote authority backend
	BackendRemote

	// BackendPlugin represents a native plugin backend.
	BackendPlugin
)

const (
	// BackendUnknownName refers to an unidentified backend
	BackendUnknownName = "unknown"

	// BackendCacheName represents a cache backend
	BackendCacheName = "cache"

	// BackendLDAPName indicates an LDAP backend
	BackendLDAPName = "ldap"

	// BackendLuaName refers to a Lua backend
	BackendLuaName = "lua"

	// BackendTestName refers to the in-memory test backend
	BackendTestName = "test"

	// BackendLocalCacheName identifies the positive in-memory backend authentication cache.
	BackendLocalCacheName = "memory"

	// BackendRemoteName refers to a remote authority backend.
	BackendRemoteName = "remote"

	// BackendPluginName refers to a native plugin backend.
	BackendPluginName = "plugin"
)

// Supported auth controls and runtime services.
const (
	// ControlTLSEncryption is a constant for the string "tls_encryption"
	ControlTLSEncryption = "tls_encryption"

	// ControlRBL is a constant for the string "rbl"
	ControlRBL = "rbl"

	// ControlRelayDomains is a constant for the string "relay_domains"
	ControlRelayDomains = "relay_domains"

	// ControlLua is a constant for the string "lua"
	ControlLua = "lua"

	// ServiceBackendHealthChecks enables a custom backend list with fail-state monitoring
	ServiceBackendHealthChecks = "backend_health_checks"

	// ControlBruteForce enables the brute force protection system
	ControlBruteForce = "brute_force"
)

// Statistics label for the loin counter.
const (
	// LabelSuccess represents a success label.
	LabelSuccess = "success"

	// LabelFailure represents a failure label.
	LabelFailure = "failure"
)

const (
	// LogFormatDefault represents the strnig "default".
	LogFormatDefault = "default"

	// LogFormatJSON represents the sting "json".
	LogFormatJSON = "json"
)

// Log level names and numeric offsets used across the application.
// Keep strings centralized to avoid typos and ensure consistent comparisons.
const (
	// LogLevelNameNone represents disabled logging.
	LogLevelNameNone = "none"

	// LogLevelNameError represents the error logging level.
	LogLevelNameError = "error"

	// LogLevelNameWarn represents the warning logging level.
	LogLevelNameWarn = "warn"

	// LogLevelNameNotice represents the notice logging level.
	LogLevelNameNotice = "notice"

	// LogLevelNameInfo represents the info logging level.
	LogLevelNameInfo = "info"

	// LogLevelNameDebug represents the debug logging level.
	LogLevelNameDebug = "debug"
)

// SlogNoticeLevelOffset defines the custom slog level value used for NOTICE relative to slog.LevelInfo.
// slog uses LevelInfo (0), LevelWarn (4), LevelError (8). We place NOTICE between info and warn at +2.
const SlogNoticeLevelOffset = 2

// Pre-definied protocols with a fixed semantic.
const (
	// ProtoSMTP corresponds to the "smtp" protocol
	ProtoSMTP = "smtp"

	// ProtoIMAP corresponds to the "smtp" protocol
	ProtoIMAP = "imap"

	// ProtoPOP3 corresponds to the "smtp" protocol
	ProtoPOP3 = "pop3"

	// ProtoHTTP corresponds to the "http" protocol
	ProtoHTTP = "http"

	// ProtoOIDC corresponds to the "oidc" protocol
	ProtoOIDC = "oidc"

	// OIDCTokenPrefixAccessToken is the prefix for opaque access tokens.
	OIDCTokenPrefixAccessToken = "na_at_"

	// OIDCTokenPrefixRefreshToken is the prefix for refresh tokens.
	OIDCTokenPrefixRefreshToken = "na_rt_"

	// OIDCGrantTypeDeviceCode is the grant_type value for the Device Authorization Grant (RFC 8628).
	OIDCGrantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"

	// OIDCDeviceCodeDefaultInterval is the default polling interval in seconds for the device code flow.
	OIDCDeviceCodeDefaultInterval = 5

	// OIDCDeviceCodeDefaultExpiry is the default expiry time for device codes.
	OIDCDeviceCodeDefaultExpiry = 10 * time.Minute

	// OIDCDeviceCodeDefaultUserCodeLength is the default length for user codes (number of characters).
	OIDCDeviceCodeDefaultUserCodeLength = 8

	// OIDCConsentDefaultTTL is the default duration a granted OIDC consent remains valid.
	OIDCConsentDefaultTTL = 30 * 24 * time.Hour

	// OIDCFlowAuthorizationCode identifies the OIDC Authorization Code Grant flow.
	OIDCFlowAuthorizationCode = "authorization_code"

	// OIDCFlowDeviceCode identifies the OIDC Device Authorization Grant flow (RFC 8628).
	OIDCFlowDeviceCode = "device_code"

	// OIDCFlowRefreshToken identifies the OAuth 2.0 refresh token grant.
	OIDCFlowRefreshToken = "refresh_token"

	// OIDCFlowClientCredentials identifies the OAuth 2.0 client credentials grant (RFC 6749, section 4.4).
	OIDCFlowClientCredentials = "client_credentials"

	// ProtoSAML corresponds to the "saml" protocol
	ProtoSAML = "saml"

	// ProtoIDP corresponds to the "idp" protocol
	ProtoIDP = "idp"

	// ProtoAccountProvider corresponds to the "account-provider" protocol
	ProtoAccountProvider = "account-provider"

	// ProtoDefault corresponds to the default protocol
	ProtoDefault = "default"
)

// SliceWithOneElement is a constant representing the index used to access a single element from a slice or array.
// It is used in various places throughout the code to retrieve a single element from a slice or array,
// assuming that the slice or array contains only one element.
const SliceWithOneElement = 0

// Authentication results.
const (
	// AuthResultUnset is the unset state for authentication.
	AuthResultUnset AuthResult = iota

	// AuthResultOK denotes successful authentication.
	AuthResultOK

	// AuthResultFail denotes unsuccessful/failure in authentication.
	AuthResultFail

	// AuthResultTempFail denotes a temporary failure in authentication.
	AuthResultTempFail

	// AuthResultEmptyUsername denotes a failure due to an empty username.
	AuthResultEmptyUsername

	// AuthResultEmptyPassword denotes a failure due to an empty password.
	AuthResultEmptyPassword

	// AuthResultPreAuthRBL represents a status linked with a Real-time Blackhole List pre-auth control.
	AuthResultPreAuthRBL

	// AuthResultPreAuthTLS represents a status linked with a Transport Layer Security pre-auth control.
	AuthResultPreAuthTLS

	// AuthResultPreAuthRelayDomain represents a status linked with a relay-domain pre-auth control.
	AuthResultPreAuthRelayDomain

	// AuthResultLuaEnvironment denotes a status linked with a Lua environment source.
	AuthResultLuaEnvironment
)

const (

	// RedisUserHashKey represents the key used for user data in Redis.
	RedisUserHashKey = "user"

	// RedisMetricsCounterHashKey represents the key used for a metrics counter in Redis.
	RedisMetricsCounterHashKey = "counter"

	// RedisPwHashKey represents the key used for password history in Redis.
	RedisPwHashKey = "pw_hist"

	// RedisPWHistIPsKey represents the key used for storing password history associated with IPs in Redis.
	RedisPWHistIPsKey = "pw_hist_ips"

	// RedisAffectedAccountsKey represents the key used for storing affected user accounts in Redis.
	RedisAffectedAccountsKey = "affected_accounts"

	// RedisAffectedAccountsIndexKey represents the sorted index used for paged affected-account listings.
	RedisAffectedAccountsIndexKey = "affected_accounts:index"

	// RedisBFTolerationPrefix represents the prefix used for toleration buckets in Redis.
	RedisBFTolerationPrefix = "bf:tr:"

	// RedisUserPositiveCachePrefix is the prefix used for positive user cache entries in Redis.
	RedisUserPositiveCachePrefix = "UCP:"

	// DefaultPositiveCacheName is the positive-cache namespace used when no backend defines a cache name.
	DefaultPositiveCacheName = "__default__"

	// RedisBFRWPAllowPrefix represents the prefix used for repeating wrong password allowance in Redis.
	RedisBFRWPAllowPrefix = "bf:rwp:allow:"

	// RedisBFVerificationLeasePrefix prefixes the verification lease of one network whose bucket is over its limit
	// while no ban is active (`bf:verify:<network>`).
	RedisBFVerificationLeasePrefix = "bf:verify:"

	// RedisBFAffinityPrefix prefixes the account-affinity sorted sets: the known networks of one login
	// (`bf:aff:{<login>}`), its pass-through failure budget (`bf:aff:fail:{<login>}`), and the pass-through failure
	// budget of one known client network (`bf:aff:net:{<affinity_network>}`).
	RedisBFAffinityPrefix = "bf:aff:"

	// RedisBruteForceBucketPrefix is the prefix of brute-force bucket window keys. The bucket builder
	// continues it with the `{<network>[|p=<protocol>][|oidc=<client_id>]}` hash tag.
	RedisBruteForceBucketPrefix = "bf:"

	// RedisBruteForceBanPrefix is the prefix for individual per-network ban keys (String keys with TTL).
	RedisBruteForceBanPrefix = "bf:ban:"

	// RedisBruteForceBanIndexPrefix is the prefix for the sharded ZSET ban index keys.
	// No hash-tag is used so shards distribute across Redis Cluster slots.
	RedisBruteForceBanIndexPrefix = "bf:bans:"

	// BanIndexShardCount is the number of ZSET shards used for the ban index.
	BanIndexShardCount = 16
)

const (
	// DefaultBanTime is the default duration for a brute force ban when no explicit ban_time is configured.
	DefaultBanTime = 8 * time.Hour
)

const (
	// CatAuth is a constant for the "generic" category.
	CatAuth = "auth"

	// CatCache is a constant for the "cache" category.
	CatCache = "cache"

	// CatBruteForce is a constant for the "bruteforce" category.
	CatBruteForce = "bruteforce"

	// ServNginx is a constant for the "nginx" service.
	ServNginx = "nginx"

	// ServHeader is a constant for the "header" service.
	ServHeader = "header"

	// ServBasic is a constant for the "basicauth" service.
	ServBasic = "basic"

	// ServJSON is a constant for the "json" service.
	ServJSON = "json"

	// ServCBOR is a constant for the "cbor" service.
	ServCBOR = "cbor"

	// ServGRPC is a constant for the "grpc" service.
	ServGRPC = "grpc"

	// ServFlush is a constant for the "flush" service.
	ServFlush = "flush"

	// ServList is a constant for the "list" service.
	ServList = "list"

	// ServIDP is a constant for the "idp" service.
	ServIDP = "idp"
)

// MFARoot is the root path for the multi-factor authentication (MFA) endpoints.
const MFARoot = "/mfa"

const (
	// MFAMethodTOTP identifies the TOTP authenticator-app method.
	MFAMethodTOTP = "totp"

	// MFAMethodWebAuthn identifies the WebAuthn security-key method.
	MFAMethodWebAuthn = "webauthn"

	// MFAMethodRecoveryCodes identifies the recovery codes method.
	MFAMethodRecoveryCodes = "recovery_codes"

	// MFAMethodPasswordless identifies the assurance of a security key verified with its user verification (PIN or
	// biometrics). It is earned by a passwordless login or a security-key step-up that requires user verification,
	// and is never enrolled on its own: it uses the registered WebAuthn credentials.
	MFAMethodPasswordless = "passwordless"

	// AuthMethodPassword identifies a direct username/password authentication.
	AuthMethodPassword = "password"
)

const (
	// CtxGUIDKey is used as a key to store the session's unique identifier in session.Store
	CtxGUIDKey = "guid"

	// CtxExternalSessionKey stores an optional upstream session identifier for request correlation.
	CtxExternalSessionKey = "external_session"

	// CtxAdditionalAttributesKey stores additional backend attributes in the lualib.Context.
	CtxAdditionalAttributesKey = "additional_attributes"

	// CtxLocalizedKey is used as a key to store the session's localization data in session.Store
	CtxLocalizedKey = "localizer"

	// CtxClientIPKey is used as a key to store the session's client IP address in session.Store
	CtxClientIPKey = "client_ip"

	// CtxDataExchangeKey is used as a key to store the session's data exchange information in session.Store
	CtxDataExchangeKey = "data_exchange"

	// CtxLocalCacheAuthKey is used as a key to store an Authentication structure for an authenticated user.
	CtxLocalCacheAuthKey = "local_cache_auth"

	// CtxAuthOutcomeKey stores the terminal authentication outcome for response-boundary metrics.
	CtxAuthOutcomeKey = "auth_outcome"

	// CtxAuthProtocolKey stores the resolved authentication protocol for response-boundary metrics.
	CtxAuthProtocolKey = "auth_protocol"

	// CtxOIDCClaimsKey is used as a key to store OIDC Bearer token claims in the context.
	CtxOIDCClaimsKey = "oidc_claims"

	// CtxRequestStartTimeKey is used as a key to store the request start time in the context.
	CtxRequestStartTimeKey = "request_start_time"

	// CtxCurrentConnectionsKey is used as a key to store the current number of connections in the context.
	CtxCurrentConnectionsKey = "current_connections"

	// CtxMaxConnectionsKey is used as a key to store the maximum number of connections in the context.
	CtxMaxConnectionsKey = "max_connections"

	// CtxRequestDurationKey is used as a key to store the request duration in the context.
	CtxRequestDurationKey = "request_duration"

	// CtxResponseWrittenKey marks that a Lua response has been written for this request.
	CtxResponseWrittenKey = "response_written"

	// CtxPluginResponseMutationDisabledKey marks internal contexts that cannot mutate an HTTP response.
	CtxPluginResponseMutationDisabledKey = "plugin_response_mutation_disabled"

	// CtxCustomHookKey stores the canonical custom hook name resolved for the current request.
	CtxCustomHookKey = "custom_hook"

	// CtxAccountKey stores the resolved account name for the current request in gin.Context.
	// Keep this limited to the plain account string as agreed; additional fields are intentionally omitted.
	CtxAccountKey = "account"

	// CtxRateLimitReasonKey is used as a key to store the reason for a 429 Too Many Requests response in the context.
	CtxRateLimitReasonKey = "ratelimit_reason"

	// CtxFailureReasonKey stores a request-scoped failure reason for logging and post-actions.
	CtxFailureReasonKey = "failure_reason"

	// CtxSecureDataKey is used as a key to store the CookieManager instance for secure IDP data in the context.
	CtxSecureDataKey = "secure_data"

	// CtxEnvironmentRejectedKey indicates that an environment control or source (RBL, TLS, relay domain, Lua)
	// rejected the request before password authentication could take place. It feeds the request stage flags that
	// Lua and native plugins see; brute-force accounting decides from the host credential verdict instead.
	CtxEnvironmentRejectedKey = "environment_rejected"

	// CtxAuthMethodKey stores a request-scoped authentication method override for access logs.
	CtxAuthMethodKey = "auth_method"

	// CtxOIDCGrantTypeKey stores an OIDC grant_type value for request-scoped logging and Lua post-actions.
	CtxOIDCGrantTypeKey = "oidc_grant_type"

	// CtxMFACompletedKey stores a request-scoped MFA-completed override for detached post-actions.
	CtxMFACompletedKey = "mfa_completed"

	// CtxMFAMethodKey stores a request-scoped MFA-method override for detached post-actions.
	CtxMFAMethodKey = "mfa_method"

	// CtxBasicAuthValidatedKey marks that the unrestricted HTTP Basic credential authenticated this request.
	CtxBasicAuthValidatedKey = "basic_auth_validated"

	// CtxBackchannelCallerKey stores the authenticated backchannel caller (Basic or Bearer) of this request.
	CtxBackchannelCallerKey = "backchannel_caller"

	// CtxCSPNonceKey stores the per-request CSP nonce for template rendering and header generation.
	CtxCSPNonceKey = "csp_nonce"
)

// LDAPSingleValue represents the index used to access the single value of an attribute in the LDAP response.
const LDAPSingleValue = 0

// DistinguishedName represents the distinguished name attribute used in LDAP operations.
const DistinguishedName = "dn"

const (
	// LDAPSearch is a constant representing a command used for LDAP search
	LDAPSearch LDAPCommand = iota

	// LDAPModify is a constant representing a command used for LDAP modification
	LDAPModify
)

const (
	// LDAPModifyUnknown represents an undefined or uninitialized LDAP subcommand in modification operations.
	LDAPModifyUnknown LDAPSubCommand = iota

	// LDAPModifyAdd represents a subcommand for adding attributes or values in an LDAP modify operation.
	LDAPModifyAdd

	// LDAPModifyDelete represents a subcommand for deleting attributes or values in an LDAP modify operation.
	LDAPModifyDelete

	// LDAPModifyReplace represents a subcommand for replacing attributes or values in an LDAP modify operation.
	LDAPModifyReplace
)

// Tri-state for LDAP connections.
const (
	// LDAPStateClosed represents the state of an LDAP when it's not connected
	LDAPStateClosed LDAPState = iota

	// LDAPStateFree represents the state of an LDAP connection that is available for use
	LDAPStateFree

	// LDAPStateBusy represents the state of an LDAP connection that is currently in use
	LDAPStateBusy
)

const (
	// LDAPPoolUnknown represents an unknown LDAP pool value
	LDAPPoolUnknown = iota

	// LDAPPoolLookup is used to specify an LDAP pool for lookups
	LDAPPoolLookup

	// LDAPPoolAuth is used to specify an LDAP pool for authentication
	LDAPPoolAuth
)

// LDAPPoolExhausted represents the state where no LDAP connections are available in the connection pool.
const LDAPPoolExhausted = -1

// ReisPromPoolName is a constant string used for labeling Redis pool metrics in Prometheus.
const ReisPromPoolName = "pool_name"

const (
	// SSHAUNKNOWN represents an unknown or undefined hashing algorithm type.
	SSHAUNKNOWN Algorithm = iota

	// SSHA256 is a constant for choosing the SHA-256 algorithm
	SSHA256

	// SSHA512 is a constant for choosing the SHA-512 algorithm
	SSHA512
)

const (
	// ENCUNKNOWN represents an unknown or undefined password encoding option.
	ENCUNKNOWN PasswordOption = iota

	// ENCB64 represents the base64 password encoding option for hashed passwords.
	ENCB64

	// ENCHEX represents the hexadecimal password encoding option for hashed passwords.
	ENCHEX
)

const (
	// DbgNone is used when no debugging module is selected.
	DbgNone DbgModule = iota

	// DbgAll is used for indicating all debugging modules.
	DbgAll

	// DbgAuth is the debugging module for authentication processes.
	DbgAuth

	// DbgWebAuthn is the debugging module for WebAuthn related processes.
	DbgWebAuthn

	// DbgStats used for debugging statistical computations.
	DbgStats

	// DbgWhitelist for whitelist related debugging.
	DbgWhitelist

	// DbgLDAP is the debugging module for LDAP (Lightweight Directory Access Protocol) related debugging.
	DbgLDAP

	// DbgLDAPPool is the dedicated module for debugging LDAP connection pooling issues.
	DbgLDAPPool

	// DbgCache is suitable for cache mechanism debugging.
	DbgCache

	// DbgBf is used while debugging Bloom filter related operations.
	DbgBf

	// DbgRBL is for real-time blacklist related debugging.
	DbgRBL

	// DbgAction is for debugging related to any actions performed in the system.
	DbgAction

	// DbgEnvironment is for debugging environment controls and sources.
	DbgEnvironment

	// DbgLua is for Lua scripting related debugging.
	DbgLua

	// DbgSubject is used for debugging Lua subject source operations.
	DbgSubject

	// DbgTolerate represents the debug module for operations related to tolerance or error allowances.
	DbgTolerate

	// DbgJWT represents the debug module for JWT-related operations.
	DbgJWT

	// DbgHTTP represents the debug module for HTTP-related operations.
	DbgHTTP

	// DbgIdp represents the debug module for IDP (OIDC/SAML) related operations.
	DbgIdp

	// DbgAccount represents the debug module for tracing how/where the
	DbgAccount

	// DbgCookie represents the debug module for cookie-related operations.
	DbgCookie

	// DbgPolicy represents the debug module for internal policy diagnostics.
	DbgPolicy
)

const (
	// DbgNoneName is the debug identifier for 'none'
	DbgNoneName = "none"

	// DbgAllName is the debug identifier for 'all'
	DbgAllName = "all"

	// DbgAuthName is the debug identifier for authentication
	DbgAuthName = "auth"

	// DbgWebAuthnName is the debug identifier for web authentication
	DbgWebAuthnName = "webauthn"

	// DbgStatsName is the debug identifier for statistics
	DbgStatsName = "statistics"

	// DbgWhitelistName is the debug identifier for whitelist
	DbgWhitelistName = "whitelist"

	// DbgLDAPName is the debug identifier for LDAP
	DbgLDAPName = "ldap"

	// DbgLDAPPoolName is the debug identifier for LDAP pool
	DbgLDAPPoolName = "ldappool"

	// DbgCacheName is the debug identifier for cache
	DbgCacheName = "cache"

	// DbgBfName is the debug identifier for brute force
	DbgBfName = "brute_force"

	// DbgRBLName is the debug identifier for RBL
	DbgRBLName = "rbl"

	// DbgActionName is the debug identifier for action
	DbgActionName = "action"

	// DbgEnvironmentName is the debug identifier for environment controls and sources.
	DbgEnvironmentName = "environment"

	// DbgLuaName is the debug identifier for Lua
	DbgLuaName = "lua"

	// DbgSubjectName is the debug identifier for Lua subject sources.
	DbgSubjectName = "subject"

	// DbgTolerateName represents the debug mode for tolerating certain conditions or operations during execution.
	DbgTolerateName = "tolerate"

	// DbgJWTName is the debug identifier for JWT
	DbgJWTName = "jwt"

	// DbgHTTPName is the debug identifier for HTTP
	DbgHTTPName = "http"

	// DbgIdpName is the debug identifier for IDP
	DbgIdpName = "idp"

	// DbgAccountName is the debug identifier for account tracing
	DbgAccountName = "account"

	// DbgCookieName is the debug identifier for cookie
	DbgCookieName = "cookie"

	// DbgPolicyName is the debug identifier for internal policy diagnostics.
	DbgPolicyName = "policy"
)

const (
	// LuaActionNone indicates a placeholder for when no action is to be taken
	LuaActionNone LuaAction = iota

	// LuaActionBruteForce identifies an action related to the Brute Force attack prevention
	LuaActionBruteForce

	// LuaActionRBL is the action associated with Real-time Blackhole List (RBL) operations
	LuaActionRBL

	// LuaActionTLS is linked with Transport Layer Security (TLS) actions
	LuaActionTLS

	// LuaActionRelayDomains actions are related to domain relays
	LuaActionRelayDomains

	// LuaActionLua denotes actions scripted in Lua
	LuaActionLua

	// LuaActionPost indicates post processing actions
	LuaActionPost
)

const (
	// LuaActionBruteForceName is used to represent a brute force action in Lua
	LuaActionBruteForceName = "brute_force"

	// LuaActionRBLName is used to represent a Real-time Blackhole List action in Lua
	LuaActionRBLName = "rbl"

	// LuaActionTLSName is used to represent a Transport Layer Security encryption action in Lua
	LuaActionTLSName = "tls_encryption"

	// LuaActionRelayDomainsName is used to manage relay domains action in Lua
	LuaActionRelayDomainsName = "relay_domains"

	// LuaActionLuaName is used for executing a generic Lua action
	LuaActionLuaName = "lua"

	// LuaActionPostName is used for a posting an action in Lua
	LuaActionPostName = "post"
)

// LuaMaxExecutionTime represents the maximum execution time in seconds for Lua scripts.
// It is set to 120 seconds.
// Example usage:
//
//	viper.SetDefault("lua_script_timeout", global.LuaMaxExecutionTime)
const LuaMaxExecutionTime = 120

const (
	// LuaBackendResultTypeName represents the constant name used as the Lua type name for the nauthilus_backend_result type.
	LuaBackendResultTypeName = "nauthilus_backend_result"

	// LuaBackendServerTypeName represents the constant name used as the Lua type name for the nauthilus_backend_server type.
	LuaBackendServerTypeName = "nauthilus_backend_server"
)

// APIV1PathPrefix is the route prefix of the versioned HTTP API (authentication, management, hooks).
const APIV1PathPrefix = "/api/v1"

// CustomHookPathPrefix is the reserved route prefix of custom Lua and plugin hooks.
const CustomHookPathPrefix = APIV1PathPrefix + "/custom/"

const (
	// LuaPackagePathLocal is the administrator-installed Lua module pattern.
	LuaPackagePathLocal = "/usr/local/share/nauthilus/lua/?.lua"
	// LuaPackagePathDistribution is the distribution-installed Lua module pattern.
	LuaPackagePathDistribution = "/usr/share/nauthilus/lua/?.lua"
	// LuaPackagePathApplication is the container application Lua module pattern.
	LuaPackagePathApplication = "/usr/app/lua-plugins.d/share/?.lua"
	// LuaPackagePath is the historical default returned by the configuration getter.
	LuaPackagePath = LuaPackagePathLocal
)

const (
	// LuaCommandPassDB represents the command for passing database in Lua
	LuaCommandPassDB LuaCommand = iota

	// LuaCommandListAccounts represents the command for listing accounts in Lua
	LuaCommandListAccounts

	// LuaCommandAddMFAValue represents the command for adding a Multi-Factor Authentication value in Lua
	LuaCommandAddMFAValue

	// LuaCommandDeleteMFAValue represents the command for deleting a Multi-Factor Authentication value in Lua
	LuaCommandDeleteMFAValue

	// LuaCommandGetWebAuthnCredentials represents the command for retrieving WebAuthn credentials in Lua
	LuaCommandGetWebAuthnCredentials

	// LuaCommandSaveWebAuthnCredential represents the command for saving a WebAuthn credential in Lua
	LuaCommandSaveWebAuthnCredential

	// LuaCommandDeleteWebAuthnCredential represents the command for deleting a WebAuthn credential in Lua
	LuaCommandDeleteWebAuthnCredential

	// LuaCommandAddTOTPRecoveryCodes represents the command for adding TOTP recovery codes in Lua
	LuaCommandAddTOTPRecoveryCodes

	// LuaCommandDeleteTOTPRecoveryCodes represents the command for deleting TOTP recovery codes in Lua
	LuaCommandDeleteTOTPRecoveryCodes

	// LuaCommandUpdateWebAuthnCredential represents the command for updating a WebAuthn credential in Lua
	LuaCommandUpdateWebAuthnCredential

	// LuaCommandGetAppPasswords represents the command for reading app password records in Lua
	LuaCommandGetAppPasswords

	// LuaCommandAddAppPassword represents the command for storing an app password record in Lua
	LuaCommandAddAppPassword

	// LuaCommandDeleteAppPassword represents the command for deleting an app password record in Lua
	LuaCommandDeleteAppPassword
)

const (
	// LuaFnCtxSet represents the function name for "context_set" in Lua
	LuaFnCtxSet = "context_set"

	// LuaFnCtxGet represents the function name for "context_get" in Lua
	LuaFnCtxGet = "context_get"

	// LuaFnCtxDelete represents the function name for "context_delete" in Lua
	LuaFnCtxDelete = "context_delete"

	// LuaFnAddCustomLog represents the function name for "custom_log_add" in Lua
	LuaFnAddCustomLog = "custom_log_add"

	// LuaFnBackendVerifyPassword represents the function name for "nauthilus_backend_verify_password" in Lua
	LuaFnBackendVerifyPassword = "nauthilus_backend_verify_password"

	// LuaFnBackendListAccounts represents the function name for "nauthilus_backend_list_accounts" in Lua
	LuaFnBackendListAccounts = "nauthilus_backend_list_accounts"

	// LuaFnBackendAddTOTPSecret represents the function name for "nauthilus_backend_add_totp" in Lua
	LuaFnBackendAddTOTPSecret = "nauthilus_backend_add_totp"

	// LuaFnBackendDeleteTOTPSecret represents the function name for "nauthilus_backend_delete_totp" in Lua
	LuaFnBackendDeleteTOTPSecret = "nauthilus_backend_delete_totp"

	// LuaFnBackendGetWebAuthnCredentials represents the function name for "nauthilus_backend_get_webauthn_credentials" in Lua
	LuaFnBackendGetWebAuthnCredentials = "nauthilus_backend_get_webauthn_credentials"

	// LuaFnBackendSaveWebAuthnCredential represents the function name for "nauthilus_backend_save_webauthn_credential" in Lua
	LuaFnBackendSaveWebAuthnCredential = "nauthilus_backend_save_webauthn_credential"

	// LuaFnBackendDeleteWebAuthnCredential represents the function name for "nauthilus_backend_delete_webauthn_credential" in Lua
	LuaFnBackendDeleteWebAuthnCredential = "nauthilus_backend_delete_webauthn_credential"

	// LuaFnBackendAddTOTPRecoveryCodes represents the function name for "nauthilus_backend_add_totp_recovery_codes" in Lua
	LuaFnBackendAddTOTPRecoveryCodes = "nauthilus_backend_add_totp_recovery_codes"

	// LuaFnBackendDeleteTOTPRecoveryCodes represents the function name for "nauthilus_backend_delete_totp_recovery_codes" in Lua
	LuaFnBackendDeleteTOTPRecoveryCodes = "nauthilus_backend_delete_totp_recovery_codes"

	// LuaFnBackendUpdateWebAuthnCredential represents the function name for "nauthilus_backend_update_webauthn_credential" in Lua
	LuaFnBackendUpdateWebAuthnCredential = "nauthilus_backend_update_webauthn_credential"

	// LuaFnBackendGetAppPasswords represents the function name for "nauthilus_backend_get_app_passwords" in Lua
	LuaFnBackendGetAppPasswords = "nauthilus_backend_get_app_passwords"

	// LuaFnBackendAddAppPassword represents the function name for "nauthilus_backend_add_app_password" in Lua
	LuaFnBackendAddAppPassword = "nauthilus_backend_add_app_password"

	// LuaFnBackendDeleteAppPassword represents the function name for "nauthilus_backend_delete_app_password" in Lua
	LuaFnBackendDeleteAppPassword = "nauthilus_backend_delete_app_password"

	// LuaModMail represents the module name for "nauthilus_mail" in Lua
	LuaModMail = "nauthilus_mail"

	// LuaModPassword represents the module name for "nauthilus_password" in Lua
	LuaModPassword = "nauthilus_password"

	// LuaModRedis is the constant representing the module name "nauthilus_redis" in Lua
	LuaModRedis = "nauthilus_redis"

	// LuaModMisc is the constant representing the module "nauthilus_misc" in Lua
	LuaModMisc = "nauthilus_misc"

	// LuaModContext represents the module name "nauthilus_context" in Lua
	LuaModContext = "nauthilus_context"

	// LuaModLDAP is a constant representing the name of the Lua module for LDAP integration
	LuaModLDAP = "nauthilus_ldap"

	// LuaModBackend is a constant that holds the name of the Lua module for the Nauthilus backend.
	LuaModBackend = "nauthilus_backend"

	// LuaModHTTPRequest is a constant representing the value "nauthilus_http_request".
	LuaModHTTPRequest = "nauthilus_http_request"

	// LuaModHTTPResponse is a constant representing the value "nauthilus_http_response".
	LuaModHTTPResponse = "nauthilus_http_response"

	// LuaModCBOR is the module name exposed to Lua for CBOR encode and decode helpers.
	LuaModCBOR = "nauthilus_cbor"

	// LuaModPrometheus is a constant that identifies the Prometheus module for monitoring and metrics collection.
	LuaModPrometheus = "nauthilus_prometheus"

	// LuaModSoftWhitelist is a constant that represents the module name for soft whitelist functionality in the application.
	LuaModSoftWhitelist = "nauthilus_soft_whitelist"

	// LuaModBruteForce is a constant representing the module name for handling brute force prevention functionalities.
	LuaModBruteForce = "nauthilus_brute_force"

	// LuaModDNS represents the module identifier for DNS-related Lua functionality.
	LuaModDNS = "nauthilus_dns"

	// LuaModCache represents the module name for the in-process cache exposed to Lua
	LuaModCache = "nauthilus_cache"

	// LuaModPsnet is a constant representing the module name "nauthilus_psnet".
	LuaModPsnet = "nauthilus_psnet"

	// LuaModOpenTelemetry is the module name exposed to Lua for OpenTelemetry helpers.
	LuaModOpenTelemetry = "nauthilus_opentelemetry"

	// LuaModPolicy is the module name exposed to Lua for request-local policy emission.
	LuaModPolicy = "nauthilus_policy"

	// LuaModI18N is the module name exposed to Lua for localization helpers.
	LuaModI18N = "nauthilus_i18n"

	// LuaUDTracer is the userdata type name for an OpenTelemetry Tracer in Lua.
	LuaUDTracer = "nauthilus_otel_tracer_ud"

	// LuaUDSpan is the userdata type name for an OpenTelemetry Span in Lua.
	LuaUDSpan = "nauthilus_otel_span_ud"

	// LuaFnCallEnvironment represents the function name for "nauthilus_call_environment" in Lua
	LuaFnCallEnvironment = "nauthilus_call_environment"

	// LuaFnCallAction represents the function name for "nauthilus_call_action" in Lua
	LuaFnCallAction = "nauthilus_call_action"

	// LuaFnCallSubject represents the function name for "nauthilus_call_subject" in Lua
	LuaFnCallSubject = "nauthilus_call_subject"

	// LuaFnRunHook represents the constant string "nauthilus_run_callback".
	LuaFnRunHook = "nauthilus_run_hook"

	// LuaFnCacheFlushHook represents the entry function name for the cache flush Lua script.
	LuaFnCacheFlushHook = "nauthilus_cache_flush"

	// LuaFnGetBackendServers represents the Lua function name "get_backend_servers" that retrieves the backend servers.
	LuaFnGetBackendServers = "get_backend_servers"

	// LuaFnSelectBackendServer represents the constant used as the key for the Lua function "select_backend_server".
	LuaFnSelectBackendServer = "select_backend_server"

	// LuaFnGetCurrentBackendResult returns the backend result that subject sources of earlier dependency levels
	// applied; it is not seeded with the password backend result.
	LuaFnGetCurrentBackendResult = "get_current_backend_result"

	// LuaFnGetSelectedBackendServer returns the cumulative selected backend visible to the current Lua subject source.
	LuaFnGetSelectedBackendServer = "get_selected_backend_server"

	// LuaFnSetStatusMessage represents the Lua function name for setting the status message of a Lua request.
	LuaFnSetStatusMessage = "status_message_set"

	// LuaFnGetAllHTTPRequestHeaders represents the function name for "get_all_http_request_headers" in Lua
	LuaFnGetAllHTTPRequestHeaders = "get_all_http_request_headers"

	// LuaFnGetHTTPRequestHeader represents the function name for "get_http_request_header" in Lua
	LuaFnGetHTTPRequestHeader = "get_http_request_header"

	// LuaFnGetHTTPRequestBody represents the function name for "get_http_request_body" in Lua
	LuaFnGetHTTPRequestBody = "get_http_request_body"

	// LuaFnGetHTTPMethod represents a constant for retrieving the HTTP method of a request in a Lua script.
	LuaFnGetHTTPMethod = "get_http_method"

	// LuaFnGetHTTPQueryParam retrieves the value of a specific query parameter from the HTTP request.
	LuaFnGetHTTPQueryParam = "get_http_query_param"

	// LuaFnGetHTTPPath retrieves the HTTP path from the incoming request.
	LuaFnGetHTTPPath = "get_http_path"

	// LuaFnURLPartialDecode decodes valid percent-encoded bytes while leaving invalid escape sequences untouched.
	LuaFnURLPartialDecode = "url_partial_decode"

	// LuaFnCBORDecode decodes a CBOR byte string into Lua values.
	LuaFnCBORDecode = "decode"

	// LuaFnCBOREncode encodes Lua values as CBOR.
	LuaFnCBOREncode = "encode"

	// LuaFnCBORBytes marks a Lua string for CBOR byte string encoding.
	LuaFnCBORBytes = "bytes"

	// LuaFnSetHTTPResponseHeader sets an HTTP response header (replaces existing values)
	LuaFnSetHTTPResponseHeader = "set_http_response_header"

	// LuaFnAddHTTPResponseHeader adds a value to an HTTP response header
	LuaFnAddHTTPResponseHeader = "add_http_response_header"

	// LuaFnRemoveHTTPResponseHeader removes an HTTP response header
	LuaFnRemoveHTTPResponseHeader = "remove_http_response_header"

	// LuaFnSetHTTPStatus allows Lua to set the HTTP status code for the current response
	LuaFnSetHTTPStatus = "set_http_status"

	// LuaFnWriteHTTPResponseBody allows Lua to write raw data to the HTTP response body
	LuaFnWriteHTTPResponseBody = "write_http_response_body"

	// LuaFnSetHTTPContentType allows Lua to set the Content-Type header more ergonomically
	LuaFnSetHTTPContentType = "set_http_content_type"

	// LuaFnHTTPString maps to Gin's ctx.String(status, body)
	LuaFnHTTPString = "string"

	// LuaFnHTTPHTML maps to Gin's ctx.HTML(status, html)
	LuaFnHTTPHTML = "html"

	// LuaFnHTTPData maps to Gin's ctx.Data(status, contentType, data)
	LuaFnHTTPData = "data"

	// LuaFnHTTPRedirect maps to Gin's ctx.Redirect(status, location)
	LuaFnHTTPRedirect = "redirect"

	// LuaFnRedisRegisterRedisPool defines the name of the function to register a Redis connection pool.
	LuaFnRedisRegisterRedisPool = "register_redis_pool"

	// LuaFnRedisGetRedisConnection defines the name of the function to retrieve a Redis connection.
	LuaFnRedisGetRedisConnection = "get_redis_connection"

	// LuaFnRedisPing is a constant representing the Redis ping function.
	LuaFnRedisPing = "redis_ping"

	// LuaFnRedisGet represents the function name for "redis_get_str" in Lua
	LuaFnRedisGet = "redis_get"

	// LuaFnRedisSet represents the function name for "redis_set_str" in Lua
	LuaFnRedisSet = "redis_set"

	// LuaFnRedisIncr represents a constant string identifier for the Lua function redis_incr.
	LuaFnRedisIncr = "redis_incr"

	// LuaFnRedisDel represents the function name for "redis_det" in Lua
	LuaFnRedisDel = "redis_del"

	// LuaFnRedisExpire represents the function name for "redis_expire" in Lua
	LuaFnRedisExpire = "redis_expire"

	// LuaFnRedisExists represents the constant used to check if a key exists in the Redis database.
	LuaFnRedisExists = "redis_exists"

	// LuaFnRedisHGet represents the function name for "redis_hget" in Lua.
	LuaFnRedisHGet = "redis_hget"

	// LuaFnRedisHSet represents the function name for "redis_hset" in Lua
	LuaFnRedisHSet = "redis_hset"

	// LuaFnRedisHDel represents the function name for "redis_hdel" in Lua
	LuaFnRedisHDel = "redis_hdel"

	// LuaFnRedisHLen represents the function name for "redis_hlen" in Lua.
	LuaFnRedisHLen = "redis_hlen"

	// LuaFnRedisHGetAll represents the function name for "redis_hgetall" in Lua
	LuaFnRedisHGetAll = "redis_hgetall"

	// LuaFnRedisHMGet represents the function name for "redis_hmget" in Lua
	LuaFnRedisHMGet = "redis_hmget"

	// LuaFnRedisHIncrBy represents the function name for "redis_hincrby" in Lua.
	LuaFnRedisHIncrBy = "redis_hincrby"

	// LuaFnRedisHIncrByFloat represents the function name for "redis_hincrbyfloat" in Lua.
	LuaFnRedisHIncrByFloat = "redis_hincrbyfloat"

	// LuaFnRedisHExists represents the Lua function name for checking if a field exists in a Redis hash.
	LuaFnRedisHExists = "redis_hexists"

	// LuaFnRedisRename represebts the Lua function name "redis_rename" to rename an existing Redis key.
	LuaFnRedisRename = "redis_rename"

	// LuaFnRedisSAdd represents the Lua function name for adding one or more members to a set in Redis.
	LuaFnRedisSAdd = "redis_sadd"

	// LuaFnRedisSIsMember represents the name of the Redis function "SISMEMBER" used to check if a member exists in a set.
	LuaFnRedisSIsMember = "redis_sismember"

	// LuaFnRedisSMembers represents the Redis command "SMEMBERS" which returns all the members
	// of a set stored at the specified key.
	LuaFnRedisSMembers = "redis_smembers"

	// LuaFnRedisSRem represents a Lua function that removes one or more members from a set in Redis.
	LuaFnRedisSRem = "redis_srem"

	// LuaFnRedisSCard represents a Lua function that returns the number of elements in a Redis set.
	LuaFnRedisSCard = "redis_scard"

	// LuaFnRedisRunScript is the constant used to denote the operation for running a Lua script in Redis.
	LuaFnRedisRunScript = "redis_run_script"

	// LuaFnRedisUploadScript represents the function name for uploading a script in Redis.
	LuaFnRedisUploadScript = "redis_upload_script"

	// LuaFnRedisZAdd represents the Lua function used for the Redis ZADD command for sorted sets.
	LuaFnRedisZAdd = "redis_zadd"

	// LuaFNRedisZRange represents the Lua function name for retrieving a range of elements from a Redis sorted set.
	LuaFNRedisZRange = "redis_zrange"

	// LuaFnRedisZRevRange represents the Lua function name for retrieving a reversed range of members from a Redis sorted set.
	LuaFnRedisZRevRange = "redis_zrevrange"

	// LuaFnRedisZRevRangeWithScores retrieves a reversed range of members and scores from a Redis sorted set.
	LuaFnRedisZRevRangeWithScores = "redis_zrevrange_withscores"

	// LuaFnRedisZRangeByScore provides functionality to retrieve elements from a Redis sorted set by their score range.
	LuaFnRedisZRangeByScore = "redis_zrangebyscore"

	// LuaFnRedisZRem represents the Redis ZREM command for removing one or more members from a sorted set.
	LuaFnRedisZRem = "redis_zrem"

	// LuaFnRedisZRemRangeByScore is a Lua function constant used to remove range of members in a sorted set by their score.
	LuaFnRedisZRemRangeByScore = "redis_zremrangebyscore"

	// LuaFnRedisRedisZRemRangeByRank defines the Lua script name for removing elements by rank in a Redis sorted set.
	LuaFnRedisRedisZRemRangeByRank = "redis_zremrangebyrank"

	// LuaFnRedisZRank is a constant defining the Redis command "ZRank" for retrieving the rank of a member in a sorted set.
	LuaFnRedisZRank = "redis_zrank"

	// LuaFnRedisZCount is a constant defining the Redis command "ZCount" for counting the number of members in a sorted set with scores between min and max.
	LuaFnRedisZCount = "redis_zcount"

	// LuaFnRedisZScore is a constant defining the Redis command "ZScore" for retrieving the score of a member in a sorted set.
	LuaFnRedisZScore = "redis_zscore"

	// LuaFnRedisRedisZRevRank represents the Lua function name for retrieving the reverse rank of a member in a sorted set.
	LuaFnRedisRedisZRevRank = "redis_zrevrank"

	// LuaFnRedisZIncrBy is a constant defining the Redis command "ZIncrBy" for incrementing the score of a member in a sorted set.
	LuaFnRedisZIncrBy = "redis_zincrby"

	// LuaFnRedisLPush is a constant defining the Redis command "LPUSH" for adding one or more values to the beginning of a list.
	LuaFnRedisLPush = "redis_lpush"

	// LuaFnRedisRPush is a constant defining the Redis command "RPUSH" for adding one or more values to the end of a list.
	LuaFnRedisRPush = "redis_rpush"

	// LuaFnRedisLPop is a constant defining the Redis command "LPOP" for removing and returning the first element of a list.
	LuaFnRedisLPop = "redis_lpop"

	// LuaFnRedisRPop is a constant defining the Redis command "RPOP" for removing and returning the last element of a list.
	LuaFnRedisRPop = "redis_rpop"

	// LuaFnRedisLRange is a constant defining the Redis command "LRANGE" for getting a range of elements from a list.
	LuaFnRedisLRange = "redis_lrange"

	// LuaFnRedisLLen is a constant defining the Redis command "LLEN" for getting the length of a list.
	LuaFnRedisLLen = "redis_llen"

	// LuaFnRedisMGet is a constant defining the Redis command "MGET" for getting the values of multiple keys.
	LuaFnRedisMGet = "redis_mget"

	// LuaFnRedisMSet is a constant defining the Redis command "MSET" for setting multiple key-value pairs.
	LuaFnRedisMSet = "redis_mset"

	// LuaFnRedisKeys is a constant defining the Redis command "KEYS" for finding all keys matching a pattern.
	LuaFnRedisKeys = "redis_keys"

	// LuaFnRedisScan is a constant defining the Redis command "SCAN" for incrementally iterating over keys.
	LuaFnRedisScan = "redis_scan"

	// LuaFnRedisPipeline exposes Redis pipelining to Lua to batch multiple commands in a single round-trip.
	LuaFnRedisPipeline = "redis_pipeline"

	// LuaFnRedisPFAdd represents the Lua function name for the Redis HyperLogLog PFADD command. Added in version 1.8.4
	LuaFnRedisPFAdd = "redis_pfadd"

	// LuaFnRedisPFCount represents the Lua function name for the Redis HyperLogLog PFCOUNT command. Added in version 1.8.4
	LuaFnRedisPFCount = "redis_pfcount"

	// LuaFnRedisPFMerge represents the Lua function name for the Redis HyperLogLog PFMERGE command. Added in version 1.8.4
	LuaFnRedisPFMerge = "redis_pfmerge"

	// LuaFnRedisEncrypt encrypts a string using the Redis security manager.
	LuaFnRedisEncrypt = "redis_encrypt"

	// LuaFnRedisDecrypt decrypts a string using the Redis security manager.
	LuaFnRedisDecrypt = "redis_decrypt"

	// LuaFnRedisIsEncryptionEnabled checks if encryption is enabled in the Redis security manager.
	LuaFnRedisIsEncryptionEnabled = "redis_is_encryption_enabled"

	// LuaFnApplyBackendResult applies changes to the backend result from a former authentication process.
	LuaFnApplyBackendResult = "apply_backend_result"

	// LuaFnRemoveFromBackendResult represents the function to remove an attribute from the backend result set.
	LuaFnRemoveFromBackendResult = "remove_from_backend_result"

	// LuaFnGetRemovedBackendAttributes returns cumulative backend attributes marked for removal.
	LuaFnGetRemovedBackendAttributes = "get_removed_backend_attributes"

	// LuaFnCheckBackendConnection represents the Lua function name for checking the backend connection.
	LuaFnCheckBackendConnection = "check_backend_connection"

	// LuaFnLDAPSearch represents the name of the Lua function used to do an LDAP search request.
	LuaFnLDAPSearch = "ldap_search"

	// LuaFnLDAPModify is a constant representing the Lua function for modifying LDAP entries.
	LuaFnLDAPModify = "ldap_modify"

	// LuaFnLDAPEndpoint represents the Lua function name for configuring or retrieving the LDAP endpoint details.
	LuaFnLDAPEndpoint = "ldap_endpoint"

	// LuaFnSendMail represents the name of the Lua function used to send e simple text email.
	LuaFnSendMail = "send_mail"

	// LuaFnComparePasswords is a constant representing the name of a Lua function
	// used to compare passwords.
	LuaFnComparePasswords = "compare_passwords"

	// LuaFnCheckPasswordPolicy represents the constant for the Lua function "check_password_policy".
	LuaFnCheckPasswordPolicy = "check_password_policy"

	// LuaFnGetCountryName is a constant that represents the name of the Lua function "get_country_name".
	LuaFnGetCountryName = "get_country_name"

	// LuaFnWaitRandom represents the constant value for the Lua function name "wait_random".
	LuaFnWaitRandom = "wait_random"

	// LuaFnScopedIP exposes IP scoping (network normalization) to Lua via nauthilus_misc.scoped_ip(ctx, ip).
	LuaFnScopedIP = "scoped_ip"

	// LuaFnGeneratePasswordHash is the function name for generating the canonical full password hash
	// used by Nauthilus after request-owned password preparation.
	LuaFnGeneratePasswordHash = "generate_password_hash"

	// LuaFnCreateSummaryVec represents the identifier for creating a Prometheus SummaryVec.
	LuaFnCreateSummaryVec = "create_summary_vec"

	// LuaFnCreateCounterVec represents the identifier for creating a Prometheus CounterVec.
	LuaFnCreateCounterVec = "create_counter_vec"

	// LuaFnCreateHistogramVec is a constant representing the Lua function name for creating a HistogramVec in Prometheus.
	LuaFnCreateHistogramVec = "create_histogram_vec"

	// LuaFnCreateGaugeVec is a constant that holds the identifier for creating a gauge vector in Lua scripts.
	LuaFnCreateGaugeVec = "create_gauge_vec"

	// LuaFnStartSummaryTimer specifies the identifier for starting a Prometheus timer.
	LuaFnStartSummaryTimer = "start_summary_timer"

	// LuaFnStartHistogramTimer represents the function name for starting a histogram timer in Lua scripts.
	LuaFnStartHistogramTimer = "start_histogram_timer"

	// LuaFnStopTimer defines the identifier for stopping a Prometheus timer.
	LuaFnStopTimer = "stop_timer"

	// LuaFnIncrementCounter represents the identifier for incrementing a Prometheus counter.
	LuaFnIncrementCounter = "increment_counter"

	// LuaFNAddGauge is a constant representing the Lua function name for adding a gauge value.
	LuaFNAddGauge = "add_gauge"

	// LuaFnSubGauge is used to decrement the value of a gauge metric in Prometheus.
	LuaFnSubGauge = "sub_gauge"

	// LuaFnSetGauge sets the value of a gauge metric.
	LuaFnSetGauge = "set_gauge"

	// LuaFnIncrementGauge is a constant representing the name of the Lua function used to increment a gauge metric.
	LuaFnIncrementGauge = "increment_gauge"

	// LuaFnDecrementGauge is used to decrement a gauge in Prometheus.
	LuaFnDecrementGauge = "decrement_gauge"

	// LuaFnTouchCounter is used to pre-create a CounterVec child without incrementing (expose zero series).
	LuaFnTouchCounter = "touch_counter"

	// LuaFnRegisterConnectionTarget is used to register a connection target in the system.
	LuaFnRegisterConnectionTarget = "register_connection_target"

	// LuaFnGetConnectionTarget retrieves the target connection within the Lua scripting environment.
	LuaFnGetConnectionTarget = "get_connection_target"

	// LuaFnSoftWhitelistSet is a constant representing the function name for setting a soft whitelist in the system.
	LuaFnSoftWhitelistSet = "soft_whitelist_set"

	// LuaFnSoftWhitelistGet represents the function name for retrieving a soft whitelist in the system.
	LuaFnSoftWhitelistGet = "soft_whitelist_get"

	// LuaFnSoftWhitelistDelete is a constant representing the operation to delete an entry from the soft whitelist.
	LuaFnSoftWhitelistDelete = "soft_whitelist_delete"

	// LuaFnBfSetCustomTolerations represents the function name for setting custom tolerations.
	LuaFnBfSetCustomTolerations = "set_custom_tolerations"

	// LuaFnBfSetCustomToleration represents a Lua function for setting a toleration.
	LuaFnBfSetCustomToleration = "set_custom_toleration"

	// LuaFnBfGetCusotmTolerations defines the Lua function name used to retrieve tolerations.
	LuaFnBfGetCusotmTolerations = "get_custom_tolerations"

	// LuaFnBfDeleteCustomToleration represents the function name for deleting a specific toleration.
	LuaFnBfDeleteCustomToleration = "delete_custom_toleration"

	// LuaFnBfGetTolerateMap represents the Lua function name for retrieving a tolerate-map.
	LuaFnBfGetTolerateMap = "get_tolerate_map"

	// LuaFnBfIsIPAddressBlocked determines if a given IP address is blocked due to brute force or other security rules.
	LuaFnBfIsIPAddressBlocked = "is_ip_address_blocked"

	// LuaFnPolicyEmitAttribute records a Lua-owned custom policy attribute.
	LuaFnPolicyEmitAttribute = "emit_attribute"

	// LuaFnPolicyEmitAttributes atomically records a batch of Lua-owned custom policy attributes.
	LuaFnPolicyEmitAttributes = "emit_attributes"

	// LuaFnPolicyEmitMasterUser records the canonical master-user policy attribute.
	LuaFnPolicyEmitMasterUser = "emit_master_user"

	// LuaFnI18NGetLocalized resolves a localized response message candidate.
	LuaFnI18NGetLocalized = "get_localized"

	// LuaFnI18NRegisterCatalog registers a startup-owned deployment catalog overlay.
	LuaFnI18NRegisterCatalog = "register_catalog"
)

const (
	// LuaDefaultTable represents the default table name in Lua
	LuaDefaultTable = "nauthilus_builtin"

	// LuaSuccess represents the success status in Lua
	LuaSuccess = "success"

	// LuaFail represents the fail status in Lua
	LuaFail = "fail"

	// LuaEnvironmentTriggerNo represents the environment trigger no option in Lua.
	LuaEnvironmentTriggerNo = "ENVIRONMENT_TRIGGER_NO"

	// LuaEnvironmentTriggerYes represents the environment trigger yes option in Lua.
	LuaEnvironmentTriggerYes = "ENVIRONMENT_TRIGGER_YES"

	// LuaEnvironmentAbortNo represents the environment abort no option in Lua.
	LuaEnvironmentAbortNo = "ENVIRONMENT_ABORT_NO"

	// LuaEnvironmentAbortYes represents the environment abort yes option in Lua.
	LuaEnvironmentAbortYes = "ENVIRONMENT_ABORT_YES"

	// LuaEnvironmentResultOk represents the environment result ok status in Lua.
	LuaEnvironmentResultOk = "ENVIRONMENT_RESULT_OK"

	// LuaEnvironmentResultFail represents the environment result fail status in Lua.
	LuaEnvironmentResultFail = "ENVIRONMENT_RESULT_FAIL"

	// LuaActionResultOk represents the action result ok status in Lua
	LuaActionResultOk = "ACTION_RESULT_OK"

	// LuaActionResultFail represents the action result fail status in Lua
	LuaActionResultFail = "ACTION_RESULT_FAIL"

	// LuaBackendResultOk represents the backend result ok status in Lua
	LuaBackendResultOk = "BACKEND_RESULT_OK"

	// LuaBackendResultFail represents the backend result fail status in Lua
	LuaBackendResultFail = "BACKEND_RESULT_FAIL"

	// LuaSubjectAccept represents the subject accept option in Lua.
	LuaSubjectAccept = "SUBJECT_ACCEPT"

	// LuaSubjectReject represents the subject reject option in Lua.
	LuaSubjectReject = "SUBJECT_REJECT"

	// LuaSubjectResultOk represents the subject result ok status in Lua.
	LuaSubjectResultOk = "SUBJECT_RESULT_OK"

	// LuaSubjectResultFail represents the subject result fail status in Lua.
	LuaSubjectResultFail = "SUBJECT_RESULT_FAIL"
)

const (
	//LuaLiteralString is a Lua "string" type
	LuaLiteralString = "string"

	// LuaLiteralTable is a Lua "table" type
	LuaLiteralTable = "table"
)

const (
	// TypeString represents a string type
	TypeString = "string"

	// TypeNumber represents a number type (float64)
	TypeNumber = "number"

	// TypeBoolean represents a boolean type
	TypeBoolean = "bool"

	// TypeNil represents the nil value type
	TypeNil = "nil"
)

const (
	// LuaRequestDebug is for debugging purposes.
	LuaRequestDebug = "debug"

	// LuaRequestLogFormat indicates wheteher to log in JSON or standard format.
	LuaRequestLogFormat = "log_format"

	// LuaRequestLogLevel is a constant that represents the log level configuration used.
	LuaRequestLogLevel = "log_level"

	// LuaRequestNoAuth indicates no authorization required.
	LuaRequestNoAuth = "no_auth"

	// LuaRequestService indicates the type of service.
	LuaRequestService = "service"

	// LuaRequestRepeating signifies that the request is repeating.
	LuaRequestRepeating = "repeating"

	// LuaRequestRWP indicates whether the request was identified as a Repeating Wrong Password (RWP).
	LuaRequestRWP = "rwp"

	// LuaRequestAuthenticated indicates that the request is authenticated.
	LuaRequestAuthenticated = "authenticated"

	// LuaRequestUserFound is for when a user is found.
	LuaRequestUserFound = "user_found"

	// LuaRequestBruteForceCounter keeps track of the number of attempts.
	LuaRequestBruteForceCounter = "brute_force_counter"

	// LuaRequestBruteForceBucket is for the bucket of brute force attempts.
	LuaRequestBruteForceBucket = "brute_force_bucket"

	// LuaRequestEnvironment indicates the environment control or source that triggered the request action.
	LuaRequestEnvironment = "environment"

	// LuaRequestEnvironmentRejected indicates that an environment source rejected the request before subject analysis.
	LuaRequestEnvironmentRejected = "environment_rejected"

	// LuaRequestEnvironmentStageExpected indicates whether the request path includes Lua environment sources.
	LuaRequestEnvironmentStageExpected = "environment_stage_expected"

	// LuaRequestSubjectStageExpected indicates whether the request path includes Lua subject sources.
	LuaRequestSubjectStageExpected = "subject_stage_expected"

	// LuaRequestSession indicates the session of the request.
	LuaRequestSession = "session"

	// LuaRequestExternalSession indicates the upstream session of the request, if supplied.
	LuaRequestExternalSession = "external_session"

	// LuaRequestHealthCheck indicates that the request was created by a backend health check.
	LuaRequestHealthCheck = "health_check"

	// LuaRequestClientIP signifies the client IP of the request.
	LuaRequestClientIP = "client_ip"

	// LuaRequestClientPort signifies the client port of the request.
	LuaRequestClientPort = "client_port"

	// LuaRequestClientNet indicates the client network.
	LuaRequestClientNet = "client_net"

	// LuaRequestClientHost indicates the client host.
	LuaRequestClientHost = "client_hostname"

	// LuaRequestClientID signifies the client ID of the request.
	LuaRequestClientID = "client_id"

	// LuaRequestLocalIP signifies the local IP of the request.
	LuaRequestLocalIP = "local_ip"

	// LuaRequestLocalPort signifies the local port of the request.
	LuaRequestLocalPort = "local_port"

	// LuaRequestUsername signifies the username of the user making the request.
	LuaRequestUsername = "username"

	// LuaRequestAccount signifies the account of the user making the request.
	LuaRequestAccount = "account"

	// LuaRequestAccountField is a constant representing the key for the account field in a Lua request.
	LuaRequestAccountField = "account_field"

	// LuaRequestUniqueUserID signifies the unique user ID of the user making the request.
	LuaRequestUniqueUserID = "unique_user_id"

	// LuaRequestDisplayName signifies the display name of the user making the request.
	LuaRequestDisplayName = "display_name"

	// LuaRequestTOTPRecoveryCodes represents the constant for "totp_recovery_codes" in Lua.
	LuaRequestTOTPRecoveryCodes = "totp_recovery_codes"

	// LuaRequestPassword signifies the password of the user making the request.
	LuaRequestPassword = "password"

	// LuaRequestProtocol signifies the protocol of the request.
	LuaRequestProtocol = "protocol"

	// LuaRequestUserAgent signifies the user agent of the request.
	LuaRequestUserAgent = "user_agent"

	// LuaRequestXSSL indicates the SSL of the request.
	LuaRequestXSSL = "ssl"

	// LuaRequestXSSSLSessionID signifies the SSL session ID of the request.
	LuaRequestXSSSLSessionID = "ssl_session_id"

	// LuaRequestXSSLClientVerify checks the SSL client verification.
	LuaRequestXSSLClientVerify = "ssl_client_verify"

	// LuaRequestXSSLClientDN signifies the SSL client distinguished name.
	LuaRequestXSSLClientDN = "ssl_client_dn"

	// LuaRequestXSSLClientCN signifies the SSL client common name.
	LuaRequestXSSLClientCN = "ssl_client_cn"

	// LuaRequestXSSLIssuer signifies the SSL issuer of the client.
	LuaRequestXSSLIssuer = "ssl_issuer"

	// LuaRequestXSSLClientNotBefore indicates the SSL client start date.
	LuaRequestXSSLClientNotBefore = "ssl_client_not_before"

	// LuaRequestXSSLClientNotAfter indicates the SSL client expiry date.
	LuaRequestXSSLClientNotAfter = "ssl_client_not_after"

	// LuaRequestXSSLSubjectDN indicates the SSL subject distinguished name.
	LuaRequestXSSLSubjectDN = "ssl_subject_dn"

	// LuaRequestXSSLIssuerDN indicates the SSL issuer distinguished name.
	LuaRequestXSSLIssuerDN = "ssl_issuer_dn"

	// LuaRequestXSSLClientSubjectDN indicates the SSL client subject distinguished name.
	LuaRequestXSSLClientSubjectDN = "ssl_client_subject_dn"

	// LuaRequestXSSLClientIssuerDN indicates the SSL client issuer distinguished name.
	LuaRequestXSSLClientIssuerDN = "ssl_client_issuer_dn"

	// LuaRequestXSSLProtocol indicates the SSL protocol used.
	LuaRequestXSSLProtocol = "ssl_protocol"

	// LuaRequestXSSLCipher indicates the SSL cipher used.
	LuaRequestXSSLCipher = "ssl_cipher"

	// LuaRequestSSLSerial represents the SSL serial number in the request context.
	LuaRequestSSLSerial = "ssl_serial"

	// LuaRequestSSLFingerprint is a constant that represents an SSL fingerprint identifier in a Lua request.
	LuaRequestSSLFingerprint = "ssl_fingerprint"

	// LuaRequestTOTPSecret represents the TOTP secret passed to nauthilus_backend_add_totp in a Lua request.
	LuaRequestTOTPSecret = "totp_secret"

	// LuaRequestWebAuthnCredential represents the serialized WebAuthn credential in a Lua request.
	LuaRequestWebAuthnCredential = "webauthn_credential"

	// LuaRequestWebAuthnOldCredential represents the serialized WebAuthn old credential in a Lua request.
	LuaRequestWebAuthnOldCredential = "webauthn_old_credential"

	// LuaRequestAppPassword represents the serialized app password record in a Lua request; it holds no password.
	LuaRequestAppPassword = "app_password"

	// LuaRequestAppPasswordLogin tells a Lua backend that app password records are read for a login.
	LuaRequestAppPasswordLogin = "app_password_login"

	// LuaRequestStatusMessage represents the status message of a request.
	LuaRequestStatusMessage = "status_message"

	// LuaRequestOIDCCID represents the OpenID Connect Client ID used for authentication.
	LuaRequestOIDCCID = "oidc_cid"

	// LuaRequestTenant names the tenant that owns the request. redis_prefix stays the global prefix.
	LuaRequestTenant = "tenant"

	// LuaRequestSAMLEntityID represents the SAML Entity ID used for authentication.
	LuaRequestSAMLEntityID = "saml_entity_id"

	// LuaRequestAuthLoginAttempt represents the incoming authentication attempt ordinal.
	LuaRequestAuthLoginAttempt = "auth_login_attempt"

	// LuaRequestLatency represents the request latency in milliseconds.
	LuaRequestLatency = "latency"

	// LuaRequestHTTPStatus represents the HTTP status code.
	LuaRequestHTTPStatus = "http_status"

	// LuaRequestMethod represents the authentication method used.
	LuaRequestMethod = "method"

	// LuaRequestRedisPrefix represents the redis prefix used for keys.
	LuaRequestRedisPrefix = "redis_prefix"

	// LuaRequestGrantType represents the OIDC grant type used for the current flow.
	LuaRequestGrantType = "grant_type"

	// LuaRequestOIDCClientName represents the human-readable OIDC client name.
	LuaRequestOIDCClientName = "oidc_client_name"

	// LuaRequestOIDCClientSource names the owner of the OIDC client: "file", "managed" or "dcr".
	LuaRequestOIDCClientSource = "oidc_client_source"

	// LuaRequestRedirectURI represents the requested redirect URI for OIDC flows.
	LuaRequestRedirectURI = "redirect_uri"

	// LuaRequestRequestedScopes represents the OIDC scopes requested by the client.
	LuaRequestRequestedScopes = "requested_scopes"

	// LuaRequestMFACompleted indicates whether MFA verification was completed.
	LuaRequestMFACompleted = "mfa_completed"

	// LuaRequestMFAMethod represents the MFA method used (e.g. totp, webauthn, passwordless, recovery).
	LuaRequestMFAMethod = "mfa_method"

	// LuaRequestUserGroups represents the user's group memberships.
	LuaRequestUserGroups = "user_groups"

	// LuaRequestAllowedClientScopes represents the configured allowed scopes for the OIDC client.
	LuaRequestAllowedClientScopes = "allowed_client_scopes"

	// LuaRequestAllowedClientGrantTypes represents the configured allowed grant types for the OIDC client.
	LuaRequestAllowedClientGrantTypes = "allowed_client_grant_types"
)

// Standard OpenID Connect scopes.
const (
	// ScopeOpenID is the mandatory OpenID Connect scope.
	ScopeOpenID = "openid"

	// ScopeOfflineAccess enables refresh tokens.
	ScopeOfflineAccess = "offline_access"

	// ScopeProfile grants access to basic profile information.
	ScopeProfile = "profile"

	// ScopeEmail grants access to the user's email address.
	ScopeEmail = "email"

	// ScopeAddress grants access to the user's address information.
	ScopeAddress = "address"

	// ScopePhone grants access to the user's phone information.
	ScopePhone = "phone"

	// ScopeGroups grants access to the user's groups.
	ScopeGroups = "groups"
)

// Custom defined types for claims.
const (
	// ClaimTypeString is the OIDC custom-claim type for strings.
	ClaimTypeString = "string"

	// ClaimTypeBoolean is the OIDC custom-claim type for booleans.
	ClaimTypeBoolean = "boolean"

	// ClaimTypeFloat is the OIDC custom-claim type for floating-point numbers.
	ClaimTypeFloat = "float"

	// ClaimTypeInteger is the OIDC custom-claim type for integers.
	ClaimTypeInteger = "integer"

	// ClaimTypeStringArray is the OIDC custom-claim type for string arrays.
	ClaimTypeStringArray = "string_array"

	// ClaimTypeBooleanArray is the OIDC custom-claim type for boolean arrays.
	ClaimTypeBooleanArray = "boolean_array"

	// ClaimTypeFloatArray is the OIDC custom-claim type for float arrays.
	ClaimTypeFloatArray = "float_array"

	// ClaimTypeIntegerArray is the OIDC custom-claim type for integer arrays.
	ClaimTypeIntegerArray = "integer_array"

	// ClaimTypeObject is the OIDC custom-claim type for JSON objects.
	ClaimTypeObject = "object"

	// ClaimTypeAddress is the OIDC custom-claim type for address objects.
	ClaimTypeAddress = "address"
)

// Standard OIDC claim names.
const (
	// ClaimName is the "name" claim.
	ClaimName = "name"

	// ClaimGivenName is the "given_name" claim.
	ClaimGivenName = "given_name"

	// ClaimFamilyName is the "family_name" claim.
	ClaimFamilyName = "family_name"

	// ClaimMiddleName is the "middle_name" claim.
	ClaimMiddleName = "middle_name"

	// ClaimNickName is the "nickname" claim.
	ClaimNickName = "nickname"

	// ClaimPreferredUserName is the "preferred_username" claim.
	ClaimPreferredUserName = "preferred_username"

	// ClaimWebsite is the "website" claim.
	ClaimWebsite = "website"

	// ClaimProfile is the "profile" claim.
	ClaimProfile = "profile"

	// ClaimPicture is the "picture" claim.
	ClaimPicture = "picture"

	// ClaimEmail is the "email" claim.
	ClaimEmail = "email"

	// ClaimEmailVerified is the "email_verified" claim.
	ClaimEmailVerified = "email_verified"

	// ClaimGender is the "gender" claim.
	ClaimGender = "gender"

	// ClaimBirtDate is the "birthdate" claim.
	ClaimBirtDate = "birthdate"

	// ClaimZoneInfo is the "zoneinfo" claim.
	ClaimZoneInfo = "zoneinfo"

	// ClaimLocale is the "locale" claim.
	ClaimLocale = "locale"

	// ClaimPhoneNumber is the "phone_number" claim.
	ClaimPhoneNumber = "phone_number"

	// ClaimPhoneNumberVerified is the "phone_number_verified" claim.
	ClaimPhoneNumberVerified = "phone_number_verified"

	// ClaimAddress is the "address" claim.
	ClaimAddress = "address"

	// ClaimUpdatedAt is the "updated_at" claim.
	ClaimUpdatedAt = "updated_at"

	// ClaimGroups is the "groups" claim.
	ClaimGroups = "groups"
)

const (
	// LuaBackendResultAuthenticated represents the result of an authentication operation.
	// It is a constant string with the value "authenticated".
	LuaBackendResultAuthenticated = "authenticated"

	// LuaBackendResultUserFound represents the result of finding a user in a Lua backend operation.
	// It is a constant string with the value "user_found".
	LuaBackendResultUserFound = "user_found"

	// LuaBackendResultAccountField represents the account field in a Lua backend result.
	LuaBackendResultAccountField = "account_field"

	// LuaBackendResultTOTPSecretField represents the field name for the TOTP secret in a Lua backend result.
	LuaBackendResultTOTPSecretField = "totp_secret_field"

	// LuaBackendResultTOTPRecoveryField represents the field name for the TOTP recovery field in a Lua backend result.
	LuaBackendResultTOTPRecoveryField = "totp_recovery_field"

	// LuaBAckendResultUniqueUserIDField represents the field name for the unique user ID in a Lua backend result.
	LuaBAckendResultUniqueUserIDField = "unique_user_id_field"

	// LuaBackendResultDisplayNameField represents the field name for the display name in a Lua backend result.
	LuaBackendResultDisplayNameField = "display_name_field"

	// LuaBackendResultWebAuthnCredentials represents the field name for the WebAuthn credentials in a Lua backend result.
	LuaBackendResultWebAuthnCredentials = "webauthn_credentials"

	// LuaBackendResultAttributes represents the field name for the attributes in a Lua backend result.
	LuaBackendResultAttributes = "attributes"

	// LuaBackendResultGroups represents the field name for groups in a Lua backend result.
	LuaBackendResultGroups = "groups"

	// LuaBackendResultGroupDistinguishedNames represents the field name for group DNs in a Lua backend result.
	LuaBackendResultGroupDistinguishedNames = "group_dns"
)

const (
	// CacheAll refers to the enum value for all cache backends
	CacheAll CacheNameBackend = iota

	// CacheLDAP refers to the enum value for LDAP cache backend
	CacheLDAP

	// CacheLua refers to the enum value for Lua cache backend
	CacheLua

	// CachePlugin refers to the opted-in native plugin password cache.
	CachePlugin
)

const (
	// MonInMemory is a constant of type Monitoring that represents the flag for in-memory monitoring.
	MonInMemory Monitoring = iota

	// MonCache represents the flag for caching in monitoring.
	MonCache
)

const (
	// PromAccount represents the label used for Prometheus metrics related to user accounts.
	PromAccount = "account"

	// PromAction is a string constant representing the action Prometheus label value.
	PromAction = "action"

	// PromBackend is a constant string representing the Prometheus backend label.
	PromBackend = "backend"

	// PromBruteForce is a constant representing the "brute_force" metric in a Prometheus monitoring system.
	PromBruteForce = "brute_force"

	// PromEnvironment is a constant representing environment control and source metrics.
	PromEnvironment = "environment"

	// PromSubject is the Prometheus label for Lua subject source metrics.
	PromSubject = "subject"

	// PromRequest is a constant string that represents the label for Prometheus metrics related to HTTP requests.
	PromRequest = "request"

	// PromStoreTOTP is a constant representing the label used for storing TOTP secrets in the Prometheus metrics.
	PromStoreTOTP = "store_totp"

	// PromDeleteTOTP is a constant representing the label used for deleting TOTP secrets in the Prometheus metrics.
	PromDeleteTOTP = "delete_totp"

	// PromStoreTOTPRecovery is a constant representing the label used for storing TOTP recovery codes in the Prometheus metrics.
	PromStoreTOTPRecovery = "store_totp_recovery"

	// PromDeleteTOTPRecovery is a constant representing the label used for deleting TOTP recovery codes in the Prometheus metrics.
	PromDeleteTOTPRecovery = "delete_totp_recovery"

	// PromPostAction represents the constant value "post_action".
	PromPostAction = "post_action"

	// PromDNS is a constant string representing the "dns" metric in a Prometheus monitoring system.
	PromDNS = "dns"

	// PromAuth is a constant string representing the authentication flow label for Prometheus timers.
	PromAuth = "auth"
)

const (
	// DNSResolvePTR is a constant string representing the value "resolve". It is used in the context of DNS resolution.
	DNSResolvePTR = "ptr"

	// Whitelisted is a constant string representing the status of a client being whitelisted.
	Whitelisted = "Client is whitelisted"

	// SoftWhitelisted is a constant string indicating a username is soft whitelisted. This implies a less strict whitelist check.
	SoftWhitelisted = "Username is whitelisted" +
		""
	// NoTLS represents a constant string indicating that the client does not have transport security.
	NoTLS = "Client has no transport security"
)

// DefaultBackendName specifies the default name used for the backend in channel and pool creation procedures.
const DefaultBackendName = "__meta_default__"

// LuaCtxBuiltin is a builtin map for static environment controls that have been triggered.
const LuaCtxBuiltin = "__lua_ctx_builtin__"

// Cache module function names
const (
	// LuaFnCacheSet represents the function name for setting a cache entry
	LuaFnCacheSet = "cache_set"

	// LuaFnCacheGet represents the function name for getting a cache entry
	LuaFnCacheGet = "cache_get"

	// LuaFnCacheDelete represents the function name for deleting a cache entry
	LuaFnCacheDelete = "cache_delete"

	// LuaFnCacheExists represents the function name for checking if a cache entry exists
	LuaFnCacheExists = "cache_exists"

	// LuaFnCacheUpdate represents the function name for atomically updating a cache entry
	LuaFnCacheUpdate = "cache_update"

	// LuaFnCacheKeys represents the function name for listing cache keys
	LuaFnCacheKeys = "cache_keys"

	// LuaFnCacheSize represents the function name for retrieving current cache size
	LuaFnCacheSize = "cache_size"

	// LuaFnCacheFlush represents the function name for flushing the cache
	LuaFnCacheFlush = "cache_flush"

	// LuaFnCachePush represents the function name for pushing a value into a list under a key
	LuaFnCachePush = "cache_push"

	// LuaFnCachePopAll represents the function name for popping all values from a list under a key
	LuaFnCachePopAll = "cache_pop_all"
)

const (
	// CtxServiceKey is a context key used to store and retrieve the service name within Gin HTTP request contexts.
	CtxServiceKey = "service"

	// CtxCategoryKey is a context key used to store and retrieve the category name within Gin HTTP request contexts.
	CtxCategoryKey = "category"
)

const (
	// RedisBFBurstPrefix is the Redis key prefix for brute-force burst gating keys
	RedisBFBurstPrefix = "bf:burst:"

	// RedisBFBlocksChannel is the Pub/Sub channel used to broadcast brute-force blocks.
	RedisBFBlocksChannel = "bf:blocks"
)
