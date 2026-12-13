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

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/frontend"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"go.opentelemetry.io/otel/attribute"
)

type webAuthnLoginAssertion struct {
	credential          *webauthn.Credential
	existingCredentials []mfa.PersistentCredential
}

type webAuthnSignCountAudit struct {
	oldSignCount       *uint32
	credentialIDHash   string
	aaguid             string
	isResidentKey      bool
	signCountZero      bool
	signCountMonotonic bool
	newSignCount       uint32
}

type webAuthnTraceSpan interface {
	SetAttributes(...attribute.KeyValue)
}

// InvalidateWebAuthnUser drops the cached WebAuthn user of this identity, by unique user ID and username, in every
// tenant and purges its positive cache, so a changed credential set takes effect on the next login.
func (a *AuthState) InvalidateWebAuthnUser() error {
	err := a.DropCachedWebAuthnUsers()

	a.PurgeCacheFor(a.GetUsername())

	return err
}

// DropCachedWebAuthnUsers removes the cached WebAuthn users of this identity, by unique user ID and username, in every
// tenant. Tenants may share the backend whose credentials changed, so each of them must reload.
// knownIDs adds identifiers the caller resolved elsewhere, such as the user ID an authority returned for a detached
// identity. The drop survives a client that disconnects meanwhile, so a stale credential state cannot outlive the
// request.
func (a *AuthState) DropCachedWebAuthnUsers(knownIDs ...string) error {
	ids := append(a.WebAuthnCacheIDs(), knownIDs...)

	return backend.DeleteWebAuthnFromRedisInAllTenants(context.WithoutCancel(a.Ctx()), a.Logger(), a.Cfg(), a.Redis(), ids...)
}

// WebAuthnCacheIDs returns the identifiers a cached WebAuthn user of this identity may be stored under: the unique
// user ID and the username.
func (a *AuthState) WebAuthnCacheIDs() []string {
	ids := make([]string, 0, 2)

	if uniqueUserID := a.GetUniqueUserID(); uniqueUserID != "" {
		ids = append(ids, uniqueUserID)
	}

	if username := a.GetUsername(); username != "" {
		ids = append(ids, username)
	}

	return ids
}

// updateUser refreshes the WebAuthn user cache after credential changes.
func (a *AuthState) updateUser(user *backend.User) error {
	return backend.SaveWebAuthnToRedis(a.Ctx(), a.Logger(), a.Cfg(), a.Redis(), a.TenantName(), user, a.Cfg().GetServer().Redis.PosCacheTTL)
}

// beginRegistrationOptions starts the WebAuthn registration ceremony with the relying party of the request tenant.
// It excludes the user's credentials of that relying party, so an authenticator that already holds one is not
// registered again; a second registration would overwrite a discoverable credential on the authenticator.
func beginRegistrationOptions(ctx context.Context, user *backend.User) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	party, err := webAuthnPartyForUser(ctx, user)
	if err != nil {
		return nil, nil, err
	}

	return party.BeginRegistration(
		user,
		webauthn.WithAuthenticatorSelection(party.Config.AuthenticatorSelection),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(webauthn.Credentials(user.WebAuthnCredentials()).CredentialDescriptors()),
	)
}

// beginWebAuthnLoginOptions starts either discoverable or user-bound login with the relying party of the request
// tenant. Options override the configured ceremony defaults.
func beginWebAuthnLoginOptions(
	ctx context.Context,
	user *backend.User,
	opts ...webauthn.LoginOption,
) (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	party, err := webAuthnPartyForUser(ctx, user)
	if err != nil {
		return nil, nil, err
	}

	if user == nil {
		return party.BeginDiscoverableLogin(opts...)
	}

	return party.BeginLogin(user, opts...)
}

// webAuthnLoginOptions returns the ceremony overrides of one login: a ceremony that must prove user verification
// requires it regardless of the configured default.
func webAuthnLoginOptions(requireUserVerification bool) []webauthn.LoginOption {
	if !requireUserVerification {
		return nil
	}

	return []webauthn.LoginOption{webauthn.WithUserVerification(protocol.VerificationRequired)}
}

// webAuthnUserVerificationSatisfied reports whether a login's ceremony meets its user-verification requirement. A
// required verification needs a ceremony that stored the requirement: go-webauthn then rejects every assertion without
// the user-verified flag. The verified credential's flags cannot prove it, because they carry the stored
// verification latch rather than the flag of this assertion.
func webAuthnUserVerificationSatisfied(sessionData *webauthn.SessionData, required bool) bool {
	return !required || (sessionData != nil && sessionData.UserVerification == protocol.VerificationRequired)
}

// decodeWebAuthnCredentialRecords decodes stored credential JSON records and skips records that do not decode, so a
// damaged record cannot hide the other credentials of the user.
func decodeWebAuthnCredentialRecords(records []string) []mfa.PersistentCredential {
	credentials := make([]mfa.PersistentCredential, 0, len(records))

	for _, record := range records {
		var credential mfa.PersistentCredential

		if err := json.Unmarshal([]byte(record), &credential); err != nil {
			continue
		}

		credentials = append(credentials, credential)
	}

	return credentials
}

// parseRegistrationFinishResponse parses the registration finish payload and optional device name. AppID outputs the
// ceremony did not request are dropped before parsing; see dropUnsolicitedAppIDOutputs. An oversized body is answered
// with 413 here; every other failure is returned as a rejected registration and leaves the answer to the caller, so
// library and parser text stay in the log.
func parseRegistrationFinishResponse(
	ctx *gin.Context,
	requested protocol.SessionExtensions,
) (string, *protocol.ParsedCredentialCreationData, error) {
	requestBody, err := util.ReadBoundedRequestBody(ctx.Request.Body, util.DefaultHTTPRequestBodyLimit)
	if errors.Is(err, util.ErrRequestBodyTooLarge) {
		ctx.AbortWithStatus(http.StatusRequestEntityTooLarge)

		return "", nil, err
	}

	if err != nil {
		return "", nil, rejectedWebAuthnRegistration(err)
	}

	var finishRequest struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}

	if err = json.Unmarshal(requestBody, &finishRequest); err == nil && len(finishRequest.Credential) > 0 {
		response, parseErr := protocol.ParseCredentialCreationResponseBytes(
			dropUnsolicitedAppIDOutputs(finishRequest.Credential, requested),
		)

		return strings.TrimSpace(finishRequest.Name), response, rejectedWebAuthnRegistration(parseErr)
	}

	response, err := protocol.ParseCredentialCreationResponseBytes(dropUnsolicitedAppIDOutputs(requestBody, requested))

	return "", response, rejectedWebAuthnRegistration(err)
}

// rejectedWebAuthnRegistration wraps a parse or verification failure of a registration response with
// ErrWebAuthnRegistrationRejected and its loggable cause (see webAuthnErrorDetail); nil stays nil.
func rejectedWebAuthnRegistration(err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("%w: %s", ErrWebAuthnRegistrationRejected, webAuthnErrorDetail(err))
}

// persistRegistrationCredential stores the new credential in the configured backend. It never answers the browser:
// the caller logs the backend error and answers with a generic temporary error, so backend details stay internal.
func persistRegistrationCredential(authState *AuthState, persistentCredential *mfa.PersistentCredential) error {
	return authState.SaveWebAuthnCredential(persistentCredential)
}

// updateRegistrationUserCache refreshes the Redis WebAuthn user cache when needed.
func updateRegistrationUserCache(ctx *gin.Context, deps AuthDeps, authState *AuthState, user *backend.User) {
	if !shouldPersistWebAuthnCache(authState) {
		return
	}

	if err := authState.updateUser(user); err != nil {
		level.Error(deps.Logger).Log(
			definitions.LogKeyGUID, ctx.GetString(definitions.CtxGUIDKey),
			definitions.LogKeyMsg, "Failed to update WebAuthn user cache",
			definitions.LogKeyError, err,
		)
	}
}

// finishWebAuthnLoginAssertion validates the assertion and rejects sign-count rollbacks. A rejection returns the
// verification reason inside an ErrWebAuthnAssertionRejected error, so the caller logs and counts it once.
func finishWebAuthnLoginAssertion(
	ctx *gin.Context,
	authState *AuthState,
	user *backend.User,
	sessionData *webauthn.SessionData,
	sp webAuthnTraceSpan,
) (webAuthnLoginAssertion, error) {
	credential, err := verifyWebAuthnLoginResponse(ctx.Request.Context(), user, sessionData, ctx.Request.Body)
	if err != nil {
		return webAuthnLoginAssertion{}, rejectedWebAuthnAssertion(webAuthnErrorDetail(err))
	}

	assertion := webAuthnLoginAssertion{
		credential:          credential,
		existingCredentials: user.Credentials,
	}
	audit := newWebAuthnSignCountAudit(assertion.existingCredentials, credential, sessionData)
	recordWebAuthnSignCountAudit(sp, authState, credential, audit)

	if audit.oldSignCount != nil && !audit.signCountMonotonic {
		return webAuthnLoginAssertion{}, rejectedWebAuthnAssertion("WebAuthn sign count rollback detected")
	}

	return assertion, nil
}

// rejectedWebAuthnAssertion returns the error of a login assertion that did not verify. It matches
// ErrWebAuthnAssertionRejected and carries the reason for the caller, which logs and counts the attempt once with the
// method of its ceremony (webauthn or passwordless) and answers the browser without the reason.
func rejectedWebAuthnAssertion(reason string) error {
	return fmt.Errorf("%w: %s", ErrWebAuthnAssertionRejected, reason)
}

// AnswerRejectedWebAuthnLogin answers a browser whose login assertion was rejected with the generic localized
// message; the verification detail stays in the log. Callers decide the answer, because some rejections end the login.
func AnswerRejectedWebAuthnLogin(ctx *gin.Context, deps AuthDeps) {
	answerRejectedWebAuthnCeremony(ctx, deps, webAuthnLoginRejectedMessage)
}

// AnswerRejectedWebAuthnRegistration answers a registration response that did not parse or verify with one generic
// localized message. The reason stays in the log.
func AnswerRejectedWebAuthnRegistration(ctx *gin.Context, deps AuthDeps) {
	answerRejectedWebAuthnCeremony(ctx, deps, webAuthnRegistrationRejectedMessage)
}

// answerRejectedWebAuthnCeremony writes the localized message as a 400 answer and stops the handler chain.
func answerRejectedWebAuthnCeremony(ctx *gin.Context, deps AuthDeps, message string) {
	ctx.String(http.StatusBadRequest, frontend.GetLocalized(ctx, deps.Cfg, deps.Logger, message))
	ctx.Abort()
}

// newWebAuthnSignCountAudit derives observability fields from a completed assertion.
func newWebAuthnSignCountAudit(
	existingCredentials []mfa.PersistentCredential,
	credential *webauthn.Credential,
	sessionData *webauthn.SessionData,
) webAuthnSignCountAudit {
	newSignCount := credential.Authenticator.SignCount
	oldSignCount := findWebAuthnOldSignCount(existingCredentials, credential.ID)

	signCountMonotonic := true
	if oldSignCount != nil {
		signCountMonotonic = isWebAuthnSignCountMonotonic(*oldSignCount, newSignCount)
	}

	return webAuthnSignCountAudit{
		oldSignCount:       oldSignCount,
		credentialIDHash:   hashCredentialID(credential.ID),
		aaguid:             hex.EncodeToString(credential.Authenticator.AAGUID),
		isResidentKey:      len(sessionData.AllowedCredentialIDs) == 0,
		signCountZero:      newSignCount == 0,
		signCountMonotonic: signCountMonotonic,
		newSignCount:       newSignCount,
	}
}

// findWebAuthnOldSignCount returns the stored counter for the asserted credential.
func findWebAuthnOldSignCount(credentials []mfa.PersistentCredential, credentialID []byte) *uint32 {
	for i := range credentials {
		if bytes.Equal(credentials[i].ID, credentialID) {
			oldValue := credentials[i].Authenticator.SignCount

			return &oldValue
		}
	}

	return nil
}

// recordWebAuthnSignCountAudit emits trace, debug, and anomaly logs for assertion counters.
func recordWebAuthnSignCountAudit(
	sp webAuthnTraceSpan,
	authState *AuthState,
	credential *webauthn.Credential,
	audit webAuthnSignCountAudit,
) {
	setWebAuthnSignCountTrace(sp, credential, audit)
	logWebAuthnSignCountDebug(authState, credential, audit)

	if audit.signCountZero || (audit.oldSignCount != nil && !audit.signCountMonotonic) {
		level.Warn(authState.Logger()).Log(webAuthnSignCountLogFields(authState, credential, audit, "WebAuthn sign count anomaly")...)
	}
}

// setWebAuthnSignCountTrace stores assertion counter details on the active span.
func setWebAuthnSignCountTrace(sp webAuthnTraceSpan, credential *webauthn.Credential, audit webAuthnSignCountAudit) {
	sp.SetAttributes(
		attribute.Int64("webauthn.sign_count", int64(audit.newSignCount)),
		attribute.Bool("webauthn.flags.up", credential.Flags.UserPresent),
		attribute.Bool("webauthn.flags.uv", credential.Flags.UserVerified),
		attribute.Bool("webauthn.is_resident_key", audit.isResidentKey),
		attribute.String("webauthn.credential_id_hash", audit.credentialIDHash),
		attribute.String("webauthn.aaguid", audit.aaguid),
		attribute.Bool("webauthn.sign_count_zero", audit.signCountZero),
	)

	if audit.oldSignCount != nil {
		sp.SetAttributes(
			attribute.Int64("webauthn.sign_count_previous", int64(*audit.oldSignCount)),
			attribute.Bool("webauthn.sign_count_monotonic", audit.signCountMonotonic),
		)
	}
}

// logWebAuthnSignCountDebug writes assertion counter details to the WebAuthn debug module.
func logWebAuthnSignCountDebug(authState *AuthState, credential *webauthn.Credential, audit webAuthnSignCountAudit) {
	util.DebugModuleWithCfg(
		authState.Ctx(),
		authState.Cfg(),
		authState.Logger(),
		definitions.DbgWebAuthn,
		webAuthnSignCountLogFields(authState, credential, audit, "WebAuthn login assertion details")...,
	)
}

// webAuthnSignCountLogFields builds the shared log fields for WebAuthn counter observability.
func webAuthnSignCountLogFields(authState *AuthState, credential *webauthn.Credential, audit webAuthnSignCountAudit, message string) []any {
	keyvals := []any{
		definitions.LogKeyGUID, authState.Runtime.GUID,
		definitions.LogKeyMsg, message,
		webAuthnDebugSignCount, audit.newSignCount,
		webAuthnDebugFlagsUP, credential.Flags.UserPresent,
		webAuthnDebugFlagsUV, credential.Flags.UserVerified,
		webAuthnDebugCredentialIDHash, audit.credentialIDHash,
		webAuthnDebugIsResidentKey, audit.isResidentKey,
		webAuthnDebugAAGUID, audit.aaguid,
		webAuthnDebugSignCountZero, audit.signCountZero,
	}

	if audit.oldSignCount != nil {
		keyvals = append(
			keyvals,
			"sign_count_previous", *audit.oldSignCount,
			"sign_count_monotonic", audit.signCountMonotonic,
		)
	}

	return keyvals
}

// persistWebAuthnLoginCredentialUpdate stores last-used and counter changes after login. A backend failure is logged
// and returned as ErrWebAuthnStateUnavailable; it never answers the browser, so backend details stay internal and the
// caller counts the failed attempt once.
func persistWebAuthnLoginCredentialUpdate(
	authState *AuthState,
	user *backend.User,
	assertion webAuthnLoginAssertion,
) error {
	oldCredential, newPersistentCredential := updateWebAuthnCredentialAfterLogin(
		assertion.existingCredentials,
		assertion.credential,
		user.RelyingParty,
		time.Now(),
	)
	if oldCredential == nil {
		return nil
	}

	if err := persistWebAuthnLoginUpdate(authState, user, oldCredential, newPersistentCredential); err != nil {
		_ = level.Error(authState.Logger()).Log(
			definitions.LogKeyGUID, authState.Runtime.GUID,
			definitions.LogKeyMsg, "Failed to persist WebAuthn login credential update",
			definitions.LogKeyError, err,
		)

		return fmt.Errorf("%w: %w", ErrWebAuthnStateUnavailable, err)
	}

	invalidateWebAuthnCachesAfterLogin(authState)

	return nil
}

// invalidateWebAuthnCachesAfterLogin drops the cached WebAuthn users of every tenant after a login stored the updated
// credential. The sign count and last use change on every login, and a login may bind a credential stored without a
// relying party, which moves it out of the other tenants' scope. Cached copies would keep the old state until they
// expire and weaken the sign-count check. A failure is logged; the caches expire anyway.
func invalidateWebAuthnCachesAfterLogin(authState *AuthState) {
	if !shouldPersistWebAuthnCache(authState) {
		return
	}

	if err := authState.DropCachedWebAuthnUsers(); err != nil {
		_ = level.Warn(authState.Logger()).Log(
			definitions.LogKeyGUID, authState.Runtime.GUID,
			definitions.LogKeyMsg, "Failed to drop cached WebAuthn users after a login",
			definitions.LogKeyError, err,
		)
	}
}

// buildAuthenticatorSelection constructs the protocol.AuthenticatorSelection from the
// WebAuthn configuration. It maps string-based config values to their protocol equivalents.
func buildAuthenticatorSelection(webAuthnCfg config.WebAuthn) protocol.AuthenticatorSelection {
	authSelect := protocol.AuthenticatorSelection{
		UserVerification: mapUserVerification(webAuthnCfg.GetUserVerification()),
		ResidentKey:      mapResidentKey(webAuthnCfg.GetResidentKey()),
	}

	switch webAuthnCfg.GetAuthenticatorAttachment() {
	case "":
		// Do not select an authenticator attachment. Let the browser make the decision.
	case "platform":
		authSelect.AuthenticatorAttachment = protocol.Platform
	case "cross-platform":
		authSelect.AuthenticatorAttachment = protocol.CrossPlatform
	}

	if authSelect.ResidentKey == protocol.ResidentKeyRequirementRequired {
		authSelect.RequireResidentKey = protocol.ResidentKeyRequired()
	} else {
		authSelect.RequireResidentKey = protocol.ResidentKeyNotRequired()
	}

	return authSelect
}

// mapResidentKey converts a string resident key requirement to the protocol type.
func mapResidentKey(value string) protocol.ResidentKeyRequirement {
	switch value {
	case "preferred":
		return protocol.ResidentKeyRequirementPreferred
	case authInputReasonRequired:
		return protocol.ResidentKeyRequirementRequired
	default:
		return protocol.ResidentKeyRequirementDiscouraged
	}
}

// mapUserVerification converts a string user verification requirement to the protocol type.
func mapUserVerification(value string) protocol.UserVerificationRequirement {
	switch value {
	case "discouraged":
		return protocol.VerificationDiscouraged
	case authInputReasonRequired:
		return protocol.VerificationRequired
	default:
		return protocol.VerificationPreferred
	}
}

// updateWebAuthnCredentialAfterLogin returns the stored credential that signed in and its updated form with the new
// sign count and last-used time. A credential stored before RP binding is bound to the relying party that served the
// login, because a successful assertion proves it belongs there.
func updateWebAuthnCredentialAfterLogin(
	credentials []mfa.PersistentCredential,
	credential *webauthn.Credential,
	relyingParty mfa.RelyingPartyScope,
	now time.Time,
) (*mfa.PersistentCredential, *mfa.PersistentCredential) {
	if credential == nil {
		return nil, nil
	}

	var oldCredential *mfa.PersistentCredential

	for i := range credentials {
		if bytes.Equal(credentials[i].ID, credential.ID) {
			oldCredential = &credentials[i]
			break
		}
	}

	if oldCredential == nil {
		return nil, nil
	}

	if !isWebAuthnSignCountMonotonic(oldCredential.Authenticator.SignCount, credential.Authenticator.SignCount) {
		return nil, nil
	}

	newCredential := relyingParty.Bind(mfa.PersistentCredential{
		Credential: *credential,
		Name:       oldCredential.Name,
		RPID:       oldCredential.RPID,
		LastUsed:   now,
	})

	return oldCredential, &newCredential
}

func isWebAuthnSignCountMonotonic(oldSignCount uint32, newSignCount uint32) bool {
	if newSignCount == 0 && oldSignCount == 0 {
		return true
	}

	return newSignCount > oldSignCount
}

type webAuthnCredentialUpdater interface {
	UpdateWebAuthnCredential(oldCredential *mfa.PersistentCredential, newCredential *mfa.PersistentCredential) error
}

// persistWebAuthnLoginUpdate publishes the backend update, then replaces the credential in the in-memory user, so the
// caller can drop the cached users of every tenant afterwards.
func persistWebAuthnLoginUpdate(
	updater webAuthnCredentialUpdater,
	user *backend.User,
	oldCredential *mfa.PersistentCredential,
	newCredential *mfa.PersistentCredential,
) error {
	if updater == nil || user == nil || oldCredential == nil || newCredential == nil {
		return nil
	}

	if err := updater.UpdateWebAuthnCredential(oldCredential, newCredential); err != nil {
		return err
	}

	retained := user.Credentials[:0]
	replaced := false

	for _, credential := range user.Credentials {
		if bytes.Equal(credential.ID, newCredential.ID) {
			if !replaced {
				retained = append(retained, *newCredential)
				replaced = true
			}

			continue
		}

		retained = append(retained, credential)
	}

	clear(user.Credentials[len(retained):])
	user.Credentials = retained

	return nil
}

func shouldPersistWebAuthnCache(auth *AuthState) bool {
	if auth == nil {
		return true
	}

	if !auth.Runtime.RemoteBackendRef.IsZero() || auth.Runtime.UsedPassDBBackend == definitions.BackendRemote {
		return false
	}

	return true
}

func hashCredentialID(credentialID []byte) string {
	if len(credentialID) == 0 {
		return ""
	}

	sum := sha256.Sum256(credentialID)

	return hex.EncodeToString(sum[:])
}
