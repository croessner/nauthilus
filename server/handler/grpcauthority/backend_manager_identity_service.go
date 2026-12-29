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

package grpcauthority

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"time"

	commonv1 "github.com/croessner/nauthilus/v4/api/common/v1"
	identityv1 "github.com/croessner/nauthilus/v4/api/identity/v1"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/grpcapi/commonmapper"
	"github.com/croessner/nauthilus/v4/server/model/authdto"
	"github.com/croessner/nauthilus/v4/server/model/mfa"

	"github.com/go-webauthn/webauthn/webauthn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	// ErrWebAuthnCredentialStateMismatch reports a stale or missing persistent credential during compare-and-update.
	ErrWebAuthnCredentialStateMismatch = errors.New("webauthn credential state mismatch")
	// ErrAuthorityBackendAffinityMismatch reports an admitted identity that does not match the validated backend binding.
	ErrAuthorityBackendAffinityMismatch = errors.New("authority backend affinity mismatch")
)

// authorityIdentityGRPCMethods owns exact generated routes for authority identity operations.
var authorityIdentityGRPCMethods = map[AuthorityOperation]string{
	AuthorityOperationResolveUser:              identityv1.IdentityBackendService_ResolveUser_FullMethodName,
	AuthorityOperationGetMFAState:              identityv1.IdentityBackendService_GetMFAState_FullMethodName,
	AuthorityOperationBeginTOTPRegistration:    identityv1.IdentityBackendService_BeginTOTPRegistration_FullMethodName,
	AuthorityOperationFinishTOTPRegistration:   identityv1.IdentityBackendService_FinishTOTPRegistration_FullMethodName,
	AuthorityOperationVerifyTOTP:               identityv1.IdentityBackendService_VerifyTOTP_FullMethodName,
	AuthorityOperationDeleteTOTP:               identityv1.IdentityBackendService_DeleteTOTP_FullMethodName,
	AuthorityOperationGenerateRecoveryCodes:    identityv1.IdentityBackendService_GenerateRecoveryCodes_FullMethodName,
	AuthorityOperationUseRecoveryCode:          identityv1.IdentityBackendService_UseRecoveryCode_FullMethodName,
	AuthorityOperationDeleteRecoveryCodes:      identityv1.IdentityBackendService_DeleteRecoveryCodes_FullMethodName,
	AuthorityOperationGetWebAuthnCredentials:   identityv1.IdentityBackendService_GetWebAuthnCredentials_FullMethodName,
	AuthorityOperationSaveWebAuthnCredential:   identityv1.IdentityBackendService_SaveWebAuthnCredential_FullMethodName,
	AuthorityOperationUpdateWebAuthnCredential: identityv1.IdentityBackendService_UpdateWebAuthnCredential_FullMethodName,
	AuthorityOperationDeleteWebAuthnCredential: identityv1.IdentityBackendService_DeleteWebAuthnCredential_FullMethodName,
	AuthorityOperationListAppPasswords:         identityv1.IdentityBackendService_ListAppPasswords_FullMethodName,
	AuthorityOperationAddAppPassword:           identityv1.IdentityBackendService_AddAppPassword_FullMethodName,
	AuthorityOperationDeleteAppPasswords:       identityv1.IdentityBackendService_DeleteAppPasswords_FullMethodName,
}

// BackendManagerIdentityServiceDeps contains domain dependencies for authority identity operations.
type BackendManagerIdentityServiceDeps struct {
	AuthService core.AuthApplicationService
	AuthDeps    core.AuthDeps
}

type backendManagerIdentityService struct {
	authService core.AuthApplicationService
	authDeps    core.AuthDeps
	totpPending *pendingTOTPStore
}

// NewBackendManagerIdentityService constructs the default authority identity service.
func NewBackendManagerIdentityService(deps BackendManagerIdentityServiceDeps) AuthorityIdentityService {
	return &backendManagerIdentityService{
		authService: deps.AuthService,
		authDeps:    deps.AuthDeps,
		totpPending: newPendingTOTPStore(10 * time.Minute),
	}
}

type pendingTOTPRegistration struct {
	expiresAt time.Time
	backend   BackendRefPayload
	username  string
	secret    string
}

type pendingTOTPStore struct {
	ttl     time.Duration
	mu      sync.Mutex
	entries map[string]pendingTOTPRegistration
}

func newPendingTOTPStore(ttl time.Duration) *pendingTOTPStore {
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}

	return &pendingTOTPStore{
		ttl:     ttl,
		entries: make(map[string]pendingTOTPRegistration),
	}
}

func (s *pendingTOTPStore) create(username string, backend BackendRefPayload, secret string) (string, time.Time, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", time.Time{}, err
	}

	id := base64.RawURLEncoding.EncodeToString(tokenBytes)
	expiresAt := time.Now().UTC().Add(s.ttl)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneLocked(time.Now().UTC())
	s.entries[id] = pendingTOTPRegistration{
		expiresAt: expiresAt,
		backend:   backend,
		username:  username,
		secret:    secret,
	}

	return id, expiresAt, nil
}

// consumeValid retains the pending registration when user-code validation fails.
func (s *pendingTOTPStore) consumeValid(
	id string,
	username string,
	backend BackendRefPayload,
	validate func(string) error,
) (string, bool, error) {
	if s == nil || id == "" {
		return "", false, nil
	}

	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneLocked(now)

	registration, ok := s.entries[id]
	if !ok || registration.username != username || !sameBackendBinding(registration.backend, backend) {
		return "", false, nil
	}

	if err := validate(registration.secret); err != nil {
		return "", true, err
	}

	delete(s.entries, id)

	return registration.secret, true, nil
}

func (s *pendingTOTPStore) pruneLocked(now time.Time) {
	for id, registration := range s.entries {
		if !now.Before(registration.expiresAt) {
			delete(s.entries, id)
		}
	}
}

func sameBackendBinding(left BackendRefPayload, right BackendRefPayload) bool {
	return left.Type == right.Type &&
		left.Name == right.Name &&
		left.Protocol == right.Protocol &&
		left.Authority == right.Authority &&
		left.Username == right.Username &&
		left.ServicePrincipal == right.ServicePrincipal
}

func (s *backendManagerIdentityService) ResolveUser(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationResolveUser

	entryPoint := core.AuthnEntryBackchannel
	if backendBindingPresent(input.Backend) {
		entryPoint = core.AuthnEntryIDPMFABackend
	}

	_, outcome, err := s.lookupIdentity(ctx, input, entryPoint)
	if err != nil {
		return nil, err
	}

	if backendBindingPresent(input.Backend) {
		if err = validateAuthorityBackendAffinity(input, outcome); err != nil {
			return nil, err
		}
	}

	backend := backendPayloadFromOutcome(ctx, input, outcome)

	mfaState, err := s.resolveMFAStateForSnapshot(ctx, input, backend)
	if err != nil {
		return nil, err
	}

	release := releaseRequestedAttributes(
		outcome.Attributes,
		input.Attributes,
		outcome.TOTPSecretField,
		outcome.TOTPRecoveryField,
	)

	return &AuthorityIdentityResult{
		Status:            authDecisionStatus(outcome.Decision, outcome.StatusMessage, outcome.Error),
		User:              userSnapshotFromOutcomeWithAttributes(input, outcome, backend, mfaState, release.Attributes),
		Backend:           backend,
		MissingAttributes: release.Missing,
		DeniedAttributes:  release.Denied,
	}, nil
}

func (s *backendManagerIdentityService) resolveMFAStateForSnapshot(
	ctx context.Context,
	input AuthorityIdentityInput,
	backend BackendRefPayload,
) (AuthorityMFAState, error) {
	if !input.IncludeMFAState {
		return AuthorityMFAState{}, nil
	}

	result, err := s.GetMFAState(ctx, AuthorityIdentityInput{
		Operation:                  AuthorityOperationGetMFAState,
		Context:                    input.Context,
		Username:                   resolvedIdentityAccount(input, backend),
		Backend:                    backend,
		IncludeWebAuthnCredentials: input.IncludeWebAuthnCredentials,
	})
	if err != nil {
		return AuthorityMFAState{}, err
	}

	return result.GetMFA(), nil
}

// resolvedIdentityAccount names the account an identity operation acts on: the account the login of the reference
// resolved to, as every later identity operation of the edge addresses it. A master-user login names its target, so
// MFA state and pending registrations belong to the account, whichever of its names the caller sent.
func resolvedIdentityAccount(input AuthorityIdentityInput, backend BackendRefPayload) string {
	return nonEmpty(backend.Account, input.Username)
}

func backendPayloadFromOutcome(ctx context.Context, input AuthorityIdentityInput, outcome *core.AuthOutcome) BackendRefPayload {
	caller := authorityCallerFromContext(ctx)

	return BackendRefPayload{
		Type:              outcome.Backend.String(),
		Name:              definitions.EffectiveBackendName(outcome.BackendName),
		Protocol:          input.Context.GetProtocol(),
		Authority:         outcome.RemoteBackendRef.Authority,
		Username:          input.Username,
		Account:           firstAttributeValue(outcome.Attributes, outcome.AccountField, input.Username),
		ServicePrincipal:  caller.Principal,
		EdgeClusterID:     caller.EdgeClusterID,
		EdgeInstanceID:    input.Context.GetEdgeInstance(),
		EdgeRequestID:     input.Context.GetEdgeRequestId(),
		AllowedOperations: allowedOperationsAfterAuth(AuthorityOperationLookupIdentity),
	}
}

func userSnapshotFromOutcome(
	input AuthorityIdentityInput,
	outcome *core.AuthOutcome,
	backend BackendRefPayload,
	mfaState AuthorityMFAState,
) *AuthorityUserSnapshot {
	release := releaseRequestedAttributes(
		outcome.Attributes,
		input.Attributes,
		outcome.TOTPSecretField,
		outcome.TOTPRecoveryField,
	)

	return userSnapshotFromOutcomeWithAttributes(input, outcome, backend, mfaState, release.Attributes)
}

func userSnapshotFromOutcomeWithAttributes(
	input AuthorityIdentityInput,
	outcome *core.AuthOutcome,
	backend BackendRefPayload,
	mfaState AuthorityMFAState,
	attributes map[string][]string,
) *AuthorityUserSnapshot {
	uniqueUserID := ""
	displayName := ""

	if standardIdentityRequested(input.Attributes) {
		uniqueUserID = firstAttributeValue(outcome.Attributes, outcome.UniqueUserIDField, "")
		displayName = firstAttributeValue(outcome.Attributes, outcome.DisplayNameField, backend.Account)
	}

	return &AuthorityUserSnapshot{
		Username:                input.Username,
		Account:                 backend.Account,
		UniqueUserID:            uniqueUserID,
		DisplayName:             displayName,
		Attributes:              attributes,
		Groups:                  groupsForRequest(outcome.Groups, input.Attributes),
		GroupDistinguishedNames: groupDistinguishedNamesForRequest(outcome.GroupDistinguishedNames, input.Attributes),
		Backend:                 backend,
		MFA:                     mfaState,
	}
}

func (s *backendManagerIdentityService) GetMFAState(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationGetMFAState

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	passDBResult, passErr := manager.PassDB(auth)
	if passErr != nil {
		return nil, passErr
	}

	if passDBResult != nil {
		applyPassDBResult(auth, passDBResult)
	}

	var credentials []mfa.PersistentCredential
	if input.IncludeWebAuthnCredentials {
		credentials, err = manager.GetWebAuthnCredentials(auth)
		if err != nil {
			return nil, err
		}
	}

	state := AuthorityMFAState{
		HasTOTP:           auth.GetTOTPSecret() != "",
		RecoveryCodeCount: uint32(len(auth.GetTOTPRecoveryCodes())),
		HasWebAuthn:       len(credentials) > 0,
		Credentials:       credentials,
	}

	return &AuthorityIdentityResult{
		Status:  okOperationStatus(),
		MFA:     state,
		Backend: input.Backend,
	}, nil
}

// BeginTOTPRegistration creates pending TOTP setup material with the settings of the tenant that owns the call.
func (s *backendManagerIdentityService) BeginTOTPRegistration(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationBeginTOTPRegistration

	auth, _, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	registration, err := auth.TOTPSettings().Generate(input.Username)
	if err != nil {
		return nil, err
	}

	secret := registration.Secret

	pendingID, expiresAt, err := s.totpPending.create(resolvedIdentityAccount(input, input.Backend), input.Backend, secret)
	if err != nil {
		return nil, err
	}

	return &AuthorityIdentityResult{
		Status:                okOperationStatus(),
		Backend:               input.Backend,
		PendingRegistrationID: pendingID,
		TOTPSecret:            secret,
		OTPAuthURL:            registration.OTPAuthURL,
		ExpiresAt:             expiresAt,
	}, nil
}

// FinishTOTPRegistration applies the authority-owned MFA operation and invalidates cached identity state after writes.
func (s *backendManagerIdentityService) FinishTOTPRegistration(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationFinishTOTPRegistration

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	secret, ok, validationErr := s.totpPending.consumeValid(
		input.PendingRegistrationID,
		resolvedIdentityAccount(input, input.Backend),
		input.Backend,
		func(secret string) error {
			return auth.TOTPSettings().Validate(input.Code, secret)
		},
	)
	if !ok {
		return &AuthorityIdentityResult{
			Status:  validationOperationStatus("totp_pending_invalid", "TOTP registration is invalid or expired"),
			Backend: input.Backend,
		}, nil
	}

	if validationErr != nil {
		return &AuthorityIdentityResult{
			Status:  validationOperationStatus("totp_invalid", "TOTP code is invalid"),
			Backend: input.Backend,
		}, nil
	}

	if err = manager.AddTOTPSecret(auth, core.NewTOTPSecret(secret)); err != nil {
		return nil, err
	}

	auth.PurgeCacheFor(auth.GetAccount())

	return changedMFAResult(input.Backend), nil
}

// consumeMFAAttempt reserves capacity using the admitted backend identity.
func (s *backendManagerIdentityService) consumeMFAAttempt(ctx context.Context, auth *core.AuthState) error {
	identity := auth.GetUniqueUserID()
	if identity == "" {
		identity = auth.Runtime.AccountName
	}

	return core.ConsumeMFAAttempt(ctx, s.authDeps, identity)
}

func (s *backendManagerIdentityService) VerifyTOTP(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationVerifyTOTP

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	if err := s.consumeMFAAttempt(ctx, auth); err != nil {
		return nil, err
	}

	passDBResult, passErr := manager.PassDB(auth)
	if passErr != nil {
		return nil, passErr
	}

	if passDBResult != nil {
		applyPassDBResult(auth, passDBResult)
	}

	err = auth.TOTPSettings().Validate(input.Code, auth.GetTOTPSecret())
	valid := err == nil

	result := &AuthorityIdentityResult{
		Status:  okOperationStatus(),
		Backend: input.Backend,
		Valid:   valid,
		MFA: AuthorityMFAState{
			HasTOTP:           auth.GetTOTPSecret() != "",
			RecoveryCodeCount: uint32(len(auth.GetTOTPRecoveryCodes())),
		},
	}

	return result, nil
}

// DeleteTOTP applies the authority-owned MFA operation and invalidates cached identity state after writes.
func (s *backendManagerIdentityService) DeleteTOTP(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationDeleteTOTP

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	if err = manager.DeleteTOTPSecret(auth); err != nil {
		return nil, err
	}

	auth.PurgeCacheFor(auth.GetAccount())

	return changedMFAResult(input.Backend), nil
}

// GenerateRecoveryCodes applies the authority-owned MFA operation and invalidates cached identity state after writes.
func (s *backendManagerIdentityService) GenerateRecoveryCodes(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationGenerateRecoveryCodes

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	recovery, err := core.GenerateBackupCodes()
	if err != nil {
		return nil, err
	}

	codes := recovery.GetCodes()
	if input.Count > 0 && int(input.Count) < len(codes) {
		codes = codes[:input.Count]
		recovery = mfa.NewTOTPRecovery(codes)
	}

	if err = manager.AddTOTPRecoveryCodes(auth, recovery); err != nil {
		return nil, err
	}

	auth.PurgeCacheFor(auth.GetAccount())

	return &AuthorityIdentityResult{
		Status:            okOperationStatus(),
		Backend:           input.Backend,
		Changed:           true,
		RecoveryCodes:     append([]string(nil), codes...),
		RecoveryCodeCount: uint32(len(codes)),
	}, nil
}

// UseRecoveryCode applies the authority-owned MFA operation and invalidates cached identity state after writes.
func (s *backendManagerIdentityService) UseRecoveryCode(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationUseRecoveryCode

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	if err := s.consumeMFAAttempt(ctx, auth); err != nil {
		return nil, err
	}

	valid, remaining, err := core.ConsumeRecoveryCode(auth, manager, input.Code)
	if err != nil {
		return nil, err
	}

	return recoveryUseResult(input.Backend, valid, remaining), nil
}

func recoveryUseResult(backend BackendRefPayload, valid bool, remaining int) *AuthorityIdentityResult {
	return &AuthorityIdentityResult{
		Status:                     okOperationStatus(),
		Backend:                    backend,
		Changed:                    valid,
		Valid:                      valid,
		RemainingRecoveryCodeCount: uint32(remaining),
		MFA: AuthorityMFAState{
			RecoveryCodeCount: uint32(remaining),
		},
	}
}

// DeleteRecoveryCodes applies the authority-owned MFA operation and invalidates cached identity state after writes.
func (s *backendManagerIdentityService) DeleteRecoveryCodes(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationDeleteRecoveryCodes

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	if err = manager.DeleteTOTPRecoveryCodes(auth); err != nil {
		return nil, err
	}

	auth.PurgeCacheFor(auth.GetAccount())

	return changedMFAResult(input.Backend), nil
}

func (s *backendManagerIdentityService) GetWebAuthnCredentials(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationGetWebAuthnCredentials

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	credentials, err := manager.GetWebAuthnCredentials(auth)
	if err != nil {
		return nil, err
	}

	return &AuthorityIdentityResult{
		Status:      okOperationStatus(),
		Backend:     input.Backend,
		Credentials: credentials,
		MFA: AuthorityMFAState{
			HasWebAuthn: len(credentials) > 0,
			Credentials: credentials,
		},
	}, nil
}

// SaveWebAuthnCredential applies the authority-owned MFA operation and invalidates cached identity state after writes.
func (s *backendManagerIdentityService) SaveWebAuthnCredential(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationSaveWebAuthnCredential

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	if err = manager.SaveWebAuthnCredential(auth, input.Credential); err != nil {
		return nil, err
	}

	if err = invalidateWebAuthnState(auth); err != nil {
		return nil, err
	}

	return changedMFAResult(input.Backend), nil
}

// UpdateWebAuthnCredential applies the authority-owned MFA operation and invalidates cached identity state after writes.
func (s *backendManagerIdentityService) UpdateWebAuthnCredential(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationUpdateWebAuthnCredential

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	if err = compareWebAuthnCredentialState(manager, auth, input.OldCredential, input.NewCredential); err != nil {
		return nil, err
	}

	if err = manager.UpdateWebAuthnCredential(auth, input.OldCredential, input.NewCredential); err != nil {
		return nil, err
	}

	if err = invalidateWebAuthnState(auth); err != nil {
		return nil, err
	}

	return changedMFAResult(input.Backend), nil
}

// DeleteWebAuthnCredential applies the authority-owned MFA operation and invalidates cached identity state after writes.
func (s *backendManagerIdentityService) DeleteWebAuthnCredential(ctx context.Context, input AuthorityIdentityInput) (*AuthorityIdentityResult, error) {
	input.Operation = AuthorityOperationDeleteWebAuthnCredential

	auth, manager, err := s.authAndManager(ctx, input)
	if err != nil {
		return nil, err
	}

	if err = manager.DeleteWebAuthnCredential(auth, &mfa.PersistentCredential{
		Credential: webauthn.Credential{ID: append([]byte(nil), input.CredentialID...)},
	}); err != nil {
		return nil, err
	}

	if err = invalidateWebAuthnState(auth); err != nil {
		return nil, err
	}

	return changedMFAResult(input.Backend), nil
}

// invalidateWebAuthnState makes a written passkey change visible everywhere: it drops the cached WebAuthn user of every
// tenant, because tenants may share the backend, and purges the positive cache of the backend account.
func invalidateWebAuthnState(auth *core.AuthState) error {
	err := auth.DropCachedWebAuthnUsers()

	auth.PurgeCacheFor(auth.GetAccount())

	return err
}

func compareWebAuthnCredentialState(
	manager core.BackendManager,
	auth *core.AuthState,
	oldCredential *mfa.PersistentCredential,
	newCredential *mfa.PersistentCredential,
) error {
	if manager == nil || auth == nil || oldCredential == nil || newCredential == nil {
		return ErrWebAuthnCredentialStateMismatch
	}

	if !bytes.Equal(oldCredential.ID, newCredential.ID) {
		return ErrWebAuthnCredentialStateMismatch
	}

	credentials, err := manager.GetWebAuthnCredentials(auth)
	if err != nil {
		return err
	}

	for index := range credentials {
		stored := credentials[index]
		if !bytes.Equal(stored.ID, oldCredential.ID) {
			continue
		}

		if stored.Authenticator.SignCount != oldCredential.Authenticator.SignCount {
			return ErrWebAuthnCredentialStateMismatch
		}

		return nil
	}

	return ErrWebAuthnCredentialStateMismatch
}

func (s *backendManagerIdentityService) authAndManager(
	ctx context.Context,
	input AuthorityIdentityInput,
) (*core.AuthState, core.BackendManager, error) {
	authInput, outcome, err := s.lookupIdentity(ctx, input, core.AuthnEntryIDPMFABackend)
	if err != nil {
		return nil, nil, err
	}

	if err = validateSuccessfulAuthorityIdentityOutcome(outcome); err != nil {
		return nil, nil, err
	}

	if err = validateAuthorityBackendAffinity(input, outcome); err != nil {
		return nil, nil, err
	}

	auth, err := core.NewIDPSpecializedAuthState(nil, s.authDeps, authInput, outcome)
	if err != nil {
		return nil, nil, err
	}

	manager := auth.GetBackendManager(outcome.Backend, outcome.BackendName)
	if manager == nil {
		return nil, nil, errors.New("identity backend manager is not available")
	}

	return auth, manager, nil
}

// lookupIdentity admits one authority identity operation through the shared application boundary.
func (s *backendManagerIdentityService) lookupIdentity(
	ctx context.Context,
	input AuthorityIdentityInput,
	entryPoint core.AuthnEntryPoint,
) (core.AuthInput, *core.AuthOutcome, error) {
	applicationCtx, authInput, err := s.prepareIdentityLookup(ctx, input, entryPoint)
	if err != nil {
		return core.AuthInput{}, nil, err
	}

	outcome, lookupErr := s.authService.LookupIdentity(applicationCtx, authInput)
	if err = validateAuthorityIdentityLookupResult(outcome, lookupErr); err != nil {
		return core.AuthInput{}, nil, err
	}

	return authInput, outcome, nil
}

// prepareIdentityLookup builds one exact host-owned application invocation.
func (s *backendManagerIdentityService) prepareIdentityLookup(
	ctx context.Context,
	input AuthorityIdentityInput,
	entryPoint core.AuthnEntryPoint,
) (context.Context, core.AuthInput, error) {
	if s == nil || s.authService == nil {
		return nil, core.AuthInput{}, status.Error(codes.Internal, "auth application service is not configured")
	}

	fullMethod := authorityIdentityGRPCMethod(input.Operation)
	if fullMethod == "" {
		return nil, core.AuthInput{}, status.Error(codes.Internal, "authority identity operation is not configured")
	}

	authInput := authorityIdentityApplicationInput(input, entryPoint)

	return authInputWithGRPCTransport(ctx, s.authDeps.Cfg, authInput, fullMethod)
}

// validateAuthorityIdentityLookupResult rejects application errors and missing outcomes uniformly.
func validateAuthorityIdentityLookupResult(outcome *core.AuthOutcome, err error) error {
	if err != nil {
		return err
	}

	if outcome == nil {
		return status.Error(codes.Internal, "lookup identity returned no outcome")
	}

	return nil
}

// authorityIdentityApplicationInput maps bounded identity, client, protocol, and affinity facts.
func authorityIdentityApplicationInput(input AuthorityIdentityInput, entryPoint core.AuthnEntryPoint) core.AuthInput {
	authInput := core.NewAuthInputFromStructuredRequest(
		definitions.ServGRPC,
		core.AuthModeLookupIdentity,
		identityRequestToAuthDTO(input),
	)
	authInput.EntryPoint = entryPoint
	authInput.CorrelationID = input.Context.GetEdgeRequestId()
	authInput.Context.SAMLEntityID = input.Context.GetSamlEntityId()
	authInput.IDP = core.NewAuthIDPContext(
		core.IDPRequestContext{},
		identityAttributeRequestFromProto(input.Attributes),
		remoteBackendRefFromPayload(input.Backend),
	).WithOIDCClient(authInput.IDP.Client)

	return authInput
}

// identityAttributeRequestFromProto detaches requested identity-release fields from transport input.
func identityAttributeRequestFromProto(input *identityv1.AttributeRequest) *core.IdentityAttributeRequest {
	if input == nil {
		return nil
	}

	return &core.IdentityAttributeRequest{
		Names:                          append([]string(nil), input.GetNames()...),
		IncludeStandardIdentity:        input.GetIncludeStandardIdentity(),
		IncludeGroups:                  input.GetIncludeGroups(),
		IncludeGroupDistinguishedNames: input.GetIncludeGroupDns(),
		ReportMissing:                  input.GetReportMissing(),
	}
}

// remoteBackendRefFromPayload projects only the validated backend-affinity fields.
func remoteBackendRefFromPayload(input BackendRefPayload) core.RemoteBackendRef {
	return core.RemoteBackendRef{
		Type:      input.Type,
		Name:      input.Name,
		Protocol:  input.Protocol,
		Authority: input.Authority,
	}
}

// backendBindingPresent reports whether a validated backend affinity was supplied.
func backendBindingPresent(input BackendRefPayload) bool {
	return input.Type != "" || input.Name != "" || input.Protocol != "" || input.Authority != "" ||
		input.Username != "" || input.Account != ""
}

// validateSuccessfulAuthorityIdentityOutcome rejects non-admitted outcomes before backend work.
func validateSuccessfulAuthorityIdentityOutcome(outcome *core.AuthOutcome) error {
	if outcome == nil {
		return status.Error(codes.Internal, "lookup identity returned no outcome")
	}

	switch outcome.Decision {
	case core.AuthDecisionOK:
		return nil
	case core.AuthDecisionFail:
		return status.Error(codes.PermissionDenied, "identity lookup was denied")
	case core.AuthDecisionTempFail:
		return status.Error(codes.Unavailable, "identity lookup is temporarily unavailable")
	default:
		return status.Error(codes.Internal, "identity lookup returned no terminal decision")
	}
}

// validateAuthorityBackendAffinity compares the admitted backend projection to the validated capability.
func validateAuthorityBackendAffinity(input AuthorityIdentityInput, outcome *core.AuthOutcome) error {
	if outcome == nil || !completeAuthorityBackendBinding(input) {
		return ErrAuthorityBackendAffinityMismatch
	}

	expectedBackend := backendTypeFromRef(input.Backend.Type)
	expectedAccount := nonEmpty(input.Backend.Account, input.Backend.Username)
	expectedRef := remoteBackendRefFromPayload(input.Backend)

	if expectedBackend == definitions.BackendUnknown || !input.Backend.namesIdentity(input.Username) ||
		outcome.Backend != expectedBackend || outcome.BackendName != input.Backend.Name ||
		outcome.Protocol != input.Backend.Protocol || outcome.Account != expectedAccount ||
		outcome.RemoteBackendRef != expectedRef {
		return ErrAuthorityBackendAffinityMismatch
	}

	return nil
}

// completeAuthorityBackendBinding requires all manager-selection and identity binding fields.
func completeAuthorityBackendBinding(input AuthorityIdentityInput) bool {
	return input.Username != "" && input.Backend.Type != "" && input.Backend.Name != "" &&
		input.Backend.Protocol != "" && input.Backend.Username != "" &&
		nonEmpty(input.Backend.Account, input.Backend.Username) != ""
}

// authorityIdentityGRPCMethod returns the generated method bound to one host-owned operation.
func authorityIdentityGRPCMethod(operation AuthorityOperation) string {
	return authorityIdentityGRPCMethods[operation]
}

// identityRequestToAuthDTO maps the request context of an identity operation to the structured auth request,
// with the facts of the OIDC client bound to the client ID the context names.
func identityRequestToAuthDTO(input AuthorityIdentityInput) authdto.Request {
	request := authdto.Request{
		Username: input.Username,
		Protocol: nonEmpty(input.Backend.Protocol, definitions.ProtoDefault),
	}

	if input.Context == nil {
		return request
	}

	request.ClientIP = input.Context.GetClientIp()
	request.ClientPort = input.Context.GetClientPort()
	request.ClientHostname = input.Context.GetClientHostname()
	request.ClientID = input.Context.GetClientId()
	request.ExternalSessionID = input.Context.GetExternalSessionId()
	request.UserAgent = input.Context.GetUserAgent()
	request.LocalIP = input.Context.GetLocalIp()
	request.LocalPort = input.Context.GetLocalPort()
	request.Protocol = nonEmpty(input.Context.GetProtocol(), request.Protocol)
	request.Method = input.Context.GetMethod()
	request.OIDCCID = input.Context.GetOidcCid()
	request.OIDCClient = commonmapper.OIDCClientFactsFromProto(request.OIDCCID, input.Context.GetOidcClient())
	request.AuthLoginAttempt = uint(input.Context.GetAuthLoginAttempt())

	return request
}

func backendTypeFromRef(value string) definitions.Backend {
	switch value {
	case definitions.BackendCacheName:
		return definitions.BackendCache
	case definitions.BackendLDAPName:
		return definitions.BackendLDAP
	case definitions.BackendLuaName:
		return definitions.BackendLua
	case definitions.BackendTestName:
		return definitions.BackendTest
	case definitions.BackendLocalCacheName:
		return definitions.BackendLocalCache
	case definitions.BackendRemoteName:
		return definitions.BackendRemote
	case definitions.BackendPluginName:
		return definitions.BackendPlugin
	default:
		return definitions.BackendUnknown
	}
}

type attributeRelease struct {
	Attributes map[string][]string
	Missing    []string
	Denied     []string
}

func releaseRequestedAttributes(attributes bktype.AttributeMapping, request *identityv1.AttributeRequest, deniedNames ...string) attributeRelease {
	release := attributeRelease{}
	if request == nil || len(request.GetNames()) == 0 {
		return release
	}

	reportDiagnostics := request.GetReportMissing()
	denied := deniedAttributeSet(deniedNames...)
	released := make(map[string][]string, len(request.GetNames()))

	for _, name := range uniqueRequestedAttributeNames(request.GetNames()) {
		release.applyRequestedAttribute(name, attributes, released, denied, reportDiagnostics)
	}

	if len(released) > 0 {
		release.Attributes = released
	}

	return release
}

func (r *attributeRelease) applyRequestedAttribute(
	name string,
	attributes bktype.AttributeMapping,
	released map[string][]string,
	denied map[string]struct{},
	reportDiagnostics bool,
) {
	if isFirstClassIdentityAttributeName(name) {
		return
	}

	if isDeniedAttributeName(name, denied) {
		r.recordDenied(name, reportDiagnostics)

		return
	}

	values, ok := attributes[name]
	if !ok || len(values) == 0 {
		r.recordMissing(name, reportDiagnostics)

		return
	}

	released[name] = stringifyAttributeValues(values)
}

func (r *attributeRelease) recordDenied(name string, reportDiagnostics bool) {
	if reportDiagnostics {
		r.Denied = append(r.Denied, name)
	}
}

func (r *attributeRelease) recordMissing(name string, reportDiagnostics bool) {
	if reportDiagnostics {
		r.Missing = append(r.Missing, name)
	}
}

func uniqueRequestedAttributeNames(names []string) []string {
	seen := make(map[string]struct{}, len(names))
	result := make([]string, 0, len(names))

	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}

		if _, duplicate := seen[name]; duplicate {
			continue
		}

		seen[name] = struct{}{}
		result = append(result, name)
	}

	return result
}

func deniedAttributeSet(names ...string) map[string]struct{} {
	if len(names) == 0 {
		return nil
	}

	result := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name != "" {
			result[name] = struct{}{}
		}
	}

	return result
}

func groupsForRequest(groups []string, request *identityv1.AttributeRequest) []string {
	if request != nil && request.GetIncludeGroups() {
		return append([]string(nil), groups...)
	}

	return nil
}

func groupDistinguishedNamesForRequest(groupDistinguishedNames []string, request *identityv1.AttributeRequest) []string {
	if request != nil && request.GetIncludeGroupDns() {
		return append([]string(nil), groupDistinguishedNames...)
	}

	return nil
}

func standardIdentityRequested(request *identityv1.AttributeRequest) bool {
	return request == nil || request.GetIncludeStandardIdentity()
}

func isFirstClassIdentityAttributeName(name string) bool {
	switch name {
	case "groups", "group_dns":
		return true
	default:
		return false
	}
}

func isDeniedAttributeName(name string, configured map[string]struct{}) bool {
	if _, denied := configured[name]; denied {
		return true
	}

	lower := strings.ToLower(name)

	return strings.Contains(lower, "totp") ||
		strings.Contains(lower, "recovery") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "privatekey") ||
		strings.Contains(lower, "private_key") ||
		strings.Contains(lower, "bearer")
}

func firstAttributeValue(attributes bktype.AttributeMapping, field string, fallback string) string {
	if field == "" {
		return fallback
	}

	values := stringifyAttributeValues(attributes[field])
	if len(values) == 0 {
		return fallback
	}

	return values[0]
}

func applyPassDBResult(auth *core.AuthState, result *core.PassDBResult) {
	if auth == nil || result == nil {
		return
	}

	auth.Runtime.UsedPassDBBackend = result.Backend
	auth.Runtime.BackendName = result.BackendName
	auth.Runtime.AccountName = result.Account
	auth.Runtime.AccountField = result.AccountField
	auth.Runtime.TOTPSecretField = result.TOTPSecretField
	auth.Runtime.TOTPRecoveryField = result.TOTPRecoveryField
	auth.Runtime.UniqueUserIDField = result.UniqueUserIDField
	auth.Runtime.DisplayNameField = result.DisplayNameField
	auth.Runtime.Authenticated = result.Authenticated
	auth.Runtime.UserFound = result.UserFound
	auth.ReplaceAllAttributes(result.Attributes)
	auth.Groups.Groups = append([]string(nil), result.Groups...)
	auth.Groups.GroupDistinguishedNames = append([]string(nil), result.GroupDistinguishedNames...)
}

func authDecisionStatus(decision core.AuthDecision, message string, errText string) *commonv1.OperationStatus {
	switch decision {
	case core.AuthDecisionOK:
		return okOperationStatus()
	case core.AuthDecisionFail:
		return &commonv1.OperationStatus{
			Result:      commonv1.OperationResult_OPERATION_RESULT_FAIL,
			ErrorCode:   errText,
			SafeMessage: message,
		}
	case core.AuthDecisionTempFail:
		return &commonv1.OperationStatus{
			Result:      commonv1.OperationResult_OPERATION_RESULT_TEMPFAIL,
			ErrorCode:   errText,
			SafeMessage: message,
		}
	default:
		return &commonv1.OperationStatus{Result: commonv1.OperationResult_OPERATION_RESULT_UNSPECIFIED}
	}
}

func validationOperationStatus(code string, message string) *commonv1.OperationStatus {
	return &commonv1.OperationStatus{
		Result:      commonv1.OperationResult_OPERATION_RESULT_DENIED,
		ErrorCode:   code,
		SafeMessage: message,
	}
}

func okOperationStatus() *commonv1.OperationStatus {
	return &commonv1.OperationStatus{Result: commonv1.OperationResult_OPERATION_RESULT_OK}
}

func changedMFAResult(backend BackendRefPayload) *AuthorityIdentityResult {
	return &AuthorityIdentityResult{
		Status:  okOperationStatus(),
		Backend: backend,
		Changed: true,
	}
}
