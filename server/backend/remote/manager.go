// Package remote implements edge-side backends backed by a Nauthilus authority.
package remote

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"

	authv1 "github.com/croessner/nauthilus/v4/api/auth/v1"
	commonv1 "github.com/croessner/nauthilus/v4/api/common/v1"
	identityv1 "github.com/croessner/nauthilus/v4/api/identity/v1"
	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/grpcapi/authmapper"
	"github.com/croessner/nauthilus/v4/server/grpcapi/identitymapper"
	authorityclient "github.com/croessner/nauthilus/v4/server/grpcclient/authority"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/model/authdto"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// None of the remote errors is a statement about the user's credentials, so none of them is counted as an
// authentication failure. A wrong password is a regular authority result, not an error.
//
//   - Unavailable is a technical fault and answers a temporary failure.
//   - Denied is a decline: the remote backend is not responsible and the next backend decides.
//   - CallerRejected is a Denied caused by the authority refusing the edge's own caller credentials
//     (UNAUTHENTICATED). PERMISSION_DENIED is a plain Denied.
//   - Rejected means the authority refused a malformed or conflicting request. It answers a temporary failure,
//     because the request could not be decided.
var (
	ErrRemoteAuthorityUnavailable = stderrors.New("remote authority unavailable")
	// ErrRemoteOperationDenied means allowed_operations does not cover this
	// operation. The backend declines rather than fails, so the remaining
	// backends in the chain still decide the request.
	ErrRemoteOperationDenied = fmt.Errorf("%w: remote backend operation denied", errors.ErrBackendNotResponsible)
	// ErrRemoteCallerRejected means the authority answered UNAUTHENTICATED to the edge's caller credentials.
	// It declines like ErrRemoteOperationDenied and is logged, so an invalid edge credential stays visible
	// when the chain falls through to another backend. PERMISSION_DENIED is not a caller rejection: the
	// authority also answers it for user-level results, so it maps to ErrRemoteOperationDenied.
	ErrRemoteCallerRejected = fmt.Errorf("%w: remote authority rejected the edge caller credentials", ErrRemoteOperationDenied)
	// ErrRemoteAuthorityRejected means the authority refused the request itself (invalid argument, failed
	// precondition, conflict). It is classified as a temporary backend failure.
	ErrRemoteAuthorityRejected = fmt.Errorf("%w: remote authority rejected operation", errors.ErrBackendTemporaryFailure)
)

const (
	remoteIdentityAccountField      = "__nauthilus_remote_account__"
	remoteIdentityUniqueUserIDField = "__nauthilus_remote_unique_user_id__"
	remoteIdentityDisplayNameField  = "__nauthilus_remote_display_name__"
)

// Manager implements core.BackendManager through an outbound authority client.
type Manager struct {
	client        authorityclient.Client
	cfg           *config.RemoteBackendSection
	logger        *slog.Logger
	backendName   string
	authorityName string
}

var _ core.BackendManager = (*Manager)(nil)
var _ core.PublicMFAStateProvider = (*Manager)(nil)
var _ core.RemoteMFAOperations = (*Manager)(nil)

type remoteConfigProvider interface {
	GetRemoteBackend(name string) (*config.RemoteBackendSection, bool)
	GetNauthilusAuthorityClient(name string) (*config.NauthilusAuthorityClientSection, bool)
}

func init() {
	core.RegisterBackendManagerFactory(definitions.BackendRemote, NewBackendManager)
}

// NewBackendManager constructs a remote backend manager from core dependencies.
func NewBackendManager(backendName string, deps core.AuthDeps) core.BackendManager {
	if backendName == "" {
		backendName = definitions.DefaultBackendName
	}

	provider, ok := deps.Cfg.(remoteConfigProvider)
	if deps.Cfg == nil || !ok {
		return nil
	}

	remoteCfg, ok := provider.GetRemoteBackend(backendName)
	if !ok {
		return &Manager{backendName: backendName}
	}

	authorityCfg, ok := provider.GetNauthilusAuthorityClient(remoteCfg.GetAuthority())
	if !ok {
		return &Manager{cfg: remoteCfg, backendName: backendName, authorityName: remoteCfg.GetAuthority()}
	}

	artifacts, _ := config.ArtifactSnapshotFor(deps.Cfg)
	tokenSource := newAuthorityTokenSource(remoteCfg.GetAuthority(), authorityCfg, artifacts, deps)

	client, err := authorityClientFor(remoteCfg.GetAuthority(), authorityCfg, artifacts, tokenSource, deps.Logger)
	if err != nil {
		return &Manager{cfg: remoteCfg, backendName: backendName, authorityName: remoteCfg.GetAuthority()}
	}

	return &Manager{
		client:        client,
		cfg:           remoteCfg,
		logger:        deps.Logger,
		backendName:   backendName,
		authorityName: remoteCfg.GetAuthority(),
	}
}

func newAuthorityTokenSource(
	authorityName string,
	authorityCfg *config.NauthilusAuthorityClientSection,
	artifacts *config.ArtifactSnapshot,
	deps core.AuthDeps,
) authorityclient.BearerTokenSource {
	oidc := authorityCfg.GetCallerAuth().OIDCBearer
	if !oidc.IsEnabled() && oidc.GetStaticTokenFile() == "" {
		return nil
	}

	return authorityclient.NewBearerTokenSource(authorityclient.BearerTokenSourceOptions{
		AuthorityName:    authorityName,
		Artifacts:        artifacts,
		Config:           &oidc,
		Redis:            deps.Redis,
		StrictSplitMode:  authorityCfg.IsSplitStrictMode(),
		StaticTokenFiles: oidc.GetStaticTokenFile() != "",
	})
}

// NewManagerForTest constructs a manager around a fake or bufconn authority client.
func NewManagerForTest(
	backendName string,
	authorityName string,
	cfg *config.RemoteBackendSection,
	client authorityclient.Client,
) *Manager {
	return &Manager{
		client:        client,
		cfg:           cfg,
		backendName:   backendName,
		authorityName: authorityName,
	}
}

// PassDB authenticates or looks up an identity through the authority.
func (m *Manager) PassDB(auth *core.AuthState) (*core.PassDBResult, error) {
	if auth == nil {
		return nil, errors.ErrNoPassDBResult
	}

	if m == nil || m.cfg == nil || m.client == nil {
		return nil, fmt.Errorf("%w: missing authority client", ErrRemoteAuthorityUnavailable)
	}

	dto := authDTOFromState(auth)

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	if auth.Request.NoAuth {
		return m.lookupPassDB(ctx, auth, dto)
	}

	return m.authenticatePassDB(ctx, dto)
}

// lookupPassDB resolves identity information without password authentication.
func (m *Manager) lookupPassDB(ctx context.Context, auth *core.AuthState, dto authdto.Request) (*core.PassDBResult, error) {
	if !m.cfg.AllowsOperation(config.RemoteBackendOperationLookupIdentity) {
		return nil, ErrRemoteOperationDenied
	}

	if m.shouldResolveUserSnapshot(auth) {
		return m.resolveUserPassDB(ctx, auth)
	}

	response, err := m.client.LookupIdentity(ctx, authmapper.DTOToLookupIdentityRequest(dto))
	if err != nil {
		return nil, m.mapAuthorityError(err)
	}

	return m.passDBResultFromResponse(response, false)
}

// resolveUserPassDB resolves a full user snapshot through the authority.
func (m *Manager) resolveUserPassDB(ctx context.Context, auth *core.AuthState) (*core.PassDBResult, error) {
	request, err := m.resolveUserRequest(auth, false)
	if err != nil {
		return nil, err
	}

	if err = m.ensureResolveUserAllowed(request.GetAttributes()); err != nil {
		return nil, err
	}

	response, err := m.client.ResolveUser(ctx, request)
	if err != nil {
		return nil, m.mapAuthorityError(err)
	}

	return m.passDBResultFromUserSnapshot(response)
}

// authenticatePassDB authenticates credentials through the authority.
func (m *Manager) authenticatePassDB(ctx context.Context, dto authdto.Request) (*core.PassDBResult, error) {
	if !m.cfg.AllowsOperation(config.RemoteBackendOperationAuth) {
		return nil, ErrRemoteOperationDenied
	}

	response, err := m.client.Authenticate(ctx, authmapper.DTOToAuthRequest(dto))
	if err != nil {
		return nil, m.mapAuthorityError(err)
	}

	return m.passDBResultFromResponse(response, true)
}

// AccountDB lists accounts through the authority.
func (m *Manager) AccountDB(auth *core.AuthState) (core.AccountList, error) {
	if m == nil || m.cfg == nil || m.client == nil {
		return nil, fmt.Errorf("%w: missing authority client", ErrRemoteAuthorityUnavailable)
	}

	if !m.cfg.AllowsOperation(config.RemoteBackendOperationListAccounts) {
		return nil, ErrRemoteOperationDenied
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.ListAccounts(ctx, authmapper.DTOToListAccountsRequest(authDTOFromState(auth)))
	if err != nil {
		return nil, m.mapAuthorityError(err)
	}

	if response == nil {
		return nil, fmt.Errorf("%w: empty list-accounts response", ErrRemoteAuthorityUnavailable)
	}

	return core.AccountList(response.GetAccounts()), nil
}

// BeginTOTPRegistration starts an authority-owned TOTP setup and returns one-time setup material.
func (m *Manager) BeginTOTPRegistration(auth *core.AuthState, idempotencyKey string) (core.TOTPRegistration, error) {
	if err := m.ensureRemoteMFAOperation(config.RemoteBackendOperationMFAWrite, idempotencyKey); err != nil {
		return core.TOTPRegistration{}, err
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return core.TOTPRegistration{}, err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.BeginTOTPRegistration(ctx, &identityv1.BeginTOTPRegistrationRequest{
		Context:        identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username:       auth.GetUsername(),
		Backend:        ref,
		IdempotencyKey: idempotencyKey,
	})
	if err != nil {
		return core.TOTPRegistration{}, m.mapAuthorityError(err)
	}

	if err = operationStatusError(response.GetStatus()); err != nil {
		return core.TOTPRegistration{}, err
	}

	return core.TOTPRegistration{
		PendingRegistrationID: response.GetPendingRegistrationId(),
		Secret:                response.GetTotpSecret(),
		OTPAuthURL:            response.GetOtpauthUrl(),
		ExpiresAt:             response.GetExpiresAt().AsTime(),
	}, nil
}

// FinishTOTPRegistration completes an authority-owned TOTP setup.
func (m *Manager) FinishTOTPRegistration(
	auth *core.AuthState,
	pendingRegistrationID string,
	code string,
	idempotencyKey string,
) error {
	if err := m.ensureRemoteMFAOperation(config.RemoteBackendOperationMFAWrite, idempotencyKey); err != nil {
		return err
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.FinishTOTPRegistration(ctx, &identityv1.FinishTOTPRegistrationRequest{
		Context:               identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username:              auth.GetUsername(),
		Backend:               ref,
		PendingRegistrationId: pendingRegistrationID,
		Code:                  code,
		IdempotencyKey:        idempotencyKey,
	})
	if err != nil {
		return m.mapAuthorityError(err)
	}

	if response.GetStatus().GetErrorCode() == "totp_invalid" {
		return core.ErrMFAProofRejected
	}

	return operationStatusError(response.GetStatus())
}

// VerifyTOTP verifies a TOTP code through the authority without exposing the stored secret.
func (m *Manager) VerifyTOTP(auth *core.AuthState, code string) (bool, error) {
	if err := m.ensureRemoteMFAOperation(config.RemoteBackendOperationMFAVerify, "verify"); err != nil {
		return false, err
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return false, err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.VerifyTOTP(ctx, &identityv1.VerifyTOTPRequest{
		Context:  identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username: auth.GetUsername(),
		Backend:  ref,
		Code:     code,
	})
	if err != nil {
		return false, m.mapAuthorityError(err)
	}

	if err = operationStatusError(response.GetStatus()); err != nil {
		return false, err
	}

	return response.GetValid(), nil
}

// DeleteTOTP deletes persisted TOTP state through the authority.
func (m *Manager) DeleteTOTP(auth *core.AuthState, idempotencyKey string) error {
	return m.runRemoteMFADelete(auth, idempotencyKey, remoteMFADeleteTOTP)
}

// GenerateRecoveryCodes replaces recovery codes through the authority and returns plaintext values once.
func (m *Manager) GenerateRecoveryCodes(auth *core.AuthState, count uint32, idempotencyKey string) ([]string, error) {
	if err := m.ensureRemoteMFAOperation(config.RemoteBackendOperationMFAWrite, idempotencyKey); err != nil {
		return nil, err
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return nil, err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.GenerateRecoveryCodes(ctx, &identityv1.GenerateRecoveryCodesRequest{
		Context:        identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username:       auth.GetUsername(),
		Backend:        ref,
		Count:          count,
		IdempotencyKey: idempotencyKey,
	})
	if err != nil {
		return nil, m.mapAuthorityError(err)
	}

	if err = operationStatusError(response.GetStatus()); err != nil {
		return nil, err
	}

	return append([]string(nil), response.GetCodes()...), nil
}

// UseRecoveryCode verifies and atomically consumes one recovery code through the authority.
func (m *Manager) UseRecoveryCode(auth *core.AuthState, code string, idempotencyKey string) (bool, error) {
	if err := m.ensureRemoteMFAOperation(config.RemoteBackendOperationMFAVerify, idempotencyKey); err != nil {
		return false, err
	}

	if !m.cfg.AllowsOperation(config.RemoteBackendOperationMFAWrite) {
		return false, ErrRemoteOperationDenied
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return false, err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.UseRecoveryCode(ctx, &identityv1.UseRecoveryCodeRequest{
		Context:        identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username:       auth.GetUsername(),
		Backend:        ref,
		Code:           code,
		IdempotencyKey: idempotencyKey,
	})
	if err != nil {
		return false, m.mapAuthorityError(err)
	}

	if err = operationStatusError(response.GetStatus()); err != nil {
		return false, err
	}

	return response.GetValid(), nil
}

// DeleteRecoveryCodes deletes persisted recovery-code state through the authority.
func (m *Manager) DeleteRecoveryCodes(auth *core.AuthState, idempotencyKey string) error {
	return m.runRemoteMFADelete(auth, idempotencyKey, remoteMFADeleteRecoveryCodes)
}

// AddTOTPSecret rejects edge-selected TOTP secrets; remote registration must use Begin/FinishTOTPRegistration.
func (m *Manager) AddTOTPSecret(*core.AuthState, *mfa.TOTPSecret) error {
	return ErrRemoteOperationDenied
}

// DeleteTOTPSecret deletes TOTP state with a manager-generated idempotency key.
func (m *Manager) DeleteTOTPSecret(auth *core.AuthState) error {
	return m.DeleteTOTP(auth, m.idempotencyKey(auth, "delete-totp"))
}

// AddTOTPRecoveryCodes rejects edge-selected recovery-code values; remote generation must stay authority-owned.
func (m *Manager) AddTOTPRecoveryCodes(*core.AuthState, *mfa.TOTPRecovery) error {
	return ErrRemoteOperationDenied
}

// DeleteTOTPRecoveryCodes deletes recovery codes with a manager-generated idempotency key.
func (m *Manager) DeleteTOTPRecoveryCodes(auth *core.AuthState) error {
	return m.DeleteRecoveryCodes(auth, m.idempotencyKey(auth, "delete-recovery"))
}

// GetPublicMFAState loads public MFA state from the authority without exposing secrets.
func (m *Manager) GetPublicMFAState(auth *core.AuthState, includeWebAuthn bool) (core.PublicMFAState, error) {
	if m == nil || m.cfg == nil || m.client == nil {
		return core.PublicMFAState{}, fmt.Errorf("%w: missing authority client", ErrRemoteAuthorityUnavailable)
	}

	if !m.cfg.AllowsOperation(config.RemoteBackendOperationMFARead) {
		return core.PublicMFAState{}, ErrRemoteOperationDenied
	}

	if includeWebAuthn && !m.cfg.AllowsOperation(config.RemoteBackendOperationWebAuthnRead) {
		return core.PublicMFAState{}, ErrRemoteOperationDenied
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return core.PublicMFAState{}, err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.GetMFAState(ctx, &identityv1.GetMFAStateRequest{
		Context:                    identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username:                   auth.GetUsername(),
		Backend:                    ref,
		IncludeWebauthnCredentials: includeWebAuthn,
	})
	if err != nil {
		return core.PublicMFAState{}, m.mapAuthorityError(err)
	}

	return publicMFAStateFromResponse(response)
}

// GetWebAuthnCredentials retrieves public WebAuthn credentials from the authority.
func (m *Manager) GetWebAuthnCredentials(auth *core.AuthState) ([]mfa.PersistentCredential, error) {
	if m == nil || m.cfg == nil || m.client == nil {
		return nil, fmt.Errorf("%w: missing authority client", ErrRemoteAuthorityUnavailable)
	}

	if !m.cfg.AllowsOperation(config.RemoteBackendOperationWebAuthnRead) {
		return nil, ErrRemoteOperationDenied
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return nil, err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.GetWebAuthnCredentials(ctx, &identityv1.GetWebAuthnCredentialsRequest{
		Context:  identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username: auth.GetUsername(),
		Backend:  ref,
	})
	if err != nil {
		return nil, m.mapAuthorityError(err)
	}

	if err = operationStatusError(response.GetStatus()); err != nil {
		return nil, err
	}

	return persistentCredentialsFromProto(response.GetCredentials()), nil
}

// SaveWebAuthnCredential persists a verified edge registration on the authority.
func (m *Manager) SaveWebAuthnCredential(auth *core.AuthState, credential *mfa.PersistentCredential) error {
	idempotencyKey := m.idempotencyKey(auth, "save-webauthn")
	if err := m.ensureRemoteMFAOperation(config.RemoteBackendOperationWebAuthnWrite, idempotencyKey); err != nil {
		return err
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.SaveWebAuthnCredential(ctx, &identityv1.SaveWebAuthnCredentialRequest{
		Context:        identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username:       auth.GetUsername(),
		Backend:        ref,
		Credential:     identitymapper.PersistentCredentialToProto(credential),
		IdempotencyKey: idempotencyKey,
	})

	return m.finishRemoteWebAuthnMutation(auth, response, err)
}

// DeleteWebAuthnCredential deletes a credential on the authority by credential ID.
func (m *Manager) DeleteWebAuthnCredential(auth *core.AuthState, credential *mfa.PersistentCredential) error {
	idempotencyKey := m.idempotencyKey(auth, "delete-webauthn")
	if err := m.ensureRemoteMFAOperation(config.RemoteBackendOperationWebAuthnWrite, idempotencyKey); err != nil {
		return err
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	var credentialID []byte
	if credential != nil {
		credentialID = append([]byte(nil), credential.ID...)
	}

	response, err := m.client.DeleteWebAuthnCredential(ctx, &identityv1.DeleteWebAuthnCredentialRequest{
		Context:        identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username:       auth.GetUsername(),
		Backend:        ref,
		CredentialId:   credentialID,
		IdempotencyKey: idempotencyKey,
	})

	return m.finishRemoteWebAuthnMutation(auth, response, err)
}

// UpdateWebAuthnCredential sends old and new credential state to the authority for compare-and-update.
func (m *Manager) UpdateWebAuthnCredential(
	auth *core.AuthState,
	oldCredential *mfa.PersistentCredential,
	newCredential *mfa.PersistentCredential,
) error {
	idempotencyKey := m.webAuthnUpdateIdempotencyKey(auth, oldCredential, newCredential)
	if err := m.ensureRemoteMFAOperation(config.RemoteBackendOperationWebAuthnWrite, idempotencyKey); err != nil {
		return err
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	response, err := m.client.UpdateWebAuthnCredential(ctx, &identityv1.UpdateWebAuthnCredentialRequest{
		Context:        identitymapper.DTOToRequestContext(authDTOFromState(auth)),
		Username:       auth.GetUsername(),
		Backend:        ref,
		OldCredential:  identitymapper.PersistentCredentialToProto(oldCredential),
		NewCredential:  identitymapper.PersistentCredentialToProto(newCredential),
		IdempotencyKey: idempotencyKey,
	})

	return m.finishRemoteWebAuthnMutation(auth, response, err)
}

type remoteMFADeleteOperation uint8

const (
	remoteMFADeleteTOTP remoteMFADeleteOperation = iota
	remoteMFADeleteRecoveryCodes
)

func (m *Manager) runRemoteMFADelete(auth *core.AuthState, idempotencyKey string, operation remoteMFADeleteOperation) error {
	if err := m.ensureRemoteMFAOperation(config.RemoteBackendOperationMFAWrite, idempotencyKey); err != nil {
		return err
	}

	ref, err := backendRefToProto(auth)
	if err != nil {
		return err
	}

	ctx, cancel := m.requestContext(auth)
	defer cancel()

	requestContext := identitymapper.DTOToRequestContext(authDTOFromState(auth))
	username := auth.GetUsername()

	var response *identityv1.MFAWriteResponse

	switch operation {
	case remoteMFADeleteTOTP:
		response, err = m.client.DeleteTOTP(ctx, &identityv1.DeleteTOTPRequest{
			Context:        requestContext,
			Username:       username,
			Backend:        ref,
			IdempotencyKey: idempotencyKey,
		})
	case remoteMFADeleteRecoveryCodes:
		response, err = m.client.DeleteRecoveryCodes(ctx, &identityv1.DeleteRecoveryCodesRequest{
			Context:        requestContext,
			Username:       username,
			Backend:        ref,
			IdempotencyKey: idempotencyKey,
		})
	default:
		return ErrRemoteOperationDenied
	}

	if err != nil {
		return m.mapAuthorityError(err)
	}

	return operationStatusError(response.GetStatus())
}

func (m *Manager) finishRemoteWebAuthnMutation(auth *core.AuthState, response *identityv1.MFAWriteResponse, err error) error {
	if err != nil {
		m.purgeWebAuthnCache(auth)

		return m.mapAuthorityError(err)
	}

	if statusErr := operationStatusError(response.GetStatus()); statusErr != nil {
		m.purgeWebAuthnCache(auth)

		return statusErr
	}

	m.purgeWebAuthnCache(auth)

	return nil
}

func (m *Manager) purgeWebAuthnCache(auth *core.AuthState) {
	if auth == nil || auth.Cfg() == nil || auth.Cfg().GetServer() == nil || auth.Redis() == nil {
		return
	}

	ids := make([]string, 0, 2)
	if uniqueUserID := auth.GetUniqueUserID(); uniqueUserID != "" {
		ids = append(ids, uniqueUserID)
	}

	if username := auth.GetUsername(); username != "" {
		ids = append(ids, username)
	}

	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}

		seen[id] = struct{}{}
		_ = backend.DeleteWebAuthnFromRedis(auth.Ctx(), auth.Logger(), auth.Cfg(), auth.Redis(), auth.TenantName(), id)
	}
}

// requestContext returns the context of one authority call: the request context with the edge's resolved tenant
// and the configured timeout.
func (m *Manager) requestContext(auth *core.AuthState) (context.Context, context.CancelFunc) {
	ctx := context.Background()
	if auth != nil {
		ctx = authorityclient.WithTenant(auth.Ctx(), auth.TenantName())
	}

	if m != nil && m.cfg != nil && m.cfg.GetTimeout() > 0 {
		return context.WithTimeout(ctx, m.cfg.GetTimeout())
	}

	return ctx, func() {}
}

func (m *Manager) ensureRemoteMFAOperation(operation string, idempotencyKey string) error {
	if m == nil || m.cfg == nil || m.client == nil {
		return fmt.Errorf("%w: missing authority client", ErrRemoteAuthorityUnavailable)
	}

	if idempotencyKey == "" {
		return fmt.Errorf("%w: missing idempotency key", ErrRemoteOperationDenied)
	}

	if !m.cfg.AllowsOperation(operation) {
		return ErrRemoteOperationDenied
	}

	return nil
}

func (m *Manager) idempotencyKey(auth *core.AuthState, operation string) string {
	username := ""
	guid := ""

	if auth != nil {
		username = auth.GetUsername()
		guid = auth.Runtime.GUID
	}

	if guid == "" {
		guid = "request"
	}

	return fmt.Sprintf("%s:%s:%s", operation, username, guid)
}

func (m *Manager) webAuthnUpdateIdempotencyKey(
	auth *core.AuthState,
	oldCredential *mfa.PersistentCredential,
	newCredential *mfa.PersistentCredential,
) string {
	base := m.idempotencyKey(auth, "update-webauthn")
	credentialID := webAuthnCredentialIDForIdempotency(oldCredential, newCredential)
	oldSignCount := webAuthnCredentialSignCount(oldCredential)
	newSignCount := webAuthnCredentialSignCount(newCredential)

	return fmt.Sprintf("%s:%s:%d:%d", base, credentialID, oldSignCount, newSignCount)
}

func webAuthnCredentialIDForIdempotency(oldCredential *mfa.PersistentCredential, newCredential *mfa.PersistentCredential) string {
	switch {
	case newCredential != nil && len(newCredential.ID) > 0:
		return fmt.Sprintf("%x", newCredential.ID)
	case oldCredential != nil && len(oldCredential.ID) > 0:
		return fmt.Sprintf("%x", oldCredential.ID)
	default:
		return "credential"
	}
}

func webAuthnCredentialSignCount(credential *mfa.PersistentCredential) uint32 {
	if credential == nil {
		return 0
	}

	return credential.Authenticator.SignCount
}

func (m *Manager) shouldResolveUserSnapshot(auth *core.AuthState) bool {
	if auth == nil || auth.Request.Protocol == nil {
		return false
	}

	switch auth.Request.Protocol.Get() {
	case definitions.ProtoIDP, definitions.ProtoOIDC, definitions.ProtoSAML:
		return true
	default:
		return false
	}
}

func (m *Manager) resolveUserRequest(auth *core.AuthState, includeMFAState bool) (*identityv1.ResolveUserRequest, error) {
	dto := authDTOFromState(auth)
	request := &identityv1.ResolveUserRequest{
		Context:                    identitymapper.DTOToRequestContext(dto),
		Username:                   dto.Username,
		Attributes:                 identityAttributeRequestToProto(defaultIdentityAttributeRequest(auth)),
		IncludeMfaState:            includeMFAState,
		IncludeWebauthnCredentials: includeMFAState,
	}

	if auth != nil && !auth.Runtime.RemoteBackendRef.IsZero() {
		ref, err := backendRefToProto(auth)
		if err != nil {
			return nil, err
		}

		request.Backend = ref
	}

	return request, nil
}

func (m *Manager) ensureResolveUserAllowed(attributes *identityv1.AttributeRequest) error {
	if m == nil || m.cfg == nil || !m.cfg.AllowsOperation(config.RemoteBackendOperationLookupIdentity) {
		return ErrRemoteOperationDenied
	}

	if resolveUserRequestNeedsAttributeRead(attributes) && !m.cfg.AllowsOperation(config.RemoteBackendOperationAttributeRead) {
		return ErrRemoteOperationDenied
	}

	return nil
}

func defaultIdentityAttributeRequest(auth *core.AuthState) *core.IdentityAttributeRequest {
	if auth != nil && auth.Runtime.IdentityAttributeRequest != nil {
		return auth.Runtime.IdentityAttributeRequest.Clone()
	}

	request := &core.IdentityAttributeRequest{IncludeStandardIdentity: true}
	if auth == nil || auth.Request.Protocol == nil || auth.Request.Protocol.Get() == definitions.ProtoIDP {
		request.IncludeGroups = true
		request.IncludeGroupDistinguishedNames = true
	}

	return request
}

func identityAttributeRequestToProto(request *core.IdentityAttributeRequest) *identityv1.AttributeRequest {
	if request == nil {
		return nil
	}

	return &identityv1.AttributeRequest{
		Names:                   append([]string(nil), request.Names...),
		IncludeStandardIdentity: request.IncludeStandardIdentity,
		IncludeGroups:           request.IncludeGroups,
		IncludeGroupDns:         request.IncludeGroupDistinguishedNames,
		ReportMissing:           request.ReportMissing,
	}
}

func resolveUserRequestNeedsAttributeRead(attributes *identityv1.AttributeRequest) bool {
	if attributes == nil {
		return false
	}

	return len(attributes.GetNames()) > 0 ||
		attributes.GetIncludeStandardIdentity() ||
		attributes.GetIncludeGroups() ||
		attributes.GetIncludeGroupDns() ||
		attributes.GetReportMissing()
}

func (m *Manager) passDBResultFromResponse(response *authv1.AuthResponse, passwordAuth bool) (*core.PassDBResult, error) {
	if response == nil {
		return nil, fmt.Errorf("%w: empty auth response", ErrRemoteAuthorityUnavailable)
	}

	switch response.GetDecision() {
	case authv1.AuthDecision_AUTH_DECISION_OK:
	case authv1.AuthDecision_AUTH_DECISION_FAIL:
		return m.failedPassDBResult(response), nil
	case authv1.AuthDecision_AUTH_DECISION_TEMPFAIL:
		return nil, fmt.Errorf("%w: %s", ErrRemoteAuthorityUnavailable, response.GetError())
	default:
		return nil, fmt.Errorf("%w: unspecified authority decision", ErrRemoteAuthorityUnavailable)
	}

	result := core.GetPassDBResultFromPool()
	result.Authenticated = passwordAuth && response.GetOk()
	result.UserFound = true
	result.Backend = definitions.BackendRemote
	result.BackendName = m.backendName
	result.AccountField = response.GetAccountField()
	result.TOTPSecretField = response.GetTotpSecretField()
	result.TOTPRecoveryField = response.GetTotpRecoveryField()
	result.UniqueUserIDField = response.GetUniqueUserIdField()
	result.DisplayNameField = response.GetDisplayNameField()
	result.Attributes = attributeMappingFromProto(response.GetAttributes())
	result.Groups = append([]string(nil), response.GetGroups()...)
	result.GroupDistinguishedNames = append([]string(nil), response.GetGroupDns()...)
	result.BackendRef = backendRefFromProto(response.GetBackendRef())

	return result, nil
}

func (m *Manager) passDBResultFromUserSnapshot(response *identityv1.UserSnapshotResponse) (*core.PassDBResult, error) {
	if response == nil {
		return nil, fmt.Errorf("%w: empty resolve-user response", ErrRemoteAuthorityUnavailable)
	}

	switch response.GetStatus().GetResult() {
	case commonv1.OperationResult_OPERATION_RESULT_OK:
	case commonv1.OperationResult_OPERATION_RESULT_FAIL, commonv1.OperationResult_OPERATION_RESULT_NOT_FOUND:
		return m.failedPassDBResultFromStatus(response.GetStatus()), nil
	case commonv1.OperationResult_OPERATION_RESULT_DENIED:
		return nil, statusError(ErrRemoteOperationDenied, response.GetStatus())
	default:
		return nil, statusError(ErrRemoteAuthorityUnavailable, response.GetStatus())
	}

	user := response.GetUser()
	if user == nil {
		return nil, fmt.Errorf("%w: resolve-user response has no user", ErrRemoteAuthorityUnavailable)
	}

	backendRef := backendRefFromProto(user.GetBackend())
	if backendRef.IsZero() {
		return nil, fmt.Errorf("%w: resolve-user response has no backend reference", ErrRemoteOperationDenied)
	}

	result := core.GetPassDBResultFromPool()
	result.Authenticated = false
	result.UserFound = true
	result.Backend = definitions.BackendRemote
	result.BackendName = m.backendName
	result.Account = user.GetAccount()
	result.AccountField = remoteIdentityAccountField
	result.UniqueUserIDField = remoteIdentityUniqueUserIDField
	result.DisplayNameField = remoteIdentityDisplayNameField
	result.Attributes = userSnapshotAttributes(user)
	result.Groups = append([]string(nil), user.GetGroups()...)
	result.GroupDistinguishedNames = append([]string(nil), user.GetGroupDns()...)
	result.BackendRef = backendRef

	return result, nil
}

func (m *Manager) failedPassDBResult(response *authv1.AuthResponse) *core.PassDBResult {
	result := core.GetPassDBResultFromPool()
	result.Authenticated = false
	result.UserFound = response.GetOk()
	result.Backend = definitions.BackendRemote
	result.BackendName = m.backendName
	result.AccountField = response.GetAccountField()
	result.Attributes = attributeMappingFromProto(response.GetAttributes())

	return result
}

func (m *Manager) failedPassDBResultFromStatus(operationStatus *commonv1.OperationStatus) *core.PassDBResult {
	result := core.GetPassDBResultFromPool()
	result.Authenticated = false
	result.UserFound = false
	result.Backend = definitions.BackendRemote
	result.BackendName = m.backendName

	if operationStatus != nil {
		result.AdditionalAttributes = map[string]any{
			"remote_status": operationStatus.GetErrorCode(),
		}
	}

	return result
}

// unavailable marks a remote authority fault as technical so the shared pipeline
// keeps it out of brute-force accounting.
func unavailable(err error) error {
	return fmt.Errorf("%w: %w: %v", errors.ErrBackendTemporaryFailure, ErrRemoteAuthorityUnavailable, err)
}

// mapAuthorityError maps an authority RPC error and logs the declines it produces.
func (m *Manager) mapAuthorityError(err error) error {
	mapped := classifyAuthorityError(err)
	m.logAuthorityDecline(mapped, err)

	return mapped
}

// logAuthorityDecline logs a declining authority answer. Rejected edge caller credentials are a configuration
// fault and warn; a denied operation is usually a user-level result, so it is logged at debug level with the
// authority status message only.
func (m *Manager) logAuthorityDecline(mapped error, err error) {
	if m.logger == nil {
		return
	}

	switch {
	case stderrors.Is(mapped, ErrRemoteCallerRejected):
		level.Warn(m.logger).Log(
			definitions.LogKeyMsg, "Authority rejected the edge caller credentials; the remote backend declines and the next backend decides",
			"backend", m.backendName,
			"authority", m.authorityName,
			definitions.LogKeyError, err,
		)
	case status.Code(err) == codes.PermissionDenied:
		level.Debug(m.logger).Log(
			definitions.LogKeyMsg, "Authority denied the remote operation; the remote backend declines and the next backend decides",
			"backend", m.backendName,
			"authority", m.authorityName,
			"status_message", status.Convert(err).Message(),
		)
	}
}

// classifyAuthorityError classifies an authority RPC error into the remote backend error classes.
func classifyAuthorityError(err error) error {
	if err == nil {
		return nil
	}

	if stderrors.Is(err, context.DeadlineExceeded) || stderrors.Is(err, context.Canceled) {
		return unavailable(err)
	}

	if st, ok := status.FromError(err); ok {
		switch st.Code() {
		case codes.DeadlineExceeded, codes.Unavailable, codes.ResourceExhausted:
			return unavailable(err)
		case codes.Unauthenticated:
			return fmt.Errorf("%w: %v", ErrRemoteCallerRejected, err)
		case codes.PermissionDenied:
			return fmt.Errorf("%w: %v", ErrRemoteOperationDenied, err)
		case codes.FailedPrecondition, codes.InvalidArgument, codes.AlreadyExists:
			return fmt.Errorf("%w: %v", ErrRemoteAuthorityRejected, err)
		default:
			return unavailable(err)
		}
	}

	return unavailable(err)
}

func authDTOFromState(auth *core.AuthState) authdto.Request {
	if auth == nil {
		return authdto.Request{}
	}

	var password string

	auth.Request.Password.WithString(func(value string) {
		password = value
	})

	protocol := ""
	if auth.Request.Protocol != nil {
		protocol = auth.Request.Protocol.Get()
	}

	return authdto.Request{
		Username:            auth.Request.Username,
		Password:            password,
		ClientIP:            auth.Request.ClientIP,
		ClientPort:          auth.Request.XClientPort,
		ClientHostname:      auth.Request.ClientHost,
		ClientID:            auth.Request.XClientID,
		ExternalSessionID:   auth.Request.ExternalSessionID,
		UserAgent:           auth.Request.UserAgent,
		LocalIP:             auth.Request.XLocalIP,
		LocalPort:           auth.Request.XPort,
		Protocol:            protocol,
		Method:              auth.Request.Method,
		XSSL:                auth.Request.XSSL,
		XSSLSessionID:       auth.Request.XSSLSessionID,
		XSSLClientVerify:    auth.Request.XSSLClientVerify,
		XSSLClientDN:        auth.Request.XSSLClientDN,
		XSSLClientCN:        auth.Request.XSSLClientCN,
		XSSLIssuer:          auth.Request.XSSLIssuer,
		XSSLClientNotBefore: auth.Request.XSSLClientNotBefore,
		XSSLClientNotAfter:  auth.Request.XSSLClientNotAfter,
		XSSLSubjectDN:       auth.Request.XSSLSubjectDN,
		XSSLIssuerDN:        auth.Request.XSSLIssuerDN,
		XSSLClientSubjectDN: auth.Request.XSSLClientSubjectDN,
		XSSLClientIssuerDN:  auth.Request.XSSLClientIssuerDN,
		XSSLProtocol:        auth.Request.XSSLProtocol,
		XSSLCipher:          auth.Request.XSSLCipher,
		SSLSerial:           auth.Request.SSLSerial,
		SSLFingerprint:      auth.Request.SSLFingerprint,
		OIDCCID:             auth.Request.OIDCCID,
		AuthLoginAttempt:    auth.Request.AuthLoginAttempt,
	}
}

func attributeMappingFromProto(attributes map[string]*commonv1.AttributeValues) bktype.AttributeMapping {
	if len(attributes) == 0 {
		return nil
	}

	result := make(bktype.AttributeMapping, len(attributes))
	for name, values := range attributes {
		if values == nil {
			continue
		}

		mapped := make([]any, 0, len(values.GetValues()))
		for _, value := range values.GetValues() {
			mapped = append(mapped, value)
		}

		result[name] = mapped
	}

	return result
}

func backendRefFromProto(ref *commonv1.BackendRef) core.RemoteBackendRef {
	if ref == nil {
		return core.RemoteBackendRef{}
	}

	return core.RemoteBackendRef{
		Type:        ref.GetType(),
		Name:        ref.GetName(),
		Protocol:    ref.GetProtocol(),
		Authority:   ref.GetAuthority(),
		OpaqueToken: ref.GetOpaqueToken(),
	}
}

func backendRefToProto(auth *core.AuthState) (*commonv1.BackendRef, error) {
	if auth == nil || auth.Runtime.RemoteBackendRef.IsZero() {
		return nil, fmt.Errorf("%w: missing backend reference", ErrRemoteOperationDenied)
	}

	ref := auth.Runtime.RemoteBackendRef
	if ref.OpaqueToken == "" {
		return nil, fmt.Errorf("%w: missing backend reference token", ErrRemoteOperationDenied)
	}

	return &commonv1.BackendRef{
		Type:        ref.Type,
		Name:        ref.Name,
		Protocol:    ref.Protocol,
		Authority:   ref.Authority,
		OpaqueToken: ref.OpaqueToken,
	}, nil
}

func publicMFAStateFromResponse(response *identityv1.MFAStateResponse) (core.PublicMFAState, error) {
	if response == nil {
		return core.PublicMFAState{}, fmt.Errorf("%w: empty MFA state response", ErrRemoteAuthorityUnavailable)
	}

	if err := operationStatusError(response.GetStatus()); err != nil {
		return core.PublicMFAState{}, err
	}

	state := response.GetMfa()
	if state == nil {
		return core.PublicMFAState{}, nil
	}

	credentials := persistentCredentialsFromProto(state.GetWebauthnCredentials())

	return core.PublicMFAState{
		WebAuthnCredentials: credentials,
		RecoveryCodeCount:   int(state.GetRecoveryCodeCount()),
		HasTOTP:             state.GetHasTotp(),
		HasWebAuthn:         state.GetHasWebauthn() || len(credentials) > 0,
	}, nil
}

func persistentCredentialsFromProto(credentials []*identityv1.WebAuthnCredential) []mfa.PersistentCredential {
	if len(credentials) == 0 {
		return nil
	}

	result := make([]mfa.PersistentCredential, 0, len(credentials))
	for _, credential := range credentials {
		persistent := identitymapper.WebAuthnCredentialToPersistent(credential)
		if persistent != nil {
			result = append(result, *persistent)
		}
	}

	return result
}

func userSnapshotAttributes(user *identityv1.UserSnapshot) bktype.AttributeMapping {
	if user == nil {
		return nil
	}

	attributes := attributeMappingFromProto(user.GetAttributes())
	if attributes == nil {
		attributes = bktype.AttributeMapping{}
	}

	setSingleAttribute(attributes, remoteIdentityAccountField, user.GetAccount())
	setSingleAttribute(attributes, remoteIdentityUniqueUserIDField, user.GetUniqueUserId())
	setSingleAttribute(attributes, remoteIdentityDisplayNameField, user.GetDisplayName())

	return attributes
}

func setSingleAttribute(attributes bktype.AttributeMapping, name string, value string) {
	if value == "" {
		return
	}

	attributes[name] = []any{value}
}

func operationStatusError(operationStatus *commonv1.OperationStatus) error {
	if operationStatus == nil {
		return nil
	}

	switch operationStatus.GetResult() {
	case commonv1.OperationResult_OPERATION_RESULT_OK:
		return nil
	case commonv1.OperationResult_OPERATION_RESULT_DENIED:
		return statusError(ErrRemoteOperationDenied, operationStatus)
	case commonv1.OperationResult_OPERATION_RESULT_CONFLICT:
		return statusError(ErrRemoteAuthorityRejected, operationStatus)
	default:
		return statusError(ErrRemoteAuthorityUnavailable, operationStatus)
	}
}

func statusError(base error, operationStatus *commonv1.OperationStatus) error {
	if operationStatus == nil {
		return base
	}

	if operationStatus.GetSafeMessage() != "" {
		return fmt.Errorf("%w: %s", base, operationStatus.GetSafeMessage())
	}

	if operationStatus.GetErrorCode() != "" {
		return fmt.Errorf("%w: %s", base, operationStatus.GetErrorCode())
	}

	return base
}
