// Copyright (C) 2026 Christian Rößner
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

// Package grpcauthority adapts authority-side gRPC APIs to application services.
package grpcauthority

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"strings"

	authv1 "github.com/croessner/nauthilus/v4/api/auth/v1"
	commonv1 "github.com/croessner/nauthilus/v4/api/common/v1"
	identityv1 "github.com/croessner/nauthilus/v4/api/identity/v1"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/core/localization"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/grpcapi/authmapper"
	"github.com/croessner/nauthilus/v4/server/grpcapi/decisionstatus"
	"github.com/croessner/nauthilus/v4/server/model/authdto"
	"github.com/croessner/nauthilus/v4/server/monitoring/authmetrics"
	"github.com/croessner/nauthilus/v4/server/policy/transportsecurity"
	"github.com/croessner/nauthilus/v4/server/tenancy"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	grpcTransportKind     = "grpc"
	grpcAuthorityListener = "grpc.authority"

	// grpcBinaryMetadataSuffix marks metadata keys whose values gRPC transports base64-encoded.
	grpcBinaryMetadataSuffix = "-bin"
)

// Handler implements the authority-side gRPC service contracts.
type Handler struct {
	authv1.UnimplementedAuthServiceServer
	identityv1.UnimplementedIdentityBackendServiceServer

	service         core.AuthApplicationService
	identityService AuthorityIdentityService
	backendRefs     BackendRefStore
	idempotency     idempotencyStore
	resolver        localization.MessageResolver
	logger          *slog.Logger
	responseCfg     config.File
}

// New constructs the authority handler around the application service.
func New(service core.AuthApplicationService) *Handler {
	return NewWithResolver(service, nil)
}

// NewWithResolver constructs the authority handler with response localization.
func NewWithResolver(service core.AuthApplicationService, resolver localization.MessageResolver) *Handler {
	return &Handler{
		service:     service,
		resolver:    resolver,
		idempotency: newMemoryIdempotencyStore(defaultMFAIdempotencyTTL),
	}
}

// NewWithServices constructs the authority handler with all application services.
func NewWithServices(
	service core.AuthApplicationService,
	resolver localization.MessageResolver,
	identityService AuthorityIdentityService,
	backendRefs BackendRefStore,
) *Handler {
	return &Handler{
		service:         service,
		resolver:        resolver,
		identityService: identityService,
		backendRefs:     backendRefs,
		idempotency:     newMemoryIdempotencyStore(defaultMFAIdempotencyTTL),
	}
}

// withResponseConfig binds the configuration whose auth.response texts apply to outcomes without captured settings.
func (h *Handler) withResponseConfig(cfg config.File) *Handler {
	h.responseCfg = cfg

	return h
}

// withLogger binds the logger that records unexpected application failures answered as temporary failures.
func (h *Handler) withLogger(logger *slog.Logger) *Handler {
	h.logger = logger

	return h
}

// applicationFailures returns the fail-closed temporary-failure handling for the gRPC transport.
func (h *Handler) applicationFailures() core.AuthApplicationFailures {
	return core.NewAuthApplicationFailures(h.logger, authmetrics.TransportGRPC)
}

// resolveApplicationOutcome keeps typed application failures as gRPC status errors and answers every
// unexpected failure with the regular temporary-failure outcome instead of an Internal status. callCtx is the
// gRPC call context whose state the failure log reports.
func resolveApplicationOutcome[T any](
	callCtx context.Context,
	input core.AuthInput,
	outcome *T,
	err error,
	tempFail func(context.Context, core.AuthInput, error) *T,
) (*T, error) {
	if err == nil {
		return outcome, nil
	}

	if mapped := grpcStatusFromTypedServiceError(err); mapped != nil {
		return nil, mapped
	}

	return tempFail(callCtx, input, err), nil
}

// Authenticate maps the gRPC request into the auth application service.
func (h *Handler) Authenticate(ctx context.Context, request *authv1.AuthRequest) (*authv1.AuthResponse, error) {
	if h == nil || h.service == nil {
		return nil, status.Error(codes.Internal, "auth application service is not configured")
	}

	dto := authmapper.AuthRequestToDTO(request)
	input := newGRPCBackchannelAuthInput(core.AuthModeAuthenticate, dto)

	ctx, input, err := authInputWithGRPCTransport(ctx, h.responseCfg, input, authv1.AuthService_Authenticate_FullMethodName)
	if err != nil {
		return nil, err
	}
	dto.Password = ""

	if request != nil {
		request.Password = ""
	}

	outcome, err := h.service.Authenticate(ctx, input)

	outcome, err = resolveApplicationOutcome(ctx, input, outcome, err, h.applicationFailures().TempFail)
	if err != nil {
		return nil, err
	}

	if outcome == nil {
		return nil, status.Error(codes.Internal, "auth application service returned no outcome")
	}

	outcome = h.localizedAuthOutcome(ctx, outcome)

	if len(outcome.AcceptedProtocols) > 0 {
		// The reference belongs to the backend of the protocol that decided, which is the first accepted one.
		input.Context.Protocol = outcome.AcceptedProtocols[0]
	}

	response := authOutcomeToProto(outcome)
	h.attachAuthBackendRef(ctx, response, outcome, input, AuthorityOperationAuthenticate)

	return response, nil
}

// LookupIdentity maps the gRPC request into the trusted identity lookup application path.
func (h *Handler) LookupIdentity(
	ctx context.Context,
	request *authv1.LookupIdentityRequest,
) (*authv1.AuthResponse, error) {
	if h == nil || h.service == nil {
		return nil, status.Error(codes.Internal, "auth application service is not configured")
	}

	dto := authmapper.LookupIdentityRequestToDTO(request)
	input := newGRPCBackchannelAuthInput(core.AuthModeLookupIdentity, dto)

	ctx, input, err := authInputWithGRPCTransport(ctx, h.responseCfg, input, authv1.AuthService_LookupIdentity_FullMethodName)
	if err != nil {
		return nil, err
	}

	outcome, err := h.service.LookupIdentity(ctx, input)

	outcome, err = resolveApplicationOutcome(ctx, input, outcome, err, h.applicationFailures().TempFail)
	if err != nil {
		return nil, err
	}

	if outcome == nil {
		return nil, status.Error(codes.Internal, "auth application service returned no lookup-identity outcome")
	}

	outcome = h.localizedAuthOutcome(ctx, outcome)

	response := authOutcomeToProto(outcome)
	h.attachAuthBackendRef(ctx, response, outcome, input, AuthorityOperationLookupIdentity)

	return response, nil
}

// ListAccounts maps the gRPC request into the account-provider application path.
func (h *Handler) ListAccounts(
	ctx context.Context,
	request *authv1.ListAccountsRequest,
) (*authv1.ListAccountsResponse, error) {
	if h == nil || h.service == nil {
		return nil, status.Error(codes.Internal, "auth application service is not configured")
	}

	dto := authmapper.ListAccountsRequestToDTO(request)
	input := newGRPCBackchannelAuthInput(core.AuthModeListAccounts, dto)

	ctx, input, err := authInputWithGRPCTransport(ctx, h.responseCfg, input, authv1.AuthService_ListAccounts_FullMethodName)
	if err != nil {
		return nil, err
	}

	outcome, err := h.service.ListAccounts(ctx, input)

	outcome, err = resolveApplicationOutcome(ctx, input, outcome, err, h.applicationFailures().ListAccountsTempFail)
	if err != nil {
		return nil, err
	}

	if outcome == nil {
		return nil, status.Error(codes.Internal, "auth application service returned no list-accounts outcome")
	}

	outcome = h.localizedListAccountsOutcome(ctx, outcome)

	if listAccountsDenied(outcome) {
		setListAccountsHeaders(ctx, outcome)

		return &authv1.ListAccountsResponse{
			Session: outcome.Session,
		}, nil
	}

	return &authv1.ListAccountsResponse{
		Accounts: []string(outcome.Accounts),
		Session:  outcome.Session,
	}, nil
}

// grpcTextMetadataKey returns key for printable ASCII values and its binary "-bin" variant otherwise. gRPC rejects
// other bytes in text metadata and would drop the whole header set, including the session, for a localized or
// operator-configured status text.
func grpcTextMetadataKey(key string, value string) string {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x20 || value[index] > 0x7e {
			return key + grpcBinaryMetadataSuffix
		}
	}

	return key
}

func listAccountsDenied(outcome *core.ListAccountsOutcome) bool {
	return outcome != nil &&
		outcome.Decision != "" &&
		outcome.Decision != core.AuthDecisionOK
}

// setListAccountsHeaders publishes the list-accounts status texts and session as response metadata.
func setListAccountsHeaders(ctx context.Context, outcome *core.ListAccountsOutcome) {
	pairs := make([]string, 0, 6)
	if outcome.StatusMessage != "" {
		pairs = append(pairs, grpcTextMetadataKey("auth-status", outcome.StatusMessage), outcome.StatusMessage)
	}

	if outcome.Error != "" {
		pairs = append(pairs, grpcTextMetadataKey("auth-error", outcome.Error), outcome.Error)
	}

	if outcome.Session != "" {
		pairs = append(pairs, "x-nauthilus-session", outcome.Session)
	}

	if len(pairs) == 0 {
		return
	}

	_ = grpc.SetHeader(ctx, metadata.Pairs(pairs...))
}

func (h *Handler) localizedAuthOutcome(ctx context.Context, outcome *core.AuthOutcome) *core.AuthOutcome {
	return localizedOutcomeStatus(ctx, h, outcome, authOutcomeStatusFields, setAuthOutcomeStatusMessage)
}

func (h *Handler) localizedListAccountsOutcome(
	ctx context.Context,
	outcome *core.ListAccountsOutcome,
) *core.ListAccountsOutcome {
	return localizedOutcomeStatus(ctx, h, outcome, listAccountsOutcomeStatusFields, setListAccountsOutcomeStatusMessage)
}

// localizedOutcomeStatus clones an outcome only when operator texts or status-message localization change it.
func localizedOutcomeStatus[T any](
	ctx context.Context,
	handler *Handler,
	outcome *T,
	fieldsFor func(*T) grpcStatusMessageFields,
	setStatusMessage func(*T, string, string),
) *T {
	if outcome == nil {
		return outcome
	}

	original := fieldsFor(outcome)
	fields := handler.operatorStatusFields(original)

	statusMessage, localized := handler.resolvePolicyStatusMessage(ctx, fields)
	if !localized && statusMessage == original.text && fields.errorText == original.errorText {
		return outcome
	}

	presented := *outcome
	setStatusMessage(&presented, statusMessage, fields.errorText)

	return &presented
}

// operatorStatusFields replaces built-in default texts with the operator texts configured under auth.response.
func (h *Handler) operatorStatusFields(fields grpcStatusMessageFields) grpcStatusMessageFields {
	settings := fields.settings
	if !settings.Captured {
		settings = core.NewAuthResponseSettings(h.responseCfg)
	}

	fields.text, fields.i18nKey = settings.ClientStatusMessage(fields.text, fields.i18nKey)
	fields.errorText, _ = settings.ClientStatusMessage(fields.errorText, "")

	return fields
}

// authOutcomeStatusFields extracts localizable status-message fields from an auth outcome.
func authOutcomeStatusFields(outcome *core.AuthOutcome) grpcStatusMessageFields {
	return grpcStatusMessageFields{
		resolver:  outcome.MessageResolver,
		settings:  outcome.ResponseSettings,
		text:      outcome.StatusMessage,
		errorText: outcome.Error,
		i18nKey:   outcome.StatusMessageI18NKey,
		language:  outcome.ResponseLanguage,
	}
}

// setAuthOutcomeStatusMessage writes the presented status and error texts into an auth outcome clone.
func setAuthOutcomeStatusMessage(outcome *core.AuthOutcome, statusMessage string, errorText string) {
	outcome.StatusMessage = statusMessage
	outcome.Error = errorText
}

// listAccountsOutcomeStatusFields extracts localizable status-message fields from a list outcome.
func listAccountsOutcomeStatusFields(outcome *core.ListAccountsOutcome) grpcStatusMessageFields {
	return grpcStatusMessageFields{
		resolver:  outcome.MessageResolver,
		settings:  outcome.ResponseSettings,
		text:      outcome.StatusMessage,
		errorText: outcome.Error,
		i18nKey:   outcome.StatusMessageI18NKey,
		language:  outcome.ResponseLanguage,
	}
}

// setListAccountsOutcomeStatusMessage writes the presented status and error texts into a list outcome clone.
func setListAccountsOutcomeStatusMessage(outcome *core.ListAccountsOutcome, statusMessage string, errorText string) {
	outcome.StatusMessage = statusMessage
	outcome.Error = errorText
}

// grpcStatusMessageFields carries the status texts and presentation inputs of one outcome.
type grpcStatusMessageFields struct {
	resolver  localization.MessageResolver
	settings  core.AuthResponseSettings
	text      string
	errorText string
	i18nKey   string
	language  string
}

func (h *Handler) resolvePolicyStatusMessage(ctx context.Context, fields grpcStatusMessageFields) (string, bool) {
	key := strings.TrimSpace(fields.i18nKey)

	resolver := fields.resolver
	if resolver == nil {
		resolver = h.resolver
	}

	if key == "" || resolver == nil {
		return fields.text, false
	}

	resolved := resolver.ResolveStatusMessage(
		ctx,
		localization.StatusMessage{
			Text:    fields.text,
			I18NKey: key,
		},
		localization.LanguagePreference{
			Policy: fields.language,
			Header: acceptLanguageMetadata(ctx),
		},
	)
	setContentLanguageMetadata(ctx, resolved)

	return resolvedStatusText(resolved, fields.text), true
}

func resolvedStatusText(resolved localization.ResolvedStatusMessage, fallback string) string {
	if resolved.Text == "" {
		return fallback
	}

	return resolved.Text
}

func setContentLanguageMetadata(ctx context.Context, resolved localization.ResolvedStatusMessage) {
	if strings.TrimSpace(resolved.Language) == "" {
		return
	}

	_ = grpc.SetHeader(ctx, metadata.Pairs("content-language", resolved.Language))
}

func acceptLanguageMetadata(ctx context.Context) string {
	if ctx == nil {
		return ""
	}

	values := metadata.ValueFromIncomingContext(ctx, "accept-language")
	if len(values) == 0 {
		return ""
	}

	return strings.Join(values, ",")
}

// authInputWithGRPCTransport attaches the resolved tenant, cloned request metadata and server-observed transport
// evidence. An unknown or ambiguous tenant fails closed with InvalidArgument.
func authInputWithGRPCTransport(
	ctx context.Context,
	cfg config.File,
	input core.AuthInput,
	fullMethod string,
) (context.Context, core.AuthInput, error) {
	md, _ := metadata.FromIncomingContext(ctx)

	tenant, err := resolveGRPCTenant(ctx, cfg, md)
	if err != nil {
		return ctx, core.AuthInput{}, err
	}

	input.Context.Tenant = tenant

	if len(md) > 0 {
		input.Context.RequestMetadata = cloneIncomingMetadata(md)
	}

	evidence := transportsecurity.NewGRPC(policyPeerAuthInfo(ctx), policyMTLSIdentity(ctx))
	mtlsIdentity, _ := evidence.MTLSIdentity()
	input.Context.Transport = core.AuthTransportContext{
		Kind:         grpcTransportKind,
		Listener:     grpcAuthorityListener,
		GRPCMethod:   fullMethod,
		Peer:         callerPeerIP(ctx),
		MTLSIdentity: mtlsIdentity,
		Protected:    evidence.Protected(),
	}

	return core.ContextWithGRPCMethod(ctx, fullMethod), input, nil
}

// resolveGRPCTenant returns the tenant of an authority call. A pinned authority tenant wins and the tenant metadata is
// ignored. Otherwise the call metadata names the tenant, or the default tenant without one; the caller is
// authenticated, so the metadata is trusted, but it must name exactly one configured tenant.
func resolveGRPCTenant(ctx context.Context, cfg config.File, md metadata.MD) (string, error) {
	values := md.Get(definitions.GRPCMetadataTenant)

	if pinned := config.GRPCAuthorityPinnedTenantOf(cfg); pinned != "" {
		return resolvePinnedGRPCTenant(ctx, cfg, pinned, values)
	}

	if len(values) > 1 {
		return "", status.Error(codes.InvalidArgument, "ambiguous tenant metadata")
	}

	name := ""
	if len(values) == 1 {
		name = values[0]
	}

	tenant, ok := tenancy.Resolve(cfg, tenancy.Scope{Listener: grpcAuthorityListener}, name)
	if !ok {
		return "", status.Errorf(codes.InvalidArgument, "unknown tenant %q", name)
	}

	return tenant, nil
}

// resolvePinnedGRPCTenant returns the pinned authority tenant and reports tenant metadata it ignores. A pinned tenant
// the configuration does not know is a server-side fault, so it fails with FailedPrecondition, not InvalidArgument.
func resolvePinnedGRPCTenant(ctx context.Context, cfg config.File, pinned string, requested []string) (string, error) {
	tenancy.ReportIgnoredTenant(ctx, cfg, grpcAuthorityListener, pinned, requested...)

	tenant, ok := tenancy.Resolve(cfg, tenancy.Scope{Listener: grpcAuthorityListener, Tenant: pinned, Pinned: true}, "")
	if !ok {
		return "", status.Errorf(codes.FailedPrecondition, "pinned authority tenant %q is not configured", pinned)
	}

	return tenant, nil
}

// newGRPCBackchannelAuthInput maps trusted authority operations to the explicit backchannel entry profile.
func newGRPCBackchannelAuthInput(mode core.AuthMode, request authdto.Request) core.AuthInput {
	input := core.NewAuthInputFromStructuredRequest(definitions.ServGRPC, mode, request)
	input.EntryPoint = core.AuthnEntryBackchannel

	return input
}

// cloneIncomingMetadata detaches application input from mutable gRPC metadata slices.
func cloneIncomingMetadata(md metadata.MD) map[string][]string {
	values := make(map[string][]string, len(md))
	for key, entries := range md {
		if key == definitions.GRPCMetadataTenant {
			continue
		}

		values[key] = append([]string(nil), entries...)
	}

	return values
}

func authOutcomeToProto(outcome *core.AuthOutcome) *authv1.AuthResponse {
	return &authv1.AuthResponse{
		Ok:                outcome.Decision == core.AuthDecisionOK,
		Decision:          authDecisionToProto(outcome.Decision),
		Session:           outcome.Session,
		AccountField:      outcome.AccountField,
		TotpSecretField:   outcome.TOTPSecretField,
		TotpRecoveryField: outcome.TOTPRecoveryField,
		UniqueUserIdField: outcome.UniqueUserIDField,
		DisplayNameField:  outcome.DisplayNameField,
		Backend:           uint32(outcome.Backend),
		Attributes:        attributeMappingToProto(outcome.Attributes),
		StatusMessage:     outcome.StatusMessage,
		Error:             outcome.Error,
		Groups:            append([]string(nil), outcome.Groups...),
		GroupDns:          append([]string(nil), outcome.GroupDistinguishedNames...),
		AcceptedProtocols: append([]string(nil), outcome.AcceptedProtocols...),
		NoStore:           outcome.NoStore,
	}
}

func (h *Handler) attachAuthBackendRef(
	ctx context.Context,
	response *authv1.AuthResponse,
	outcome *core.AuthOutcome,
	input core.AuthInput,
	operation AuthorityOperation,
) {
	if h == nil || h.backendRefs == nil || response == nil || outcome == nil || outcome.Decision != core.AuthDecisionOK {
		return
	}

	username := authBackendRefUsername(outcome, input)
	payload := BackendRefPayload{
		Type:              outcome.Backend.String(),
		Name:              definitions.DefaultBackendName,
		Protocol:          input.Context.Protocol,
		Username:          username,
		Account:           username,
		ServicePrincipal:  authorityCallerFromContext(ctx).Principal,
		EdgeClusterID:     authorityCallerFromContext(ctx).EdgeClusterID,
		EdgeInstanceID:    authorityCallerFromContext(ctx).EdgeInstanceID,
		AllowedOperations: allowedOperationsAfterAuth(operation),
	}

	ref, err := h.backendRefs.Issue(ctx, payload)
	if err != nil {
		return
	}

	response.BackendRef = ref
}

// authBackendRefUsername binds successful auth references to the resolved account, the username the edge sends with
// every later identity operation. A master-user login resolves to the target account, so the typed login is only the
// last fallback; the released attributes may lack the account field.
func authBackendRefUsername(outcome *core.AuthOutcome, input core.AuthInput) string {
	fallback := input.Credentials.Username
	if outcome == nil {
		return fallback
	}

	if account := strings.TrimSpace(outcome.Account); account != "" {
		return account
	}

	return firstAttributeValue(outcome.Attributes, outcome.AccountField, fallback)
}

func allowedOperationsAfterAuth(operation AuthorityOperation) []AuthorityOperation {
	if operation == AuthorityOperationLookupIdentity {
		return []AuthorityOperation{
			AuthorityOperationResolveUser,
			AuthorityOperationGetMFAState,
			AuthorityOperationBeginTOTPRegistration,
			AuthorityOperationFinishTOTPRegistration,
			AuthorityOperationVerifyTOTP,
			AuthorityOperationDeleteTOTP,
			AuthorityOperationGenerateRecoveryCodes,
			AuthorityOperationUseRecoveryCode,
			AuthorityOperationDeleteRecoveryCodes,
			AuthorityOperationGetWebAuthnCredentials,
			AuthorityOperationSaveWebAuthnCredential,
			AuthorityOperationUpdateWebAuthnCredential,
			AuthorityOperationDeleteWebAuthnCredential,
			AuthorityOperationListAppPasswords,
			AuthorityOperationAddAppPassword,
			AuthorityOperationDeleteAppPasswords,
		}
	}

	return []AuthorityOperation{
		AuthorityOperationResolveUser,
		AuthorityOperationGetMFAState,
		AuthorityOperationBeginTOTPRegistration,
		AuthorityOperationFinishTOTPRegistration,
		AuthorityOperationVerifyTOTP,
		AuthorityOperationDeleteTOTP,
		AuthorityOperationGenerateRecoveryCodes,
		AuthorityOperationUseRecoveryCode,
		AuthorityOperationDeleteRecoveryCodes,
		AuthorityOperationGetWebAuthnCredentials,
		AuthorityOperationSaveWebAuthnCredential,
		AuthorityOperationUpdateWebAuthnCredential,
		AuthorityOperationDeleteWebAuthnCredential,
		AuthorityOperationListAppPasswords,
		AuthorityOperationAddAppPassword,
		AuthorityOperationDeleteAppPasswords,
	}
}

func authDecisionToProto(decision core.AuthDecision) authv1.AuthDecision {
	switch decision {
	case core.AuthDecisionOK:
		return authv1.AuthDecision_AUTH_DECISION_OK
	case core.AuthDecisionFail:
		return authv1.AuthDecision_AUTH_DECISION_FAIL
	case core.AuthDecisionTempFail:
		return authv1.AuthDecision_AUTH_DECISION_TEMPFAIL
	default:
		return authv1.AuthDecision_AUTH_DECISION_UNSPECIFIED
	}
}

func attributeMappingToProto(attributes bktype.AttributeMapping) map[string]*commonv1.AttributeValues {
	if len(attributes) == 0 {
		return nil
	}

	result := make(map[string]*commonv1.AttributeValues, len(attributes))
	for key, values := range attributes {
		result[key] = &commonv1.AttributeValues{Values: stringifyAttributeValues(values)}
	}

	return result
}

func stringAttributesToProto(attributes map[string][]string) map[string]*commonv1.AttributeValues {
	if len(attributes) == 0 {
		return nil
	}

	result := make(map[string]*commonv1.AttributeValues, len(attributes))
	for key, values := range attributes {
		result[key] = &commonv1.AttributeValues{Values: append([]string(nil), values...)}
	}

	return result
}

func stringifyAttributeValues(values []any) []string {
	if len(values) == 0 {
		return nil
	}

	result := make([]string, 0, len(values))
	for _, value := range values {
		switch typed := value.(type) {
		case string:
			result = append(result, typed)
		case fmt.Stringer:
			result = append(result, typed.String())
		default:
			result = append(result, fmt.Sprint(typed))
		}
	}

	return result
}

// grpcErrorFromServiceError preserves application failure categories and maps unexpected failures to Internal.
func grpcErrorFromServiceError(err error) error {
	if err == nil {
		return nil
	}

	if mapped := grpcStatusFromTypedServiceError(err); mapped != nil {
		return mapped
	}

	return status.Error(codes.Internal, err.Error())
}

// grpcStatusFromTypedServiceError maps typed application, cancellation, and Decision Service failures to a
// gRPC status. It returns nil for every unexpected failure so callers choose the fallback representation.
func grpcStatusFromTypedServiceError(err error) error {
	if inputErr, ok := stderrors.AsType[*core.AuthInputError](err); ok {
		return status.Error(codes.InvalidArgument, inputErr.Error())
	}

	if rejectedErr, ok := stderrors.AsType[*core.AuthPreprocessRejectedError](err); ok {
		return status.Error(codes.PermissionDenied, rejectedErr.Error())
	}

	if permissionErr, ok := stderrors.AsType[*core.AuthPermissionDeniedError](err); ok {
		return status.Error(codes.PermissionDenied, permissionErr.Error())
	}

	if stderrors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, err.Error())
	}

	if stderrors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, err.Error())
	}

	return decisionstatus.FromError(err)
}
