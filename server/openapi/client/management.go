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

package client

import (
	"context"
	"errors"
	"net/http"

	management "github.com/croessner/nauthilus/v4/server/openapi/generated/management"
)

// ErrNilClient reports a nil generated client dependency.
var ErrNilClient = errors.New("nil generated client")

// SupportedManagementClient is the production-supported generated management
// client boundary.
type SupportedManagementClient interface {
	GetOpenAPIYAML(
		context.Context,
		...management.RequestEditorFn,
	) (*http.Response, error)
	GetOpenAPIJSON(
		context.Context,
		...management.RequestEditorFn,
	) (*management.GetOpenAPIJSONResponse, error)
	ListBruteForceEntries(
		context.Context,
		...management.RequestEditorFn,
	) (*management.ListBruteForceEntriesResponse, error)
	ListBruteForceEntriesWithParams(
		context.Context,
		*management.ListBruteForceEntriesParams,
		...management.RequestEditorFn,
	) (*management.ListBruteForceEntriesResponse, error)
	ListFilteredBruteForceEntries(
		context.Context,
		management.ListFilteredBruteForceEntriesJSONRequestBody,
		...management.RequestEditorFn,
	) (*management.ListFilteredBruteForceEntriesResponse, error)
	ListFilteredBruteForceEntriesWithParams(
		context.Context,
		*management.ListFilteredBruteForceEntriesParams,
		management.ListFilteredBruteForceEntriesJSONRequestBody,
		...management.RequestEditorFn,
	) (*management.ListFilteredBruteForceEntriesResponse, error)
	FlushBruteForceRule(
		context.Context,
		management.FlushBruteForceRuleJSONRequestBody,
		...management.RequestEditorFn,
	) (*management.FlushBruteForceRuleResponse, error)
	EnqueueBruteForceRuleFlush(
		context.Context,
		management.EnqueueBruteForceRuleFlushJSONRequestBody,
		...management.RequestEditorFn,
	) (*management.EnqueueBruteForceRuleFlushResponse, error)
	FlushUserCache(
		context.Context,
		management.FlushUserCacheJSONRequestBody,
		...management.RequestEditorFn,
	) (*management.FlushUserCacheResponse, error)
	EnqueueUserCacheFlush(
		context.Context,
		management.EnqueueUserCacheFlushJSONRequestBody,
		...management.RequestEditorFn,
	) (*management.EnqueueUserCacheFlushResponse, error)
	GetAsyncJobStatus(
		context.Context,
		string,
		...management.RequestEditorFn,
	) (*management.GetAsyncJobStatusResponse, error)
	ListOIDCSessions(
		context.Context,
		string,
		*management.ListOIDCSessionsParams,
		...management.RequestEditorFn,
	) (*management.ListOIDCSessionsResponse, error)
	DeleteOIDCSessions(
		context.Context,
		string,
		*management.DeleteOIDCSessionsParams,
		...management.RequestEditorFn,
	) (*management.DeleteOIDCSessionsResponse, error)
	DeleteOIDCSession(
		context.Context,
		string,
		string,
		*management.DeleteOIDCSessionParams,
		...management.RequestEditorFn,
	) (*management.DeleteOIDCSessionResponse, error)
	GetConfigStatus(context.Context, ...management.RequestEditorFn) (*management.GetConfigStatusResponse, error)
	ValidateConfig(context.Context, ...management.RequestEditorFn) (*management.ValidateConfigResponse, error)
	ReloadConfig(context.Context, ...management.RequestEditorFn) (*management.ReloadConfigResponse, error)
	ListOIDCClients(context.Context, *management.ListOIDCClientsParams, ...management.RequestEditorFn) (*management.ListOIDCClientsResponse, error)
	CreateOIDCClient(context.Context, *management.CreateOIDCClientParams, management.CreateOIDCClientJSONRequestBody, ...management.RequestEditorFn) (*management.CreateOIDCClientResponse, error)
	GetOIDCClient(context.Context, string, *management.GetOIDCClientParams, ...management.RequestEditorFn) (*management.GetOIDCClientResponse, error)
	ReplaceOIDCClient(context.Context, string, *management.ReplaceOIDCClientParams, management.ReplaceOIDCClientJSONRequestBody, ...management.RequestEditorFn) (*management.ReplaceOIDCClientResponse, error)
	DeleteOIDCClient(context.Context, string, *management.DeleteOIDCClientParams, ...management.RequestEditorFn) (*management.DeleteOIDCClientResponse, error)
	SetOIDCClientSecret(context.Context, string, *management.SetOIDCClientSecretParams, management.SetOIDCClientSecretJSONRequestBody, ...management.RequestEditorFn) (*management.SetOIDCClientSecretResponse, error)
	GetOIDCClientHistory(context.Context, string, *management.GetOIDCClientHistoryParams, ...management.RequestEditorFn) (*management.GetOIDCClientHistoryResponse, error)
	RollbackOIDCClient(context.Context, string, *management.RollbackOIDCClientParams, management.RollbackOIDCClientJSONRequestBody, ...management.RequestEditorFn) (*management.RollbackOIDCClientResponse, error)
	ExportOIDCClients(context.Context, *management.ExportOIDCClientsParams, ...management.RequestEditorFn) (*management.ExportOIDCClientsResponse, error)
	ImportOIDCClients(context.Context, *management.ImportOIDCClientsParams, management.ImportOIDCClientsJSONRequestBody, ...management.RequestEditorFn) (*management.ImportOIDCClientsResponse, error)
	ListSAMLServiceProviders(context.Context, *management.ListSAMLServiceProvidersParams, ...management.RequestEditorFn) (*management.ListSAMLServiceProvidersResponse, error)
	CreateSAMLServiceProvider(context.Context, *management.CreateSAMLServiceProviderParams, management.CreateSAMLServiceProviderJSONRequestBody, ...management.RequestEditorFn) (*management.CreateSAMLServiceProviderResponse, error)
	GetSAMLServiceProvider(context.Context, *management.GetSAMLServiceProviderParams, ...management.RequestEditorFn) (*management.GetSAMLServiceProviderResponse, error)
	ReplaceSAMLServiceProvider(context.Context, *management.ReplaceSAMLServiceProviderParams, management.ReplaceSAMLServiceProviderJSONRequestBody, ...management.RequestEditorFn) (*management.ReplaceSAMLServiceProviderResponse, error)
	DeleteSAMLServiceProvider(context.Context, *management.DeleteSAMLServiceProviderParams, ...management.RequestEditorFn) (*management.DeleteSAMLServiceProviderResponse, error)
	GetSAMLServiceProviderHistory(context.Context, *management.GetSAMLServiceProviderHistoryParams, ...management.RequestEditorFn) (*management.GetSAMLServiceProviderHistoryResponse, error)
	RollbackSAMLServiceProvider(context.Context, *management.RollbackSAMLServiceProviderParams, management.RollbackSAMLServiceProviderJSONRequestBody, ...management.RequestEditorFn) (*management.RollbackSAMLServiceProviderResponse, error)
	ExportSAMLServiceProviders(context.Context, *management.ExportSAMLServiceProvidersParams, ...management.RequestEditorFn) (*management.ExportSAMLServiceProvidersResponse, error)
	ImportSAMLServiceProviders(context.Context, *management.ImportSAMLServiceProvidersParams, management.ImportSAMLServiceProvidersJSONRequestBody, ...management.RequestEditorFn) (*management.ImportSAMLServiceProvidersResponse, error)
	ListManagedLists(context.Context, *management.ListManagedListsParams, ...management.RequestEditorFn) (*management.ListManagedListsResponse, error)
	CreateManagedList(context.Context, *management.CreateManagedListParams, management.CreateManagedListJSONRequestBody, ...management.RequestEditorFn) (*management.CreateManagedListResponse, error)
	GetManagedList(context.Context, string, *management.GetManagedListParams, ...management.RequestEditorFn) (*management.GetManagedListResponse, error)
	ReplaceManagedList(context.Context, string, *management.ReplaceManagedListParams, management.ReplaceManagedListJSONRequestBody, ...management.RequestEditorFn) (*management.ReplaceManagedListResponse, error)
	DeleteManagedList(context.Context, string, *management.DeleteManagedListParams, ...management.RequestEditorFn) (*management.DeleteManagedListResponse, error)
	GetManagedListHistory(context.Context, string, ...management.RequestEditorFn) (*management.GetManagedListHistoryResponse, error)
	RollbackManagedList(context.Context, string, *management.RollbackManagedListParams, management.RollbackManagedListJSONRequestBody, ...management.RequestEditorFn) (*management.RollbackManagedListResponse, error)
	ExportManagedLists(context.Context, *management.ExportManagedListsParams, ...management.RequestEditorFn) (*management.ExportManagedListsResponse, error)
	ImportManagedLists(context.Context, *management.ImportManagedListsParams, management.ImportManagedListsJSONRequestBody, ...management.RequestEditorFn) (*management.ImportManagedListsResponse, error)
	LookupReputation(context.Context, management.LookupReputationJSONRequestBody, ...management.RequestEditorFn) (*management.LookupReputationResponse, error)
	PutReputationOverride(context.Context, management.PutReputationOverrideJSONRequestBody, ...management.RequestEditorFn) (*management.PutReputationOverrideResponse, error)
	DeleteReputationOverride(context.Context, management.DeleteReputationOverrideJSONRequestBody, ...management.RequestEditorFn) (*management.DeleteReputationOverrideResponse, error)
	ManageReputationAllocation(context.Context, management.ManageReputationAllocationJSONRequestBody, ...management.RequestEditorFn) (*management.ManageReputationAllocationResponse, error)
	SearchAuthenticationAttempts(context.Context, management.SearchAuthenticationAttemptsJSONRequestBody, ...management.RequestEditorFn) (*management.SearchAuthenticationAttemptsResponse, error)
	GetAuthenticationAttempt(context.Context, management.GetAuthenticationAttemptJSONRequestBody, ...management.RequestEditorFn) (*management.GetAuthenticationAttemptResponse, error)
	SearchBruteForceBans(context.Context, management.SearchBruteForceBansJSONRequestBody, ...management.RequestEditorFn) (*management.SearchBruteForceBansResponse, error)
}

type generatedManagementClient interface {
	management.ClientInterface
	management.ClientWithResponsesInterface
}

// ManagementClient wraps the supported subset of the generated management
// OpenAPI client.
type ManagementClient struct {
	generated generatedManagementClient
}

var (
	_ SupportedManagementClient = (*ManagementClient)(nil)
	_ generatedManagementClient = (*management.ClientWithResponses)(nil)
)

// NewManagementClient creates the supported generated management client with
// mandatory backchannel authentication.
func NewManagementClient(
	server string,
	auth BackchannelAuth,
	options ...management.ClientOption,
) (*ManagementClient, error) {
	authEditor, err := auth.managementRequestEditor()
	if err != nil {
		return nil, err
	}

	clientOptions := make([]management.ClientOption, 0, len(options)+1)
	clientOptions = append(clientOptions, options...)
	clientOptions = append(clientOptions, management.WithRequestEditorFn(authEditor))

	generated, err := management.NewClientWithResponses(server, clientOptions...)
	if err != nil {
		return nil, err
	}

	return NewManagementClientFromGenerated(generated)
}

// NewManagementClientFromGenerated wraps an existing generated management
// client for dependency injection.
func NewManagementClientFromGenerated(generated generatedManagementClient) (*ManagementClient, error) {
	if generated == nil {
		return nil, ErrNilClient
	}

	return &ManagementClient{generated: generated}, nil
}

// GetOpenAPIYAML downloads the management OpenAPI YAML document as a raw
// generated client response.
func (client *ManagementClient) GetOpenAPIYAML(
	ctx context.Context,
	requestEditors ...management.RequestEditorFn,
) (*http.Response, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetOpenAPIYAML(ctx, requestEditors...)
}

// GetOpenAPIJSON downloads the management OpenAPI JSON document through the
// generated client contract.
func (client *ManagementClient) GetOpenAPIJSON(
	ctx context.Context,
	requestEditors ...management.RequestEditorFn,
) (*management.GetOpenAPIJSONResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetOpenAPIJSONWithResponse(ctx, requestEditors...)
}

// ListBruteForceEntries lists brute-force entries using generated response
// types from the management OpenAPI contract.
func (client *ManagementClient) ListBruteForceEntries(
	ctx context.Context,
	requestEditors ...management.RequestEditorFn,
) (*management.ListBruteForceEntriesResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ListBruteForceEntriesWithResponse(ctx, nil, requestEditors...)
}

// ListBruteForceEntriesWithParams lists brute-force entries with optional paging
// parameters using generated response types from the management OpenAPI contract.
func (client *ManagementClient) ListBruteForceEntriesWithParams(
	ctx context.Context,
	params *management.ListBruteForceEntriesParams,
	requestEditors ...management.RequestEditorFn,
) (*management.ListBruteForceEntriesResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ListBruteForceEntriesWithResponse(ctx, params, requestEditors...)
}

// ListFilteredBruteForceEntries lists filtered brute-force entries using
// generated request and response types.
func (client *ManagementClient) ListFilteredBruteForceEntries(
	ctx context.Context,
	body management.ListFilteredBruteForceEntriesJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.ListFilteredBruteForceEntriesResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ListFilteredBruteForceEntriesWithResponse(ctx, nil, body, requestEditors...)
}

// ListFilteredBruteForceEntriesWithParams lists filtered brute-force entries
// with optional paging parameters using generated request and response types.
func (client *ManagementClient) ListFilteredBruteForceEntriesWithParams(
	ctx context.Context,
	params *management.ListFilteredBruteForceEntriesParams,
	body management.ListFilteredBruteForceEntriesJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.ListFilteredBruteForceEntriesResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ListFilteredBruteForceEntriesWithResponse(ctx, params, body, requestEditors...)
}

// FlushBruteForceRule flushes one brute-force rule using generated request and
// response types.
func (client *ManagementClient) FlushBruteForceRule(
	ctx context.Context,
	body management.FlushBruteForceRuleJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.FlushBruteForceRuleResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.FlushBruteForceRuleWithResponse(ctx, body, requestEditors...)
}

// EnqueueBruteForceRuleFlush enqueues a brute-force rule flush using generated
// request and response types.
func (client *ManagementClient) EnqueueBruteForceRuleFlush(
	ctx context.Context,
	body management.EnqueueBruteForceRuleFlushJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.EnqueueBruteForceRuleFlushResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.EnqueueBruteForceRuleFlushWithResponse(ctx, body, requestEditors...)
}

// FlushUserCache flushes the user cache synchronously using generated request
// and response types.
func (client *ManagementClient) FlushUserCache(
	ctx context.Context,
	body management.FlushUserCacheJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.FlushUserCacheResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.FlushUserCacheWithResponse(ctx, body, requestEditors...)
}

// EnqueueUserCacheFlush enqueues the supported cache flush operation using the
// generated request and response types from the management OpenAPI contract.
func (client *ManagementClient) EnqueueUserCacheFlush(
	ctx context.Context,
	body management.EnqueueUserCacheFlushJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.EnqueueUserCacheFlushResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.EnqueueUserCacheFlushWithResponse(ctx, body, requestEditors...)
}

// GetAsyncJobStatus reads an asynchronous backchannel job status using the
// generated response types from the management OpenAPI contract.
func (client *ManagementClient) GetAsyncJobStatus(
	ctx context.Context,
	jobID string,
	requestEditors ...management.RequestEditorFn,
) (*management.GetAsyncJobStatusResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetAsyncJobStatusWithResponse(ctx, jobID, requestEditors...)
}

// ListOIDCSessions lists OIDC sessions for one user through the generated
// management contract. Optional params restrict the listing to one tenant.
func (client *ManagementClient) ListOIDCSessions(
	ctx context.Context,
	userID string,
	params *management.ListOIDCSessionsParams,
	requestEditors ...management.RequestEditorFn,
) (*management.ListOIDCSessionsResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ListOIDCSessionsWithResponse(ctx, userID, params, requestEditors...)
}

// DeleteOIDCSessions deletes all OIDC sessions for one user through the
// generated management contract. Optional params restrict it to one tenant.
func (client *ManagementClient) DeleteOIDCSessions(
	ctx context.Context,
	userID string,
	params *management.DeleteOIDCSessionsParams,
	requestEditors ...management.RequestEditorFn,
) (*management.DeleteOIDCSessionsResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.DeleteOIDCSessionsWithResponse(ctx, userID, params, requestEditors...)
}

// DeleteOIDCSession deletes one OIDC session through the generated management
// contract. Optional params restrict it to one tenant.
func (client *ManagementClient) DeleteOIDCSession(
	ctx context.Context,
	userID string,
	token string,
	params *management.DeleteOIDCSessionParams,
	requestEditors ...management.RequestEditorFn,
) (*management.DeleteOIDCSessionResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.DeleteOIDCSessionWithResponse(ctx, userID, token, params, requestEditors...)
}

// GetConfigStatus reads the active configuration generation and the last reload result of the answering
// process through the generated management contract.
func (client *ManagementClient) GetConfigStatus(
	ctx context.Context,
	requestEditors ...management.RequestEditorFn,
) (*management.GetConfigStatusResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetConfigStatusWithResponse(ctx, requestEditors...)
}

// ValidateConfig checks the on-disk configuration document of the answering process without publishing it. The
// report is in JSON200, JSON409, or JSON422, depending on the outcome.
func (client *ManagementClient) ValidateConfig(
	ctx context.Context,
	requestEditors ...management.RequestEditorFn,
) (*management.ValidateConfigResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ValidateConfigWithResponse(ctx, requestEditors...)
}

// ReloadConfig reloads the configuration document of the answering process, like the reload signal. The report
// is in JSON200, JSON409, or JSON422, depending on the outcome.
func (client *ManagementClient) ReloadConfig(
	ctx context.Context,
	requestEditors ...management.RequestEditorFn,
) (*management.ReloadConfigResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ReloadConfigWithResponse(ctx, requestEditors...)
}

// ListOIDCClients lists the OIDC clients of a tenant: those of the configuration file by identifier and owner,
// the managed ones with their settings. A problem is in the ApplicationproblemJSON field of its status.
func (client *ManagementClient) ListOIDCClients(
	ctx context.Context,
	params *management.ListOIDCClientsParams,
	requestEditors ...management.RequestEditorFn,
) (*management.ListOIDCClientsResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ListOIDCClientsWithResponse(ctx, params, requestEditors...)
}

// CreateOIDCClient creates a managed OIDC client. JSON201 carries the secret when the server generated it;
// it is returned this once.
func (client *ManagementClient) CreateOIDCClient(
	ctx context.Context,
	params *management.CreateOIDCClientParams,
	body management.CreateOIDCClientJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.CreateOIDCClientResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.CreateOIDCClientWithResponse(ctx, params, body, requestEditors...)
}

// GetOIDCClient reads one OIDC client. The ETag of the answer goes into IfMatch of a replace or a delete.
func (client *ManagementClient) GetOIDCClient(
	ctx context.Context,
	clientID string,
	params *management.GetOIDCClientParams,
	requestEditors ...management.RequestEditorFn,
) (*management.GetOIDCClientResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetOIDCClientWithResponse(ctx, clientID, params, requestEditors...)
}

// ReplaceOIDCClient replaces the settings of a managed OIDC client. IfMatch of the parameters is required.
func (client *ManagementClient) ReplaceOIDCClient(
	ctx context.Context,
	clientID string,
	params *management.ReplaceOIDCClientParams,
	body management.ReplaceOIDCClientJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.ReplaceOIDCClientResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ReplaceOIDCClientWithResponse(ctx, clientID, params, body, requestEditors...)
}

// DeleteOIDCClient deletes a managed OIDC client. IfMatch of the parameters is required. JSON200 carries the
// store revision of the delete.
func (client *ManagementClient) DeleteOIDCClient(
	ctx context.Context,
	clientID string,
	params *management.DeleteOIDCClientParams,
	requestEditors ...management.RequestEditorFn,
) (*management.DeleteOIDCClientResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.DeleteOIDCClientWithResponse(ctx, clientID, params, requestEditors...)
}

// SetOIDCClientSecret gives a managed OIDC client a new secret: the one of the body, or one the server
// generates and returns this once in JSON200.
func (client *ManagementClient) SetOIDCClientSecret(
	ctx context.Context,
	clientID string,
	params *management.SetOIDCClientSecretParams,
	body management.SetOIDCClientSecretJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.SetOIDCClientSecretResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.SetOIDCClientSecretWithResponse(ctx, clientID, params, body, requestEditors...)
}

// GetOIDCClientHistory lists the versions the store keeps of a managed OIDC client, oldest first. No version
// carries a secret or its digest.
func (client *ManagementClient) GetOIDCClientHistory(
	ctx context.Context,
	clientID string,
	params *management.GetOIDCClientHistoryParams,
	requestEditors ...management.RequestEditorFn,
) (*management.GetOIDCClientHistoryResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetOIDCClientHistoryWithResponse(ctx, clientID, params, requestEditors...)
}

// RollbackOIDCClient restores the settings of an earlier version of a managed OIDC client, named by its
// revision in the body. IfMatch of the parameters is required. JSON200 carries the client, and the secret when
// the server generated one.
func (client *ManagementClient) RollbackOIDCClient(
	ctx context.Context,
	clientID string,
	params *management.RollbackOIDCClientParams,
	body management.RollbackOIDCClientJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.RollbackOIDCClientResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.RollbackOIDCClientWithResponse(ctx, clientID, params, body, requestEditors...)
}

// ExportOIDCClients returns the managed OIDC clients of a tenant as a document in the syntax of the
// configuration file. Body holds the document as the server wrote it; it carries the digests of the client
// secrets.
func (client *ManagementClient) ExportOIDCClients(
	ctx context.Context,
	params *management.ExportOIDCClientsParams,
	requestEditors ...management.RequestEditorFn,
) (*management.ExportOIDCClientsResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ExportOIDCClientsWithResponse(ctx, params, requestEditors...)
}

// ImportOIDCClients brings the managed OIDC clients of a tenant to the state of a document. JSON200 carries
// the report of a complete import; an import that did not finish answers 409 or 503 with the problem
// import-incomplete, which carries the report as well.
func (client *ManagementClient) ImportOIDCClients(
	ctx context.Context,
	params *management.ImportOIDCClientsParams,
	body management.ImportOIDCClientsJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.ImportOIDCClientsResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ImportOIDCClientsWithResponse(ctx, params, body, requestEditors...)
}

// ListSAMLServiceProviders lists the SAML service providers of a tenant: those of the configuration file by entity ID
// and owner, the managed ones with their settings.
func (client *ManagementClient) ListSAMLServiceProviders(
	ctx context.Context,
	params *management.ListSAMLServiceProvidersParams,
	requestEditors ...management.RequestEditorFn,
) (*management.ListSAMLServiceProvidersResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ListSAMLServiceProvidersWithResponse(ctx, params, requestEditors...)
}

// CreateSAMLServiceProvider creates a managed SAML service provider under the entity ID of the body.
func (client *ManagementClient) CreateSAMLServiceProvider(
	ctx context.Context,
	params *management.CreateSAMLServiceProviderParams,
	body management.CreateSAMLServiceProviderJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.CreateSAMLServiceProviderResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.CreateSAMLServiceProviderWithResponse(ctx, params, body, requestEditors...)
}

// GetSAMLServiceProvider reads one SAML service provider, named by EntityId of the parameters. The ETag of the
// answer goes into IfMatch of a replace or a delete.
func (client *ManagementClient) GetSAMLServiceProvider(
	ctx context.Context,
	params *management.GetSAMLServiceProviderParams,
	requestEditors ...management.RequestEditorFn,
) (*management.GetSAMLServiceProviderResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetSAMLServiceProviderWithResponse(ctx, params, requestEditors...)
}

// ReplaceSAMLServiceProvider replaces the settings of a managed SAML service provider. IfMatch of the parameters is
// required.
func (client *ManagementClient) ReplaceSAMLServiceProvider(
	ctx context.Context,
	params *management.ReplaceSAMLServiceProviderParams,
	body management.ReplaceSAMLServiceProviderJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.ReplaceSAMLServiceProviderResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ReplaceSAMLServiceProviderWithResponse(ctx, params, body, requestEditors...)
}

// DeleteSAMLServiceProvider deletes a managed SAML service provider. IfMatch of the parameters is required.
func (client *ManagementClient) DeleteSAMLServiceProvider(
	ctx context.Context,
	params *management.DeleteSAMLServiceProviderParams,
	requestEditors ...management.RequestEditorFn,
) (*management.DeleteSAMLServiceProviderResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.DeleteSAMLServiceProviderWithResponse(ctx, params, requestEditors...)
}

// GetSAMLServiceProviderHistory lists the versions the store keeps of a managed SAML service provider, oldest first.
func (client *ManagementClient) GetSAMLServiceProviderHistory(
	ctx context.Context,
	params *management.GetSAMLServiceProviderHistoryParams,
	requestEditors ...management.RequestEditorFn,
) (*management.GetSAMLServiceProviderHistoryResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetSAMLServiceProviderHistoryWithResponse(ctx, params, requestEditors...)
}

// RollbackSAMLServiceProvider restores the settings of an earlier version of a managed SAML service provider, named
// by its revision. IfMatch of the parameters is required.
func (client *ManagementClient) RollbackSAMLServiceProvider(
	ctx context.Context,
	params *management.RollbackSAMLServiceProviderParams,
	body management.RollbackSAMLServiceProviderJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.RollbackSAMLServiceProviderResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.RollbackSAMLServiceProviderWithResponse(ctx, params, body, requestEditors...)
}

// ExportSAMLServiceProviders returns the managed SAML service providers of a tenant as a document in the syntax of
// the configuration file.
func (client *ManagementClient) ExportSAMLServiceProviders(
	ctx context.Context,
	params *management.ExportSAMLServiceProvidersParams,
	requestEditors ...management.RequestEditorFn,
) (*management.ExportSAMLServiceProvidersResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ExportSAMLServiceProvidersWithResponse(ctx, params, requestEditors...)
}

// ImportSAMLServiceProviders brings the managed SAML service providers of a tenant to the state of a document.
// JSON200 carries the report of a complete import; an import that did not finish answers 409 or 503 with the
// problem import-incomplete, which carries the report as well.
func (client *ManagementClient) ImportSAMLServiceProviders(
	ctx context.Context,
	params *management.ImportSAMLServiceProvidersParams,
	body management.ImportSAMLServiceProvidersJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.ImportSAMLServiceProvidersResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ImportSAMLServiceProvidersWithResponse(ctx, params, body, requestEditors...)
}

// ListManagedLists lists the managed lists, each with its type and the number of its elements.
func (client *ManagementClient) ListManagedLists(
	ctx context.Context,
	params *management.ListManagedListsParams,
	requestEditors ...management.RequestEditorFn,
) (*management.ListManagedListsResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ListManagedListsWithResponse(ctx, params, requestEditors...)
}

// CreateManagedList creates a managed list under the name of the body.
func (client *ManagementClient) CreateManagedList(
	ctx context.Context,
	params *management.CreateManagedListParams,
	body management.CreateManagedListJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.CreateManagedListResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.CreateManagedListWithResponse(ctx, params, body, requestEditors...)
}

// GetManagedList reads one managed list with every element. The ETag of the answer goes into IfMatch of a replace or a
// delete.
func (client *ManagementClient) GetManagedList(
	ctx context.Context,
	name string,
	params *management.GetManagedListParams,
	requestEditors ...management.RequestEditorFn,
) (*management.GetManagedListResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetManagedListWithResponse(ctx, name, params, requestEditors...)
}

// ReplaceManagedList replaces the elements of a managed list. IfMatch of the parameters is required; the type of a list
// cannot change.
func (client *ManagementClient) ReplaceManagedList(
	ctx context.Context,
	name string,
	params *management.ReplaceManagedListParams,
	body management.ReplaceManagedListJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.ReplaceManagedListResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ReplaceManagedListWithResponse(ctx, name, params, body, requestEditors...)
}

// DeleteManagedList deletes a managed list. IfMatch of the parameters is required.
func (client *ManagementClient) DeleteManagedList(
	ctx context.Context,
	name string,
	params *management.DeleteManagedListParams,
	requestEditors ...management.RequestEditorFn,
) (*management.DeleteManagedListResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.DeleteManagedListWithResponse(ctx, name, params, requestEditors...)
}

// GetManagedListHistory lists the versions the store keeps of a managed list, oldest first.
func (client *ManagementClient) GetManagedListHistory(
	ctx context.Context,
	name string,
	requestEditors ...management.RequestEditorFn,
) (*management.GetManagedListHistoryResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.GetManagedListHistoryWithResponse(ctx, name, requestEditors...)
}

// RollbackManagedList restores the elements of an earlier version of a managed list, named by its revision. IfMatch of the
// parameters is required.
func (client *ManagementClient) RollbackManagedList(
	ctx context.Context,
	name string,
	params *management.RollbackManagedListParams,
	body management.RollbackManagedListJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.RollbackManagedListResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.RollbackManagedListWithResponse(ctx, name, params, body, requestEditors...)
}

// ExportManagedLists returns the managed lists as a document.
func (client *ManagementClient) ExportManagedLists(
	ctx context.Context,
	params *management.ExportManagedListsParams,
	requestEditors ...management.RequestEditorFn,
) (*management.ExportManagedListsResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ExportManagedListsWithResponse(ctx, params, requestEditors...)
}

// ImportManagedLists brings the managed lists to the state of a document. JSON200 carries the report of a complete
// import; an import that did not finish answers 409 or 503 with the problem import-incomplete, which carries the
// report as well.
func (client *ManagementClient) ImportManagedLists(
	ctx context.Context,
	params *management.ImportManagedListsParams,
	body management.ImportManagedListsJSONRequestBody,
	requestEditors ...management.RequestEditorFn,
) (*management.ImportManagedListsResponse, error) {
	generated, err := client.generatedClient()
	if err != nil {
		return nil, err
	}

	return generated.ImportManagedListsWithResponse(ctx, params, body, requestEditors...)
}

func (client *ManagementClient) generatedClient() (generatedManagementClient, error) {
	if client == nil || client.generated == nil {
		return nil, ErrNilClient
	}

	return client.generated, nil
}
