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

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	authv1 "github.com/croessner/nauthilus/v4/api/auth/v1"
	"github.com/croessner/nauthilus/v4/server/definitions"
	openapiclient "github.com/croessner/nauthilus/v4/server/openapi/client"
	management "github.com/croessner/nauthilus/v4/server/openapi/generated/management"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	managedGRPCScenario       = "managed-client-grpc-backchannel"
	managedGRPCOpaqueScenario = "managed-client-grpc-backchannel-opaque"
	managedGRPCEndsScenario   = "managed-client-grpc-token-ends-with-client"

	// configOperatorID names the synthetic file client of both edges that writes managed clients. It holds the
	// authenticate scope as well, because a writer hands on only the scopes of Nauthilus it holds itself.
	configOperatorID     = "split-e2e-config"
	configOperatorSecret = "split-e2e-config-secret"

	// edgeGRPCServerName is the name the edge certificate carries for the host.
	edgeGRPCServerName = "localhost"

	managedGRPCRevocationTimeout = 10 * time.Second
	managedGRPCRevocationPoll    = 200 * time.Millisecond
)

// managedGRPCClient is one managed service client of the checks: its identifier, its secret and the scenario its
// service token proves.
type managedGRPCClient struct {
	id       string
	secret   string
	scenario string
	token    string
}

// managedGRPCSmoke proves the gRPC backchannel of an instance that serves managed clients itself, the topology of a
// single-tier installation: a managed service client gets a service token from the edge and authenticates a user
// over the edge's own gRPC listener, and the token stops working once the client is deleted.
type managedGRPCSmoke struct {
	edge   *runner
	client *http.Client
	api    *openapiclient.ManagementClient
	opts   options
}

// runManagedGRPCChecks runs the managed-client checks against the gRPC listener of edge-b.
func (r *runner) runManagedGRPCChecks(parent context.Context) error {
	smoke, err := r.newManagedGRPCSmoke(parent)
	if err != nil {
		return err
	}

	defer smoke.edge.close()

	return smoke.run(parent)
}

// newManagedGRPCSmoke connects to the gRPC listener of edge-b and opens its management API with a writer token of
// the config operator.
func (r *runner) newManagedGRPCSmoke(parent context.Context) (*managedGRPCSmoke, error) {
	edgeOpts := r.opts
	edgeOpts.serverName = edgeGRPCServerName

	transport, err := loadTransportCredentials(edgeOpts)
	if err != nil {
		return nil, err
	}

	conn, err := grpc.NewClient(r.opts.edgeBGRPC, grpc.WithTransportCredentials(transport))
	if err != nil {
		return nil, fmt.Errorf("create edge gRPC client: %w", err)
	}

	edge := &runner{opts: edgeOpts, conn: conn, auth: authv1.NewAuthServiceClient(conn)}

	client, err := r.edgeHTTPClient()
	if err != nil {
		edge.close()

		return nil, err
	}

	smoke := &managedGRPCSmoke{edge: edge, client: client, opts: r.opts}

	writer, err := smoke.token(parent, configOperatorID, configOperatorSecret,
		definitions.ScopeConfigWrite, definitions.ScopeAuthenticate)
	if err != nil {
		edge.close()

		return nil, err
	}

	smoke.api, err = openapiclient.NewManagementClient(r.opts.edgeBURL, openapiclient.BearerToken(writer),
		management.WithHTTPClient(client))
	if err != nil {
		edge.close()

		return nil, fmt.Errorf("create edge management client: %w", err)
	}

	return smoke, nil
}

// run creates one managed service client per access token type, proves its token on the gRPC listener, and then
// proves that deleting the clients ends their tokens there.
func (s *managedGRPCSmoke) run(parent context.Context) error {
	run, err := randomHex(4)
	if err != nil {
		return err
	}

	kinds := []struct {
		tokenType management.OIDCClientWriteAccessTokenType
		scenario  string
	}{
		{management.OIDCClientWriteAccessTokenTypeJwt, managedGRPCScenario},
		{management.OIDCClientWriteAccessTokenTypeOpaque, managedGRPCOpaqueScenario},
	}

	clients := make([]*managedGRPCClient, 0, len(kinds))

	for _, kind := range kinds {
		client, err := s.create(parent, fmt.Sprintf("e2e-managed-grpc-%s-%s", kind.tokenType, run), kind.tokenType)
		if err != nil {
			return err
		}

		client.scenario = kind.scenario
		clients = append(clients, client)

		if err = s.proveToken(parent, client); err != nil {
			return err
		}

		ok(client.scenario)
	}

	for _, client := range clients {
		if err = s.deleteAndExpectRefusal(parent, client); err != nil {
			return err
		}
	}

	ok(managedGRPCEndsScenario)

	return nil
}

// create stores a managed service client that may only authenticate users and returns it with the secret the server
// generated.
func (s *managedGRPCSmoke) create(parent context.Context, id string, tokenType management.OIDCClientWriteAccessTokenType) (*managedGRPCClient, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	grantTypes := []management.OIDCClientWriteGrantTypes{management.OIDCClientWriteGrantTypesClientCredentials}
	scopes := []string{definitions.ScopeAuthenticate}

	response, err := s.api.CreateOIDCClient(ctx, &management.CreateOIDCClientParams{}, management.OIDCClientWrite{
		ClientId:        &id,
		GrantTypes:      &grantTypes,
		Scopes:          &scopes,
		AccessTokenType: &tokenType,
	})
	if err != nil {
		return nil, fmt.Errorf("create managed client %s: %w", id, err)
	}

	if response.StatusCode() != http.StatusCreated || response.JSON201 == nil || response.JSON201.ClientSecret == nil {
		return nil, fmt.Errorf("create managed client %s: status=%d body=%s", id, response.StatusCode(), string(response.Body))
	}

	return &managedGRPCClient{id: id, secret: *response.JSON201.ClientSecret}, nil
}

// proveToken fetches the service token of a managed client from edge-b and authenticates the smoke user with it over
// the gRPC listener of edge-b.
func (s *managedGRPCSmoke) proveToken(parent context.Context, client *managedGRPCClient) error {
	token, err := s.token(parent, client.id, client.secret, definitions.ScopeAuthenticate)
	if err != nil {
		return err
	}

	client.token = token

	response, err := s.edge.authenticateResponse(parent, token, s.opts.username, s.opts.password)
	if err != nil {
		return fmt.Errorf("%s: the gRPC backchannel refused the service token of managed client %s: %w", client.scenario, client.id, err)
	}

	if !response.GetOk() {
		return fmt.Errorf("%s: authenticate with the service token of managed client %s returned ok=false", client.scenario, client.id)
	}

	return nil
}

// deleteAndExpectRefusal deletes a managed client and waits until the gRPC listener refuses its service token.
func (s *managedGRPCSmoke) deleteAndExpectRefusal(parent context.Context, client *managedGRPCClient) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	response, err := s.api.DeleteOIDCClient(ctx, client.id, &management.DeleteOIDCClientParams{IfMatch: "*"})
	if err != nil {
		return fmt.Errorf("delete managed client %s: %w", client.id, err)
	}

	if response.StatusCode() != http.StatusOK {
		return fmt.Errorf("delete managed client %s: status=%d body=%s", client.id, response.StatusCode(), string(response.Body))
	}

	deadline := time.Now().Add(managedGRPCRevocationTimeout)

	for {
		_, err = s.edge.authenticateResponse(parent, client.token, s.opts.username, s.opts.password)
		if status.Code(err) == codes.Unauthenticated {
			return nil
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("%s: the gRPC backchannel still accepts the token of deleted client %s: %w",
				managedGRPCEndsScenario, client.id, errors.Join(err, errors.New("no Unauthenticated answer")))
		}

		time.Sleep(managedGRPCRevocationPoll)
	}
}

// token obtains a client-credentials token from edge-b; the client authenticates with HTTP Basic.
func (s *managedGRPCSmoke) token(parent context.Context, clientID string, secret string, scopes ...string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("scope", strings.Join(scopes, " "))

	return tokenRequest{client: s.client, url: s.opts.edgeBURL + edgeTokenPath, form: form, name: clientID,
		prepare: func(request *http.Request) {
			request.SetBasicAuth(clientID, secret)
		}}.exchange(parent)
}
