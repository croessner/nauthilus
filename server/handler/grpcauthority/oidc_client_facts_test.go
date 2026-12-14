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

package grpcauthority

import (
	"context"
	"reflect"
	"testing"

	authv1 "github.com/croessner/nauthilus/v4/api/auth/v1"
	commonv1 "github.com/croessner/nauthilus/v4/api/common/v1"
	identityv1 "github.com/croessner/nauthilus/v4/api/identity/v1"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

const clientFactsTestClientID = "dcr_edge-client"

// clientFactsTestMessage returns the facts an edge sends about its registered client.
func clientFactsTestMessage() *commonv1.OIDCClientFacts {
	return &commonv1.OIDCClientFacts{
		Name: "Registered", Source: "dcr",
		AllowedScopes: []string{"openid"}, AllowedGrantTypes: []string{"authorization_code"},
	}
}

// clientFactsTestWant returns what the authority's auth application must receive for clientFactsTestMessage.
func clientFactsTestWant() *core.OIDCClientFacts {
	return &core.OIDCClientFacts{
		ClientID: clientFactsTestClientID, Name: "Registered", Source: "dcr",
		AllowedScopes: []string{"openid"}, AllowedGrantTypes: []string{"authorization_code"},
	}
}

// TestHandlerHandsTheClientFactsOfTheEdgeToTheApplication covers the three auth operations of the authority: the
// facts an edge sends about the OIDC client reach the auth application, bound to the client ID of the request,
// and a request without facts carries none, so that the authority reads its own file.
func TestHandlerHandsTheClientFactsOfTheEdgeToTheApplication(t *testing.T) {
	type call func(handler *Handler, service *recordingService, facts *commonv1.OIDCClientFacts) (*core.OIDCClientFacts, error)

	operations := map[string]call{
		"authenticate": func(handler *Handler, service *recordingService, facts *commonv1.OIDCClientFacts) (*core.OIDCClientFacts, error) {
			_, err := handler.Authenticate(context.Background(), &authv1.AuthRequest{
				Username: "user@example.test", Password: "secret", OidcCid: clientFactsTestClientID, OidcClient: facts,
			})

			return service.authInput.IDP.Client, err
		},
		"lookup identity": func(handler *Handler, service *recordingService, facts *commonv1.OIDCClientFacts) (*core.OIDCClientFacts, error) {
			_, err := handler.LookupIdentity(context.Background(), &authv1.LookupIdentityRequest{
				Username: "user@example.test", OidcCid: clientFactsTestClientID, OidcClient: facts,
			})

			return service.lookupInput.IDP.Client, err
		},
		"list accounts": func(handler *Handler, service *recordingService, facts *commonv1.OIDCClientFacts) (*core.OIDCClientFacts, error) {
			_, err := handler.ListAccounts(context.Background(), &authv1.ListAccountsRequest{
				Username: "user@example.test", OidcCid: clientFactsTestClientID, OidcClient: facts,
			})

			return service.listInput.IDP.Client, err
		},
	}

	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			outcome := &core.AuthOutcome{Decision: core.AuthDecisionOK, HTTPStatus: 200}

			for _, test := range []struct {
				sent *commonv1.OIDCClientFacts
				want *core.OIDCClientFacts
			}{
				{sent: clientFactsTestMessage(), want: clientFactsTestWant()},
				{},
			} {
				service := &recordingService{
					authOutcome: outcome, lookupOutcome: outcome, listOutcome: &core.ListAccountsOutcome{},
				}

				got, err := operation(New(service), service, test.sent)
				if err != nil {
					t.Fatalf("operation error = %v", err)
				}

				if !reflect.DeepEqual(got, test.want) {
					t.Fatalf("client facts = %+v, want %+v", got, test.want)
				}
			}
		})
	}
}

// TestAuthorityIdentityInputKeepsTheClientFactsOfTheEdge covers the identity operations of the authority, whose
// request context carries the facts next to the attribute request and the backend reference.
func TestAuthorityIdentityInputKeepsTheClientFactsOfTheEdge(t *testing.T) {
	input := authorityMFATestInput("admitted-backend", "admitted-user@example.test")
	input.Context = &identityv1.RequestContext{
		Protocol: definitions.ProtoOIDC, OidcCid: clientFactsTestClientID, OidcClient: clientFactsTestMessage(),
	}
	input.Attributes = &identityv1.AttributeRequest{Names: []string{"mail"}}

	authInput := authorityIdentityApplicationInput(input, core.AuthnEntryBackchannel)

	if got := authInput.IDP.Client; !reflect.DeepEqual(got, clientFactsTestWant()) {
		t.Fatalf("client facts = %+v, want %+v", got, clientFactsTestWant())
	}

	if authInput.IDP.IdentityAttributeRequest == nil || authInput.IDP.ExistingBackendRef.IsZero() {
		t.Fatalf("identity context = %+v, want the attribute request and the backend reference kept", authInput.IDP)
	}

	input.Context.OidcClient = nil

	if got := authorityIdentityApplicationInput(input, core.AuthnEntryBackchannel).IDP.Client; got != nil {
		t.Fatalf("client facts of a request without them = %+v, want none", got)
	}
}
