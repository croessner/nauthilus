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
	"testing"

	authv1 "github.com/croessner/nauthilus/v4/api/auth/v1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	handlerdeps "github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/testing/redisslot"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestTheBackchannelAcceptsTheServiceTokenOfAManagedClient pins the production defect on the bearer path of the
// gRPC backchannel: a managed client gets a service token through the client credentials grant, and the backchannel
// accepts it like the token of a client of the file. A server without the managed clients refuses it.
func TestTheBackchannelAcceptsTheServiceTokenOfAManagedClient(t *testing.T) {
	const (
		prefix   = "test:"
		clientID = "dovecot-service"
	)

	configured := &config.FileSettings{
		Server: &config.ServerSection{Redis: config.Redis{Prefix: prefix}},
		IDP:    managedclienttest.Identity(),
	}
	configured.IDP.OIDC.SigningKeys = []config.OIDCKey{{ID: "test", Key: secret.New(testpki.RSAPrivateKeyPEM(t)), Active: true}}
	service, store := managedclienttest.Start(t, configured, nil)
	managedclienttest.Create(t, service, store, config.DefaultTenantName, clientID,
		managedclienttest.ServiceClient(definitions.ScopeAuthenticate))

	_, handle, _ := redisslot.NewGuardedMiniredis(t, prefix)
	redis := rediscli.NewTestClient(handle)

	issuer := idp.NewNauthilusIDP(&handlerdeps.Deps{Cfg: configured, Redis: redis, ManagedClients: service})

	token, _, err := issuer.IssueClientCredentialsToken(t.Context(), clientID, []string{definitions.ScopeAuthenticate})
	if err != nil {
		t.Fatalf("issue service token: %v", err)
	}

	method := authv1.AuthService_Authenticate_FullMethodName

	if _, err = validateBearerAuthorization(t.Context(), ServerDeps{Cfg: configured, Redis: redis}, token, method); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("server without managed clients = %v, want Unauthenticated", err)
	}

	claims, err := validateBearerAuthorization(t.Context(), ServerDeps{Cfg: configured, Redis: redis, ManagedClients: service}, token, method)
	if err != nil {
		t.Fatalf("service token of a managed client refused: %v", err)
	}

	if claims[definitions.ClaimClientID] != clientID {
		t.Fatalf("client_id = %v, want %s", claims[definitions.ClaimClientID], clientID)
	}
}
