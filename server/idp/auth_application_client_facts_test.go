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

package idp

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	"github.com/croessner/nauthilus/v4/server/idp/managedclient/managedclienttest"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/gin-gonic/gin"
	"github.com/go-redis/redismock/v9"
)

// applicationClientFactsCase is one password attempt with the facts about its OIDC client that the auth
// application must receive.
type applicationClientFactsCase struct {
	expectStore func(t *testing.T, f *applicationClientFactsFixture)
	want        *core.OIDCClientFacts
	name        string
	clientID    string
	samlEntity  string
	registered  bool
	wantErr     bool
}

// applicationClientFactsFixture is an IdP with a recording auth application and, for registered clients, a store.
type applicationClientFactsFixture struct {
	idp         *NauthilusIDP
	application *recordingIDPAuthApplication
	logs        *bytes.Buffer
	expectStore func(clientID string, scope string)
	failStore   func(clientID string)
	storeMet    func() error
}

// recordLogs gives the IdP of the fixture a logger of its own, so that no test changes the process-wide one.
func (f *applicationClientFactsFixture) recordLogs() {
	f.idp.deps.Logger = slog.New(slog.NewTextHandler(f.logs, nil))
}

// assertClientOwnerFailureIsLogged verifies that an operator can see why an operation failed before it ran: the
// browser only gets the generic failure page.
func assertClientOwnerFailureIsLogged(t *testing.T, logs string, clientID string) {
	t.Helper()

	if !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, clientID) ||
		!strings.Contains(logs, "connection refused") {
		t.Fatalf("log = %q, want an error entry that names the client and the cause", logs)
	}
}

// newApplicationClientFactsFixture builds the fixture; registered switches dynamic client registration on.
func newApplicationClientFactsFixture(t *testing.T, registered bool) *applicationClientFactsFixture {
	t.Helper()

	outcome := applicationBoundarySuccessOutcome(
		"alice@example.test", "identity-alice", "Alice Example", definitions.ProtoOIDC, applicationBoundaryBackendRef("target"),
	)
	fixture := &applicationClientFactsFixture{logs: &bytes.Buffer{}, application: &recordingIDPAuthApplication{
		authenticateResults: []applicationBoundaryResult{{outcome: outcome}},
		lookupResults:       []applicationBoundaryResult{{outcome: outcome}},
	}}

	if !registered {
		fixture.idp, _ = newApplicationBoundaryIDP(t, fixture.application, false)
		fixture.storeMet = func() error { return nil }
		fixture.recordLogs()

		return fixture
	}

	idp, mock := newApplicationBoundaryDynamicIDP(t, fixture.application)
	fixture.idp = idp
	fixture.recordLogs()
	fixture.expectStore = func(clientID string, scope string) { expectDynamicClientRecord(t, mock, clientID, scope) }
	fixture.failStore = func(clientID string) {
		mock.Regexp().ExpectGet(`oidc:dcr:client:\{` + clientID + `\}$`).SetErr(errors.New("connection refused"))
	}
	fixture.storeMet = mock.ExpectationsWereMet

	return fixture
}

// applicationClientFactsCases lists who learns what about the client of a password attempt.
func applicationClientFactsCases() []applicationClientFactsCase {
	const registered = dcr.ClientIDPrefix + "facts-client"

	return []applicationClientFactsCase{
		{
			name: "file client", clientID: applicationBoundaryClientID,
			want: &core.OIDCClientFacts{
				ClientID: applicationBoundaryClientID, AllowedScopes: applicationBoundaryOIDCScopes(),
				AllowedGrantTypes: (&config.OIDCClient{}).GetGrantTypes(), Source: "file",
			},
		},
		{
			name: "registered client is read once", clientID: registered, registered: true,
			expectStore: func(_ *testing.T, f *applicationClientFactsFixture) {
				f.expectStore(registered, definitions.ScopeOpenID)
			},
			want: &core.OIDCClientFacts{
				ClientID: registered, AllowedScopes: []string{definitions.ScopeOpenID},
				AllowedGrantTypes: []string{dcr.GrantAuthorizationCode}, Source: "dcr",
			},
		},
		{name: "unknown client has no facts", clientID: "ghost"},
		{name: "SAML attempt has no client", samlEntity: applicationBoundarySAMLEntityID},
		{
			name: "owner that cannot answer fails the attempt", clientID: registered, registered: true, wantErr: true,
			expectStore: func(_ *testing.T, f *applicationClientFactsFixture) { f.failStore(registered) },
		},
	}
}

// TestPasswordAttemptHandsTheClientFactsToTheApplication covers the protocol path of a password login: it
// resolves the client once and hands name, scopes, grant types and owner to the auth application, where Lua and
// plugins read them. Before, only clients of the file were visible there.
func TestPasswordAttemptHandsTheClientFactsToTheApplication(t *testing.T) {
	for _, test := range applicationClientFactsCases() {
		t.Run(test.name, func(t *testing.T) {
			f := newApplicationClientFactsFixture(t, test.registered)
			if test.expectStore != nil {
				test.expectStore(t, f)
			}

			grantType := definitions.OIDCFlowAuthorizationCode
			if test.samlEntity != "" {
				grantType = "saml_sso"
			}

			_, err := f.idp.AuthenticateWithBackend(
				newApplicationBoundaryContext(t, http.MethodPost, "/oidc/authorize"),
				"alice@example.test", applicationBoundaryPassword, test.clientID, test.samlEntity,
				core.IDPRequestContext{GrantType: grantType},
			)
			if (err != nil) != test.wantErr {
				t.Fatalf("AuthenticateWithBackend() error = %v, want error = %v", err, test.wantErr)
			}

			if test.wantErr {
				assertIDPApplicationCalls(t, f.application, 0, 0)
				assertClientOwnerFailureIsLogged(t, f.logs.String(), test.clientID)
			} else if got := f.application.authenticateInputs[0].IDP.Client; !reflect.DeepEqual(got, test.want) {
				t.Fatalf("client facts = %+v, want %+v", got, test.want)
			}

			if err := f.storeMet(); err != nil {
				t.Fatalf("store expectations: %v", err)
			}
		})
	}
}

// TestPasswordAttemptHandsOverTheFactsOfAManagedClient covers a client of the managed resource store on the
// instance that serves its login: the protocol path resolves it from the copy of the store and hands owner,
// name, scopes and grant types to the auth application. That input is what an edge sends to its authority.
func TestPasswordAttemptHandsOverTheFactsOfAManagedClient(t *testing.T) {
	const clientID = "managed-facts"

	configured := applicationBoundaryConfig(false)
	configured.IDP = managedclienttest.Identity()

	service, store := managedclienttest.Start(t, configured, nil)
	input := managedclienttest.Confidential()
	managedclienttest.Create(t, service, store, config.DefaultTenantName, clientID, input)

	outcome := applicationBoundarySuccessOutcome(
		"alice@example.test", "identity-alice", "Alice Example", definitions.ProtoOIDC, applicationBoundaryBackendRef("target"),
	)
	application := &recordingIDPAuthApplication{authenticateResults: []applicationBoundaryResult{{outcome: outcome}}}
	db, _ := redismock.NewClientMock()
	dependencies := &deps.Deps{
		Cfg: configured, Env: config.NewTestEnvironmentConfig(), Logger: slog.New(slog.DiscardHandler),
		Redis: rediscli.NewTestClient(db), AuthApplication: application, ManagedClients: service,
	}
	dependencies.BindFileViews()

	_, err := NewNauthilusIDP(dependencies).AuthenticateWithBackend(
		newApplicationBoundaryContext(t, http.MethodPost, "/oidc/authorize"),
		"alice@example.test", applicationBoundaryPassword, clientID, "",
		core.IDPRequestContext{GrantType: definitions.OIDCFlowAuthorizationCode},
	)
	if err != nil {
		t.Fatalf("AuthenticateWithBackend() error = %v", err)
	}

	want := &core.OIDCClientFacts{
		ClientID: clientID, Name: input.Resource.Name, Source: "managed",
		AllowedScopes: input.Resource.Scopes, AllowedGrantTypes: input.Resource.GrantTypes,
	}
	if got := application.authenticateInputs[0].IDP.Client; !reflect.DeepEqual(got, want) {
		t.Fatalf("client facts = %+v, want %+v", got, want)
	}
}

// TestClaimLookupHandsOverTheFactsOfTheClientItWasGiven covers the lookup that already holds its client: the facts
// describe that client, whoever owns it, and no owner is asked again.
func TestClaimLookupHandsOverTheFactsOfTheClientItWasGiven(t *testing.T) {
	f := newApplicationClientFactsFixture(t, false)
	client := &config.OIDCClient{
		ClientID: "managed-app", Name: "Managed", Scopes: []string{definitions.ScopeOpenID},
		GrantTypes: []string{"authorization_code"}, Source: config.OIDCClientSourceManaged,
	}

	_, err := f.idp.GetUserByUsernameForOIDCClaimsCanonical(
		newApplicationBoundaryContext(t, http.MethodPost, "/oidc/claims/code"),
		"alice@example.test", client, []string{definitions.ScopeOpenID}, core.RemoteBackendRef{},
		core.IDPRequestContext{GrantType: definitions.OIDCFlowAuthorizationCode},
	)
	if err != nil {
		t.Fatalf("GetUserByUsernameForOIDCClaimsCanonical() error = %v", err)
	}

	want := core.NewOIDCClientFacts(client)
	if got := f.application.lookupInputs[0].IDP.Client; !reflect.DeepEqual(got, want) || got.Source != "managed" {
		t.Fatalf("client facts = %+v, want %+v", got, want)
	}
}

// TestPasswordAttemptWithoutARequestFailsBeforeItResolvesAClient covers the guard that the earlier client
// resolution must not skip: a context without an HTTP request is refused, not dereferenced.
func TestPasswordAttemptWithoutARequestFailsBeforeItResolvesAClient(t *testing.T) {
	f := newApplicationClientFactsFixture(t, false)

	_, err := f.idp.AuthenticateWithBackend(
		&gin.Context{}, "alice@example.test", applicationBoundaryPassword, applicationBoundaryClientID, "",
		core.IDPRequestContext{GrantType: definitions.OIDCFlowAuthorizationCode},
	)
	if err == nil {
		t.Fatal("AuthenticateWithBackend() without an HTTP request succeeded")
	}

	assertIDPApplicationCalls(t, f.application, 0, 0)
}

// TestFactorLookupResolvesARegisteredClient covers the factor-backend lookup of a flow with a dynamically
// registered client: the facts come from the client's owner, and an owner that cannot answer fails the lookup
// and is logged.
func TestFactorLookupResolvesARegisteredClient(t *testing.T) {
	const registered = dcr.ClientIDPrefix + "factor-client"

	lookup := func(f *applicationClientFactsFixture) error {
		_, err := f.idp.LookupMFAIdentity(
			newApplicationBoundaryContext(t, http.MethodPost, "/mfa/totp"),
			MFAIdentityLookupRequest{Username: "alice@example.test", Protocol: definitions.ProtoOIDC, OIDCClientID: registered},
		)

		return err
	}

	t.Run("facts of the registered client", func(t *testing.T) {
		f := newApplicationClientFactsFixture(t, true)
		f.expectStore(registered, definitions.ScopeOpenID)

		// The lookup result is not used: what the application was asked is.
		_ = lookup(f)

		if len(f.application.lookupInputs) != 1 {
			t.Fatalf("lookup calls = %d, want 1", len(f.application.lookupInputs))
		}

		if got := f.application.lookupInputs[0].IDP.Client; got == nil || got.ClientID != registered || got.Source != "dcr" {
			t.Fatalf("client facts = %+v, want those of the registered client", got)
		}

		if err := f.storeMet(); err != nil {
			t.Fatalf("store expectations: %v", err)
		}
	})

	t.Run("owner that cannot answer", func(t *testing.T) {
		f := newApplicationClientFactsFixture(t, true)
		f.failStore(registered)

		if err := lookup(f); err == nil {
			t.Fatal("LookupMFAIdentity() succeeded without the facts of its client")
		}

		assertIDPApplicationCalls(t, f.application, 0, 0)
		assertClientOwnerFailureIsLogged(t, f.logs.String(), registered)
	})
}

// TestFactorLookupHandsOverClientFactsOnlyForItsOwnTenant covers the factor-backend lookup: it resolves the client
// of the flow, but not when the caller names another tenant, whose clients the resolver of this IdP does not hold.
func TestFactorLookupHandsOverClientFactsOnlyForItsOwnTenant(t *testing.T) {
	for _, test := range []struct {
		name, tenant string
		found        bool
	}{
		{name: "tenant of the serving configuration", found: true},
		{name: "another tenant", tenant: "acme"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newApplicationClientFactsFixture(t, false)

			// The lookup result is not used: what the application was asked is.
			_, _ = f.idp.LookupMFAIdentity(
				newApplicationBoundaryContext(t, http.MethodPost, "/mfa/totp"),
				MFAIdentityLookupRequest{
					Username: "alice@example.test", Protocol: definitions.ProtoOIDC,
					OIDCClientID: applicationBoundaryClientID, Tenant: test.tenant,
				},
			)

			if len(f.application.lookupInputs) != 1 {
				t.Fatalf("lookup calls = %d, want 1", len(f.application.lookupInputs))
			}

			if got := f.application.lookupInputs[0].IDP.Client; (got != nil) != test.found {
				t.Fatalf("client facts = %+v, want found = %v", got, test.found)
			}
		})
	}
}
