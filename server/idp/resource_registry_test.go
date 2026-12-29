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
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/stretchr/testify/assert"
)

const (
	registryTestMailResource  = "https://mail.example.org/jmap"
	registryTestOtherResource = "https://other.example.org/api"
)

// registryTestClients returns a mail resource server, an issuing client, and a second resource server.
func registryTestClients() []config.OIDCClient {
	return []config.OIDCClient{
		{
			ClientID: "mail-rs", ClientSecret: secret.New("test-secret"),
			TokenIntrospection: config.OIDCTokenIntrospection{
				Resources: []string{registryTestMailResource}, Clients: []string{"webmail"},
				DynamicClientProfiles: []string{"mail-client-v1"},
			},
		},
		{ClientID: "webmail"},
		{
			ClientID: "other-rs", ClientSecret: secret.New("test-secret"),
			TokenIntrospection: config.OIDCTokenIntrospection{Resources: []string{registryTestOtherResource}, Clients: []string{"webmail"}},
		},
	}
}

func TestResourceRegistryOwnerAndRequest(t *testing.T) {
	clients := registryTestClients()
	registry := NewResourceRegistry(clients)
	owner, ok := registry.ResourceOwner(registryTestMailResource)

	assert.True(t, ok)
	assert.Equal(t, "mail-rs", owner.ClientID)

	_, ok = registry.ResourceOwner("https://unknown.example.org")
	assert.False(t, ok)

	cases := []struct {
		name     string
		issuing  *config.OIDCClient
		resource string
		want     bool
	}{
		{name: "allowlisted static", issuing: &clients[1], resource: registryTestMailResource, want: true},
		{name: "allowlisted profile", issuing: &config.OIDCClient{ClientID: "dcr_native", Source: config.OIDCClientSourceDCR, DynamicProfile: "mail-client-v1"}, resource: registryTestMailResource, want: true},
		{name: "dynamic without profile", issuing: &config.OIDCClient{ClientID: "dcr_native", Source: config.OIDCClientSourceDCR}, resource: registryTestMailResource},
		{name: "dynamic id spoofing static", issuing: &config.OIDCClient{ClientID: "webmail", Source: config.OIDCClientSourceDCR}, resource: registryTestMailResource},
		// The clients list names clients an operator set up, in the file or through the management API; a managed
		// client never carries the identifier of a client of the file, which wins.
		{name: "managed client under a listed identifier", issuing: &config.OIDCClient{ClientID: "webmail", Source: config.OIDCClientSourceManaged}, resource: registryTestMailResource, want: true},
		{name: "not allowlisted", issuing: &clients[2], resource: registryTestMailResource},
		{name: "owner itself", issuing: &clients[0], resource: registryTestMailResource},
		{name: "unregistered", issuing: &clients[1], resource: "https://unknown.example.org"},
		{name: "nil issuer", resource: registryTestMailResource},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, registry.MayRequest(tc.issuing, tc.resource))
		})
	}
}

func TestResourceRegistryMayIntrospect(t *testing.T) {
	clients := registryTestClients()
	registry := NewResourceRegistry(clients)
	dynamic := &config.OIDCClient{ClientID: "dcr_native", Source: config.OIDCClientSourceDCR, DynamicProfile: "mail-client-v1"}

	cases := []struct {
		name   string
		caller *config.OIDCClient
		token  IntrospectedUserToken
		want   bool
	}{
		{name: "plain allowlisted", caller: &clients[0], token: IntrospectedUserToken{IssuingClient: &clients[1]}, want: true},
		{name: "plain profile", caller: &clients[0], token: IntrospectedUserToken{IssuingClient: dynamic}, want: true},
		{name: "plain not allowlisted", caller: &clients[0], token: IntrospectedUserToken{IssuingClient: &clients[2]}},
		{name: "plain unresolved issuer", caller: &clients[0], token: IntrospectedUserToken{}},
		{name: "own resource", caller: &clients[0], token: IntrospectedUserToken{IssuingClient: &clients[2], Resources: []string{registryTestMailResource}}, want: true},
		{name: "foreign resource despite allowlist", caller: &clients[0], token: IntrospectedUserToken{IssuingClient: &clients[1], Resources: []string{registryTestOtherResource}}},
		{name: "unregistered resource", caller: &clients[0], token: IntrospectedUserToken{IssuingClient: &clients[1], Resources: []string{"https://unknown.example.org"}}},
		{name: "caller without authority", caller: &clients[1], token: IntrospectedUserToken{IssuingClient: &clients[1]}},
		{name: "public caller", caller: &config.OIDCClient{ClientID: "mail-rs", TokenIntrospection: clients[0].TokenIntrospection}, token: IntrospectedUserToken{IssuingClient: &clients[1]}},
		{name: "nil caller", token: IntrospectedUserToken{IssuingClient: &clients[1]}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, registry.MayIntrospect(tc.caller, tc.token))
		})
	}
}

// TestResourceRegistryReader lets a reader see the tokens of a foreign resource and nothing more.
func TestResourceRegistryReader(t *testing.T) {
	clients := append(registryTestClients(), config.OIDCClient{
		ClientID: "proxy", ClientSecret: secret.New("test-secret"),
		TokenIntrospection: config.OIDCTokenIntrospection{Reads: []string{registryTestMailResource}},
	})
	registry := NewResourceRegistry(clients)
	reader := &clients[3]

	assert.True(t, registry.MayIntrospect(reader, IntrospectedUserToken{IssuingClient: &clients[1], Resources: []string{registryTestMailResource}}))
	assert.False(t, registry.MayIntrospect(reader, IntrospectedUserToken{IssuingClient: &clients[1], Resources: []string{registryTestOtherResource}}))
	assert.False(t, registry.MayIntrospect(reader, IntrospectedUserToken{IssuingClient: &clients[1]}), "a plain token")
	assert.False(t, registry.MayRequest(reader, registryTestMailResource), "the owner decides who may request")
}

// TestResourceRegistryAdmitsManagedClientsBySwitch covers the switch of a resource server for managed clients:
// with it a managed client may ask for the resource and its plain user tokens are visible to the owner, without
// it neither holds, and the switch of one resource server says nothing about another.
func TestResourceRegistryAdmitsManagedClientsBySwitch(t *testing.T) {
	clients := registryTestClients()
	clients[0].TokenIntrospection.ManagedClients = true

	registry := NewResourceRegistry(clients)
	managed := &config.OIDCClient{ClientID: "portal", Source: config.OIDCClientSourceManaged}
	plain := IntrospectedUserToken{IssuingClient: managed}

	assert.True(t, registry.MayIntrospect(&clients[0], plain), "the owner with the switch sees the token")
	assert.True(t, registry.MayRequest(managed, registryTestMailResource), "the managed client may ask for the resource")
	assert.False(t, registry.MayIntrospect(&clients[2], plain), "an owner without the switch does not see the token")
	assert.False(t, registry.MayRequest(managed, registryTestOtherResource), "the resource of an owner without the switch stays closed")
}

func TestResourceRegistryAmbiguousOwner(t *testing.T) {
	clients := registryTestClients()
	clients[2].TokenIntrospection.Resources = []string{registryTestMailResource}

	_, ok := NewResourceRegistry(clients).ResourceOwner(registryTestMailResource)
	assert.False(t, ok)
}

// managedOwners answers resource owners from a fixed map, as the copy of the store of managed clients does.
type managedOwners map[string]*config.OIDCClient

// ResourceOwner returns the managed owner of a resource indicator.
func (m managedOwners) ResourceOwner(resource string) (*config.OIDCClient, bool) {
	owner, ok := m[resource]

	return owner, ok
}

// TestResourceRegistryAnswersForManagedOwners covers resource indicators of managed clients: the owner decides
// who may request them and alone introspects their tokens, while an indicator of the file never falls through to
// a managed claim, also when the file names no owner for it.
func TestResourceRegistryAnswersForManagedOwners(t *testing.T) {
	const managedResource = "https://managed.example.org/api"

	clients := registryTestClients()
	clients[2].TokenIntrospection.Resources = []string{registryTestMailResource, registryTestOtherResource}
	webmail := &clients[1]
	owner := &config.OIDCClient{
		ClientID: "managed-rs", ClientSecret: secret.New("test-secret"), Source: config.OIDCClientSourceManaged,
		TokenIntrospection: config.OIDCTokenIntrospection{Resources: []string{managedResource}, Clients: []string{"webmail"}},
	}
	intruder := &config.OIDCClient{ClientID: "intruder-rs", ClientSecret: secret.New("test-secret"), Source: config.OIDCClientSourceManaged,
		TokenIntrospection: config.OIDCTokenIntrospection{Clients: []string{"webmail"}}}

	file := NewResourceRegistry(clients)
	registry := file.WithManaged(managedOwners{managedResource: owner, registryTestMailResource: intruder})

	assert.True(t, registry.MayRequest(webmail, managedResource), "the managed owner admits the listed client")
	assert.True(t, registry.MayIntrospect(owner, IntrospectedUserToken{IssuingClient: webmail, Resources: []string{managedResource}}))
	assert.False(t, registry.MayIntrospect(&clients[0], IntrospectedUserToken{IssuingClient: webmail, Resources: []string{managedResource}}))

	_, ok := registry.ResourceOwner(registryTestMailResource)
	assert.False(t, ok, "an indicator the file claims twice names no owner, managed or not")
	assert.False(t, registry.MayIntrospect(intruder, IntrospectedUserToken{IssuingClient: webmail, Resources: []string{registryTestMailResource}}))

	_, ok = file.ResourceOwner(managedResource)
	assert.False(t, ok, "WithManaged leaves the registry of the file as it was")
}
