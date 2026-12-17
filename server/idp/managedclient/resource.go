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

package managedclient

import (
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// KindPath is the kind segment of the record keys of managed OIDC clients.
	KindPath = "oidc/clients"

	// ResourceClaimsPath is the kind segment of the claim records that give a managed client a resource
	// indicator: one owner per indicator among all managed clients of a tenant.
	ResourceClaimsPath = "oidc/resource-claims"

	// SchemaVersion is the newest schema version of the records this instance writes and understands.
	SchemaVersion = 1

	// AuthMethodNone is the token endpoint authentication method of a public client.
	AuthMethodNone = "none"

	accessTokenTypeJWT    = "jwt"
	accessTokenTypeOpaque = "opaque"
)

// Resource is the stored form of a managed client and, without the digest and the times, what the API accepts.
// Durations are whole seconds; zero selects the default of the provider. Additive fields do not raise the
// schema version, so an instance passes over fields it does not know.
type Resource struct {
	// Lifecycle holds when the client was created and deleted. The creation time never changes afterwards;
	// see config.OIDCClient.OwnsStateFrom.
	managedresource.Lifecycle

	Settings

	ClientSecretDigest   string `json:"client_secret_digest,omitempty"`
	AccessTokenLifetime  int64  `json:"access_token_lifetime,omitempty"`
	RefreshTokenLifetime int64  `json:"refresh_token_lifetime,omitempty"`
	ConsentTTL           int64  `json:"consent_ttl,omitempty"`
	RequirePKCE          bool   `json:"require_pkce,omitempty"`
}

// NeedsSecret reports whether the client authenticates with a shared secret.
func (r *Resource) NeedsSecret() bool {
	return r.TokenEndpointAuthMethod != AuthMethodNone && !r.UsesKey()
}

// UsesKey reports whether the client authenticates with an assertion it signs with its private key.
func (r *Resource) UsesKey() bool {
	return r.TokenEndpointAuthMethod == config.AuthorityPrivateKeyJWTAuth
}

// clone returns a copy that shares no list or map with the receiver.
func (r *Resource) clone() Resource {
	copied := *r
	copied.Settings = r.Settings.clone()

	return copied
}

// Entry is what the index keeps for one record of the kind: the client as the protocol paths use it and the
// resource it was built from. A tombstone has no client.
type Entry = managedresource.Entry[Resource, *config.OIDCClient]

// Key returns the record key of a client of a tenant. tenant is the effective tenant name.
func Key(tenant, clientID string) managedstore.Key {
	return names.Key(tenant, clientID)
}

// seconds returns a lifetime of whole seconds as a duration.
func seconds(value int64) time.Duration {
	return time.Duration(value) * time.Second
}
