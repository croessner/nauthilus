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
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// KindPath is the kind segment of the record keys of managed OIDC clients.
	KindPath = "oidc/clients"

	// SchemaVersion is the newest schema version of the records this instance writes and understands.
	SchemaVersion = 1

	// AuthMethodNone is the token endpoint authentication method of a public client.
	AuthMethodNone = "none"

	accessTokenTypeJWT    = "jwt"
	accessTokenTypeOpaque = "opaque"
)

// Resource is the stored form of a managed client and, without the digest and the times, what the API accepts.
// Lifetimes are whole seconds; zero selects the default of the provider. Additive fields do not raise the
// schema version, so an instance passes over fields it does not know.
type Resource struct {
	// Lifecycle holds when the client was created and deleted. The creation time never changes afterwards;
	// see config.OIDCClient.OwnsStateFrom.
	managedresource.Lifecycle

	Name                    string `json:"name,omitempty"`
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`
	ClientSecretDigest      string `json:"client_secret_digest,omitempty"`
	// ClientPublicKey is the PEM-encoded public key of a private_key_jwt client. It is stored inline: a
	// managed client names no file of the server and no URL the server would fetch.
	ClientPublicKey                   string   `json:"client_public_key,omitempty"`
	ClientPublicKeyAlgorithm          string   `json:"client_public_key_algorithm,omitempty"`
	FrontChannelLogoutURI             string   `json:"frontchannel_logout_uri,omitempty"`
	BackChannelLogoutURI              string   `json:"backchannel_logout_uri,omitempty"`
	AccessTokenType                   string   `json:"access_token_type,omitempty"`
	RedirectURIs                      []string `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs            []string `json:"post_logout_redirect_uris,omitempty"`
	Scopes                            []string `json:"scopes,omitempty"`
	GrantTypes                        []string `json:"grant_types,omitempty"`
	RequireMFA                        []string `json:"require_mfa,omitempty"`
	SupportedMFA                      []string `json:"supported_mfa,omitempty"`
	AccessTokenLifetime               int64    `json:"access_token_lifetime,omitempty"`
	RefreshTokenLifetime              int64    `json:"refresh_token_lifetime,omitempty"`
	RequiredMFALevel                  int      `json:"required_mfa_level,omitempty"`
	RequirePKCE                       bool     `json:"require_pkce,omitempty"`
	FrontChannelLogoutSessionRequired bool     `json:"frontchannel_logout_session_required,omitempty"`
}

// NeedsSecret reports whether the client authenticates with a shared secret.
func (r *Resource) NeedsSecret() bool {
	return r.TokenEndpointAuthMethod != AuthMethodNone && !r.UsesKey()
}

// UsesKey reports whether the client authenticates with an assertion it signs with its private key.
func (r *Resource) UsesKey() bool {
	return r.TokenEndpointAuthMethod == config.AuthorityPrivateKeyJWTAuth
}

// clone returns a copy that shares no list with the receiver.
func (r *Resource) clone() Resource {
	copied := *r
	copied.RedirectURIs = slices.Clone(r.RedirectURIs)
	copied.PostLogoutRedirectURIs = slices.Clone(r.PostLogoutRedirectURIs)
	copied.Scopes = slices.Clone(r.Scopes)
	copied.GrantTypes = slices.Clone(r.GrantTypes)
	copied.RequireMFA = slices.Clone(r.RequireMFA)
	copied.SupportedMFA = slices.Clone(r.SupportedMFA)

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
