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

package managedsp

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	// KindPath is the kind segment of the record keys of managed SAML service providers.
	KindPath = "saml/service-providers"

	// SchemaVersion is the newest schema version of the records this instance writes and understands.
	SchemaVersion = 1
)

// Settings are what a caller sets on a managed service provider: everything of its record but the times. The
// names are those of the configuration file.
type Settings struct {
	EntityID          string `json:"entity_id,omitempty"`
	Name              string `json:"name,omitempty"`
	ACSURL            string `json:"acs_url,omitempty"`
	SLOURL            string `json:"slo_url,omitempty"`
	SLOBackChannelURL string `json:"slo_back_channel_url,omitempty"`
	LogoutRedirectURI string `json:"logout_redirect_uri,omitempty"`
	// Cert is the PEM certificate the service provider signs with. It is stored inline: a managed service
	// provider names no file of the server.
	Cert                  string   `json:"cert,omitempty"`
	AllowedAttributes     []string `json:"allowed_attributes,omitempty"`
	RequireMFA            []string `json:"require_mfa,omitempty"`
	SupportedMFA          []string `json:"supported_mfa,omitempty"`
	RequiredMFALevel      int      `json:"required_mfa_level,omitempty"`
	AuthnRequestsSigned   bool     `json:"authn_requests_signed,omitempty"`
	LogoutRequestsSigned  bool     `json:"logout_requests_signed,omitempty"`
	LogoutResponsesSigned bool     `json:"logout_responses_signed,omitempty"`
}

// clone returns a copy that shares no list with the receiver.
func (s *Settings) clone() Settings {
	copied := *s
	copied.AllowedAttributes = slices.Clone(s.AllowedAttributes)
	copied.RequireMFA = slices.Clone(s.RequireMFA)
	copied.SupportedMFA = slices.Clone(s.SupportedMFA)

	return copied
}

// Resource is the stored form of a managed service provider: its settings and when it was created and deleted.
// Additive fields do not raise the schema version, so an instance passes over fields it does not know.
type Resource struct {
	managedresource.Lifecycle
	Settings
}

// NewResource returns the resource of the settings a caller sent, without times: the service sets those.
func NewResource(settings Settings) Resource {
	return Resource{Settings: settings.clone()}
}

// clone returns a copy that shares no list with the receiver.
func (r *Resource) clone() Resource {
	return Resource{Lifecycle: r.Lifecycle, Settings: r.Settings.clone()}
}

// Entry is what the index keeps for one record of the kind: the service provider as the protocol paths use it
// and the resource it was built from. A tombstone has no service provider.
type Entry = managedresource.Entry[Resource, *config.SAML2ServiceProvider]

// ID returns the record identifier of the service provider an entity ID names: the hexadecimal SHA-256 of its
// canonical form. An empty entity ID names none and returns "".
func ID(entityID string) string {
	canonical := config.CanonicalSAMLEntityID(entityID)
	if canonical == "" {
		return ""
	}

	sum := sha256.Sum256([]byte(canonical))

	return hex.EncodeToString(sum[:])
}

// Key returns the record key of a service provider of a tenant. tenant is the effective tenant name.
func Key(tenant, entityID string) managedstore.Key {
	return names.Key(tenant, ID(entityID))
}
