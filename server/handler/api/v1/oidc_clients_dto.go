// Copyright (C) 2025 Christian Rößner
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

package v1

import (
	"time"

	"github.com/croessner/nauthilus/v4/server/idp/managedclient"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

// oidcClientCommonSettings are the fields of a managed client that read alike in the API and in a document:
// everything a caller sets but the durations, which the API counts in seconds and a document writes as the
// configuration file does.
type oidcClientCommonSettings struct {
	RequirePKCE *bool `json:"require_pkce,omitempty"`
	managedclient.Settings
}

// resource returns the settings as the resource of an input. The durations are left to the caller.
func (s *oidcClientCommonSettings) resource() managedclient.Resource {
	return managedclient.Resource{Settings: s.Settings}
}

// newOIDCClientCommonSettings returns the settings of a stored client, with the switch for PKCE spelled out.
func newOIDCClientCommonSettings(resource *managedclient.Resource) oidcClientCommonSettings {
	requirePKCE := resource.RequirePKCE

	return oidcClientCommonSettings{RequirePKCE: &requirePKCE, Settings: resource.Settings}
}

// oidcClientSettings are the fields of a managed client a caller of the API sets. Durations are whole seconds;
// zero selects the default of the provider.
type oidcClientSettings struct {
	oidcClientCommonSettings
	AccessTokenLifetime  int64 `json:"access_token_lifetime,omitempty"`
	RefreshTokenLifetime int64 `json:"refresh_token_lifetime,omitempty"`
	ConsentTTL           int64 `json:"consent_ttl,omitempty"`
}

// oidcClientRequest is the body of a create or a replace. The fields a read returns besides the settings are
// accepted and ignored, so that a caller can send back what it read; ClientID has to name the client of the
// request where the path names one.
type oidcClientRequest struct {
	CreatedAt    *time.Time `json:"created_at,omitempty"`
	HasSecret    *bool      `json:"has_secret,omitempty"`
	Revision     *int64     `json:"revision,omitempty"`
	ClientID     string     `json:"client_id,omitempty"`
	ClientSecret string     `json:"client_secret,omitempty"`
	Source       string     `json:"source,omitempty"`
	oidcClientSettings
}

// input returns what the service takes from the body.
func (r *oidcClientRequest) input() managedclient.Input {
	resource := r.resource()
	resource.AccessTokenLifetime = r.AccessTokenLifetime
	resource.RefreshTokenLifetime = r.RefreshTokenLifetime
	resource.ConsentTTL = r.ConsentTTL

	return managedclient.Input{RequirePKCE: r.RequirePKCE, ClientSecret: r.ClientSecret, Resource: resource}
}

// oidcClientSecretRequest is the optional body of the secret operation. Without a secret the server generates
// one.
type oidcClientSecretRequest struct {
	ClientSecret string `json:"client_secret,omitempty"`
}

// oidcClientResponse is a client as the API shows it. A client of the configuration file carries its
// identifier and its owner alone: no endpoint of the management API returns configuration content.
type oidcClientResponse struct {
	CreatedAt *time.Time `json:"created_at,omitempty"`
	HasSecret *bool      `json:"has_secret,omitempty"`
	Revision  *int64     `json:"revision,omitempty"`
	ClientID  string     `json:"client_id"`
	Source    string     `json:"source"`
	// ClientSecret is the secret the server generated for this write. It is shown this once.
	ClientSecret string `json:"client_secret,omitempty"`
	oidcClientSettings
	// DryRun says that the write was checked and not stored.
	DryRun bool `json:"dry_run,omitempty"`
}

// oidcClientListResponse is one page of clients. Next continues the list when it is not empty.
type oidcClientListResponse struct {
	Next    string               `json:"next,omitempty"`
	Clients []oidcClientResponse `json:"clients"`
}

// newOIDCClientSettings returns the settings of a stored client as the API shows them.
func newOIDCClientSettings(resource *managedclient.Resource) oidcClientSettings {
	return oidcClientSettings{
		oidcClientCommonSettings: newOIDCClientCommonSettings(resource),
		AccessTokenLifetime:      resource.AccessTokenLifetime,
		RefreshTokenLifetime:     resource.RefreshTokenLifetime,
		ConsentTTL:               resource.ConsentTTL,
	}
}

// newOIDCClientResponse returns the response form of a client.
func newOIDCClientResponse(view managedclient.View) oidcClientResponse {
	response := oidcClientResponse{ClientID: view.ID, Source: string(view.Owner)}
	if view.Owner != managedresource.OwnerManaged {
		return response
	}

	resource := view.Resource

	response.HasSecret = &view.HasCredential
	response.oidcClientSettings = newOIDCClientSettings(&resource)

	if !resource.CreatedAt.IsZero() {
		response.CreatedAt = &resource.CreatedAt
	}

	if view.Revision > 0 {
		response.Revision = &view.Revision
	}

	return response
}

// newOIDCClientWriteResponse returns the response of a write: the client, and the secret when the server
// generated one.
func newOIDCClientWriteResponse(result managedclient.Result, dryRun bool) oidcClientResponse {
	response := newOIDCClientResponse(result.View)
	response.ClientSecret = result.Generated
	response.DryRun = dryRun

	return response
}

// newOIDCClientWriteBody returns the body of a write, as the shared handlers take it.
func newOIDCClientWriteBody(result managedclient.Result, dryRun bool) any {
	return newOIDCClientWriteResponse(result, dryRun)
}
