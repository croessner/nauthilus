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
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"

	"github.com/croessner/nauthilus/v4/server/config"
)

const (
	customScopeKeyName        = "name"
	customScopeKeyDescription = "description"
	customScopeKeyClaims      = "claims"
	descriptionKeyPrefix      = "description_"
)

// descriptionKeyPattern is the form of the key of a localized description, such as description_de or
// description_pt_br: the form the consent page looks a description up by.
var descriptionKeyPattern = regexp.MustCompile(`^description_[a-z]{2,3}(_[a-z0-9]{2,8})?$`)

// Settings are the fields of a managed client that read alike in the stored record, the API and a document:
// everything a caller sets but the switch for PKCE and the durations, which the API counts in seconds and a
// document writes as the configuration file does. The keys are those of a client of the configuration file.
type Settings struct {
	// PasswordlessLogin and RevokeRefreshToken are absent when the client follows the default of the provider.
	PasswordlessLogin  *bool               `json:"passwordless_login,omitempty"`
	RevokeRefreshToken *bool               `json:"revoke_refresh_token,omitempty"`
	MFAPolicy          *MFAPolicy          `json:"mfa_policy,omitempty"`
	IDTokenClaims      *ClaimMappings      `json:"id_token_claims,omitempty"`
	AccessTokenClaims  *ClaimMappings      `json:"access_token_claims,omitempty"`
	TokenIntrospection *TokenIntrospection `json:"token_introspection,omitempty"`

	Name                    string `json:"name,omitempty"`
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`
	// ClientPublicKey is the PEM-encoded public key of a private_key_jwt client. It is stored inline: a
	// managed client names no file of the server and no URL the server would fetch.
	ClientPublicKey          string `json:"client_public_key,omitempty"`
	ClientPublicKeyAlgorithm string `json:"client_public_key_algorithm,omitempty"`
	FrontChannelLogoutURI    string `json:"frontchannel_logout_uri,omitempty"`
	BackChannelLogoutURI     string `json:"backchannel_logout_uri,omitempty"`
	LogoutRedirectURI        string `json:"logout_redirect_uri,omitempty"`
	AccessTokenType          string `json:"access_token_type,omitempty"`
	ConsentMode              string `json:"consent_mode,omitempty"`

	RedirectURIs           []string      `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs []string      `json:"post_logout_redirect_uris,omitempty"`
	Scopes                 []string      `json:"scopes,omitempty"`
	ImpliedScopes          []string      `json:"implied_scopes,omitempty"`
	RequiredScopes         []string      `json:"required_scopes,omitempty"`
	OptionalScopes         []string      `json:"optional_scopes,omitempty"`
	CustomScopes           []CustomScope `json:"custom_scopes,omitempty"`
	GrantTypes             []string      `json:"grant_types,omitempty"`
	RequireMFA             []string      `json:"require_mfa,omitempty"`
	SupportedMFA           []string      `json:"supported_mfa,omitempty"`

	RequiredMFALevel int `json:"required_mfa_level,omitempty"`

	FrontChannelLogoutSessionRequired   bool `json:"frontchannel_logout_session_required,omitempty"`
	SkipConsent                         bool `json:"skip_consent,omitempty"`
	DelayedResponse                     bool `json:"delayed_response,omitempty"`
	AllowBackchannelIntrospection       bool `json:"allow_backchannel_introspection,omitempty"`
	AllowRefreshTokenCombinedClientAuth bool `json:"allow_refresh_token_combined_client_auth,omitempty"`
}

// MFAPolicy maps MFA methods to the assurance level a client grants them.
type MFAPolicy struct {
	Levels map[string]int `json:"levels,omitempty"`
}

// ClaimMappings are the claims a client adds to a token, each from a directory attribute or from the groups.
type ClaimMappings struct {
	Mappings []ClaimMapping `json:"mappings,omitempty"`
}

// ClaimMapping is one claim of a token and where its value comes from: an attribute or the groups.
type ClaimMapping struct {
	Claim     string `json:"claim"`
	Attribute string `json:"attribute,omitempty"`
	From      string `json:"from,omitempty"`
	Type      string `json:"type,omitempty"`
}

// TokenIntrospection makes a client a resource server: Resources are the RFC 8707 resource indicators it owns,
// and the other fields name the clients whose user tokens it may introspect. An indicator has one owner among the
// clients of the file and the managed clients of a tenant; a write claims it in the store with the record.
type TokenIntrospection struct {
	Resources             []string `json:"resources,omitempty"`
	Clients               []string `json:"clients,omitempty"`
	DynamicClientProfiles []string `json:"dynamic_client_profiles,omitempty"`
	ManagedClients        bool     `json:"managed_clients,omitempty"`
}

// CustomScope is a scope of a client's own and the claims it releases. Descriptions holds the descriptions in
// other languages by their keys, such as description_de, which sit beside the other keys as in the file.
type CustomScope struct {
	Descriptions map[string]string `json:"-"`
	Name         string            `json:"-"`
	Description  string            `json:"-"`
	Claims       []CustomClaim     `json:"-"`
}

// CustomClaim is one claim a custom scope releases and its type.
type CustomClaim struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// MarshalJSON writes the scope with its localized descriptions beside the other keys.
func (s CustomScope) MarshalJSON() ([]byte, error) {
	object := make(map[string]any, len(s.Descriptions)+3)

	for key, description := range s.Descriptions {
		object[key] = description
	}

	object[customScopeKeyName] = s.Name
	object[customScopeKeyDescription] = s.Description

	if len(s.Claims) > 0 {
		object[customScopeKeyClaims] = s.Claims
	}

	return json.Marshal(object)
}

// UnmarshalJSON reads a scope with its localized descriptions. A key that is neither a field of the scope nor
// the key of a localized description is refused as the decoder of a body refuses an unknown field.
func (s *CustomScope) UnmarshalJSON(data []byte) error {
	var object map[string]json.RawMessage

	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}

	scope := CustomScope{}

	for key, raw := range object {
		if err := scope.read(key, raw); err != nil {
			return err
		}
	}

	*s = scope

	return nil
}

// decodeStrict reads a value and refuses a key its type does not know. A custom decoder has to apply this itself:
// the decoder of a body does not pass its rule on to the values a custom decoder reads.
func decodeStrict(raw json.RawMessage, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	return decoder.Decode(target)
}

// read takes one key of a scope as it was read.
func (s *CustomScope) read(key string, raw json.RawMessage) error {
	switch {
	case key == customScopeKeyName:
		return json.Unmarshal(raw, &s.Name)
	case key == customScopeKeyDescription:
		return json.Unmarshal(raw, &s.Description)
	case key == customScopeKeyClaims:
		return decodeStrict(raw, &s.Claims)
	case descriptionKeyPattern.MatchString(key):
		var description *string

		if err := json.Unmarshal(raw, &description); err != nil {
			return err
		}

		if description == nil {
			return &json.UnmarshalTypeError{Value: "null", Type: reflect.TypeFor[string](), Field: key}
		}

		if s.Descriptions == nil {
			s.Descriptions = map[string]string{}
		}

		s.Descriptions[key] = *description

		return nil
	}

	return fmt.Errorf("json: unknown field %q", key)
}

// clone returns a copy that shares no list or map with the receiver.
func (s *Settings) clone() Settings {
	copied := *s
	copied.PasswordlessLogin = clonePointer(s.PasswordlessLogin)
	copied.RevokeRefreshToken = clonePointer(s.RevokeRefreshToken)
	copied.RedirectURIs = slices.Clone(s.RedirectURIs)
	copied.PostLogoutRedirectURIs = slices.Clone(s.PostLogoutRedirectURIs)
	copied.Scopes = slices.Clone(s.Scopes)
	copied.ImpliedScopes = slices.Clone(s.ImpliedScopes)
	copied.RequiredScopes = slices.Clone(s.RequiredScopes)
	copied.OptionalScopes = slices.Clone(s.OptionalScopes)
	copied.GrantTypes = slices.Clone(s.GrantTypes)
	copied.RequireMFA = slices.Clone(s.RequireMFA)
	copied.SupportedMFA = slices.Clone(s.SupportedMFA)
	copied.CustomScopes = make([]CustomScope, 0, len(s.CustomScopes))

	for index := range s.CustomScopes {
		scope := s.CustomScopes[index]
		scope.Descriptions = maps.Clone(scope.Descriptions)
		scope.Claims = slices.Clone(scope.Claims)
		copied.CustomScopes = append(copied.CustomScopes, scope)
	}

	if len(s.CustomScopes) == 0 {
		copied.CustomScopes = nil
	}

	if s.MFAPolicy != nil {
		copied.MFAPolicy = &MFAPolicy{Levels: maps.Clone(s.MFAPolicy.Levels)}
	}

	copied.IDTokenClaims = s.IDTokenClaims.clone()
	copied.AccessTokenClaims = s.AccessTokenClaims.clone()

	if s.TokenIntrospection != nil {
		introspection := *s.TokenIntrospection
		introspection.Resources = slices.Clone(introspection.Resources)
		introspection.Clients = slices.Clone(introspection.Clients)
		introspection.DynamicClientProfiles = slices.Clone(introspection.DynamicClientProfiles)
		copied.TokenIntrospection = &introspection
	}

	return copied
}

// clone returns a copy of the mappings that shares no list with the receiver.
func (m *ClaimMappings) clone() *ClaimMappings {
	if m == nil {
		return nil
	}

	return &ClaimMappings{Mappings: slices.Clone(m.Mappings)}
}

// clonePointer returns a pointer to a copy of the value, or nil.
func clonePointer[T any](value *T) *T {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

// protocolClient returns the settings as a client of the protocol paths. What the settings do not hold, the
// identifier, the credentials, the claims, the durations and the owner, is left to the caller.
func (s *Settings) protocolClient() *config.OIDCClient {
	copied := s.clone()

	return &config.OIDCClient{
		Name:                                copied.Name,
		TokenEndpointAuthMethod:             copied.TokenEndpointAuthMethod,
		ClientPublicKey:                     copied.ClientPublicKey,
		ClientPublicKeyAlgorithm:            copied.ClientPublicKeyAlgorithm,
		FrontChannelLogoutURI:               copied.FrontChannelLogoutURI,
		BackChannelLogoutURI:                copied.BackChannelLogoutURI,
		LogoutRedirectURI:                   copied.LogoutRedirectURI,
		AccessTokenType:                     copied.AccessTokenType,
		ConsentMode:                         copied.ConsentMode,
		RedirectURIs:                        copied.RedirectURIs,
		PostLogoutRedirectURIs:              copied.PostLogoutRedirectURIs,
		Scopes:                              copied.Scopes,
		ImpliedScopes:                       copied.ImpliedScopes,
		RequiredScopes:                      copied.RequiredScopes,
		OptionalScopes:                      copied.OptionalScopes,
		CustomScopes:                        protocolCustomScopes(copied.CustomScopes),
		GrantTypes:                          copied.GrantTypes,
		RequireMFA:                          copied.RequireMFA,
		SupportedMFA:                        copied.SupportedMFA,
		RequiredMFALevel:                    copied.RequiredMFALevel,
		MFAPolicy:                           protocolMFAPolicy(copied.MFAPolicy),
		TokenIntrospection:                  protocolTokenIntrospection(copied.TokenIntrospection),
		PasswordlessLogin:                   copied.PasswordlessLogin,
		RevokeRefreshToken:                  copied.RevokeRefreshToken,
		FrontChannelLogoutSessionRequired:   copied.FrontChannelLogoutSessionRequired,
		SkipConsent:                         copied.SkipConsent,
		DelayedResponse:                     copied.DelayedResponse,
		AllowBackchannelIntrospection:       copied.AllowBackchannelIntrospection,
		AllowRefreshTokenCombinedClientAuth: copied.AllowRefreshTokenCombinedClientAuth,
	}
}

// protocolCustomScopes returns custom scopes as the protocol paths read them, with the localized descriptions
// beside the other keys.
func protocolCustomScopes(scopes []CustomScope) []config.Oauth2CustomScope {
	if len(scopes) == 0 {
		return nil
	}

	converted := make([]config.Oauth2CustomScope, 0, len(scopes))

	for index := range scopes {
		scope := config.Oauth2CustomScope{Name: scopes[index].Name, Description: scopes[index].Description}

		for _, claim := range scopes[index].Claims {
			scope.Claims = append(scope.Claims, config.OIDCCustomClaim{Name: claim.Name, Type: claim.Type})
		}

		if len(scopes[index].Descriptions) > 0 {
			scope.Other = make(map[string]any, len(scopes[index].Descriptions))

			for key, description := range scopes[index].Descriptions {
				scope.Other[key] = description
			}
		}

		converted = append(converted, scope)
	}

	return converted
}

// protocolMFAPolicy returns the MFA policy as the protocol paths read it.
func protocolMFAPolicy(policy *MFAPolicy) config.MFAPolicy {
	if policy == nil {
		return config.MFAPolicy{}
	}

	return config.MFAPolicy{Levels: policy.Levels}
}

// protocolTokenIntrospection returns the introspection allowlist as the protocol paths read it.
func protocolTokenIntrospection(introspection *TokenIntrospection) config.OIDCTokenIntrospection {
	if introspection == nil {
		return config.OIDCTokenIntrospection{}
	}

	return config.OIDCTokenIntrospection{
		Resources:             introspection.Resources,
		Clients:               introspection.Clients,
		DynamicClientProfiles: introspection.DynamicClientProfiles,
		ManagedClients:        introspection.ManagedClients,
	}
}

// protocolMappings returns claim mappings as the protocol paths read them: the client's own, or those of the
// bound of the file when the client names none.
func protocolMappings(own *ClaimMappings, bound []config.OIDCClaimMapping) []config.OIDCClaimMapping {
	if own == nil {
		return slices.Clone(bound)
	}

	mappings := make([]config.OIDCClaimMapping, 0, len(own.Mappings))

	for _, mapping := range own.Mappings {
		mappings = append(mappings, config.OIDCClaimMapping{
			Claim: mapping.Claim, Attribute: mapping.Attribute, From: mapping.From, Type: mapping.Type,
		})
	}

	return mappings
}
