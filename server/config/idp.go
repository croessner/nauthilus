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

package config

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/secret"
)

// validateMFAMethodLists checks the enrollment and challenge method lists of one peer: only known methods, no
// duplicates, require_mfa ⊆ supported_mfa, and no passwordless enrollment requirement, because passwordless is an
// assurance earned with a registered security key. pathPrefix ends with the separator before the list name.
func validateMFAMethodLists(pathPrefix string, required, supported []string) error {
	for _, list := range []struct {
		name    string
		methods []string
	}{
		{"require_mfa", required},
		{"supported_mfa", supported},
	} {
		for index, method := range list.methods {
			if !isKnownMFAPolicyMethod(method) {
				return NewValidationProblem(pathPrefix+list.name, "contains an unknown MFA method")
			}

			if slices.Contains(list.methods[:index], method) {
				return NewValidationProblem(pathPrefix+list.name, "must not contain duplicate MFA methods")
			}
		}
	}

	if slices.Contains(required, definitions.MFAMethodPasswordless) {
		return NewValidationProblem(pathPrefix+"require_mfa",
			"must not contain passwordless; require webauthn to enforce a security key")
	}

	if !validateRequiredWithinSupported(required, supported) {
		return NewValidationProblem(pathPrefix+"require_mfa", "must be a subset of supported_mfa")
	}

	return nil
}

// validateRequiredWithinSupported reports whether every enrollment requirement can be challenged. A required
// security key also fits a peer that only supports passwordless, which uses the same registered credential.
func validateRequiredWithinSupported(required, supported []string) bool {
	if len(required) == 0 || len(supported) == 0 {
		return true
	}

	for _, method := range required {
		if slices.Contains(supported, method) {
			continue
		}

		if method != definitions.MFAMethodWebAuthn || !slices.Contains(supported, definitions.MFAMethodPasswordless) {
			return false
		}
	}

	return true
}

// uniqueCustomScopeNames returns the names of custom scopes, or the position of the first scope that repeats an
// earlier name. The position is -1 when no name repeats.
func uniqueCustomScopeNames(scopes []Oauth2CustomScope) (map[string]struct{}, int) {
	seen := make(map[string]struct{}, len(scopes))

	for index, scope := range scopes {
		name := strings.TrimSpace(scope.Name)
		if name == "" {
			continue
		}

		if _, exists := seen[name]; exists {
			return nil, index
		}

		seen[name] = struct{}{}
	}

	return seen, -1
}

// DefaultMFAPolicyLevels returns the built-in MFA assurance level mapping.
func DefaultMFAPolicyLevels() map[string]int {
	return map[string]int{
		definitions.MFAMethodRecoveryCodes: 1,
		definitions.MFAMethodTOTP:          2,
		definitions.MFAMethodWebAuthn:      3,
		definitions.MFAMethodPasswordless:  4,
	}
}

// validateMFAPolicy ensures configured method levels use known method names and non-negative levels. The
// problem names the levels and not the method: a method is a key a caller of the management API chose.
func validateMFAPolicy(path string, policy MFAPolicy) error {
	for method, level := range policy.Levels {
		if !isKnownMFAPolicyMethod(method) {
			return NewValidationProblem(path+".levels", "names an MFA method that is not supported")
		}

		if level < 0 {
			return NewValidationProblem(path+".levels", "must not set a level below 0")
		}
	}

	return nil
}

// MFAMethodSupported reports whether an earned assurance method satisfies a peer's supported_mfa list. A passwordless
// proof is a user-verified security key, so it also satisfies a list that names webauthn.
func MFAMethodSupported(supported []string, method string) bool {
	return slices.Contains(supported, method) ||
		(method == definitions.MFAMethodPasswordless && slices.Contains(supported, definitions.MFAMethodWebAuthn))
}

// isKnownMFAPolicyMethod reports whether a method can participate in MFA level policy.
func isKnownMFAPolicyMethod(method string) bool {
	switch method {
	case definitions.MFAMethodRecoveryCodes, definitions.MFAMethodTOTP, definitions.MFAMethodWebAuthn,
		definitions.MFAMethodPasswordless:
		return true
	default:
		return false
	}
}

// ValidateRequiredMFALevel ensures a positive required level can be satisfied by the effective policy.
func ValidateRequiredMFALevel(path string, requiredLevel int, supportedMFA []string, levels map[string]int) error {
	if requiredLevel < 0 {
		return NewValidationProblem(path, "must be >= 0")
	}

	if requiredLevel == 0 {
		return nil
	}

	for method, level := range levels {
		if len(supportedMFA) > 0 && !slices.Contains(supportedMFA, method) {
			continue
		}

		if level >= requiredLevel {
			return nil
		}
	}

	return NewValidationProblem(path, "must be satisfiable by at least one method allowed by supported_mfa")
}

// ValidateClientMFA checks the MFA settings of one client of the section: its method lists, its level policy and
// the level it requires. pathPrefix names the client in the error. Every owner of clients uses it, so that a
// client the file would refuse cannot arrive another way.
func (i *IDPSection) ValidateClientMFA(pathPrefix string, client *OIDCClient) error {
	return validatePeerMFA(
		pathPrefix, client.RequireMFA, client.SupportedMFA, client.MFAPolicy, client.RequiredMFALevel,
		client.GetMFAPolicyLevels(i.GetMFAPolicyLevels()),
	)
}

// ValidateServiceProviderMFA checks the MFA settings of one SAML service provider of the section, as
// ValidateClientMFA does for a client. pathPrefix names the service provider in the error.
func (i *IDPSection) ValidateServiceProviderMFA(pathPrefix string, sp *SAML2ServiceProvider) error {
	return validatePeerMFA(
		pathPrefix, sp.RequireMFA, sp.SupportedMFA, sp.MFAPolicy, sp.RequiredMFALevel,
		sp.GetMFAPolicyLevels(i.GetMFAPolicyLevels()),
	)
}

// validatePeerMFA checks the MFA settings of a client or service provider: its method lists, its level policy
// and the level it requires, given the levels its policy resolves to.
func validatePeerMFA(pathPrefix string, required, supported []string, policy MFAPolicy, level int, levels map[string]int) error {
	if err := validateMFAMethodLists(pathPrefix, required, supported); err != nil {
		return err
	}

	if err := validateMFAPolicy(pathPrefix+"mfa_policy", policy); err != nil {
		return err
	}

	return ValidateRequiredMFALevel(pathPrefix+"required_mfa_level", level, supported, levels)
}

// validateIDPMFASettings validates IDP MFA enrollment, challenge, and level policy settings.
func (f *FileSettings) validateIDPMFASettings() error {
	if f == nil || f.IDP == nil {
		return nil
	}

	if err := validateMFAPolicy("identity.mfa_policy", f.IDP.MFAPolicy); err != nil {
		return err
	}

	for index := range f.IDP.OIDC.Clients {
		client := &f.IDP.OIDC.Clients[index]
		if err := f.IDP.ValidateClientMFA(fileClientPath(client.ClientID), client); err != nil {
			return err
		}
	}

	for index := range f.IDP.SAML2.ServiceProviders {
		sp := &f.IDP.SAML2.ServiceProviders[index]
		if err := f.IDP.ValidateServiceProviderMFA(fmt.Sprintf("identity.saml.service_providers[%s].", sp.EntityID), sp); err != nil {
			return err
		}
	}

	return nil
}

// validateIDPOIDCCustomScopes ensures OIDC custom scope names are unique and warns when
// a client-level custom scope intentionally overrides a global scope of the same name.
func (f *FileSettings) validateIDPOIDCCustomScopes() error {
	if f == nil || f.IDP == nil {
		return nil
	}

	oidc := f.IDP.OIDC

	globalNames, duplicate := uniqueCustomScopeNames(oidc.CustomScopes)
	if duplicate >= 0 {
		return fmt.Errorf("identity.oidc.custom_scopes: duplicate scope name '%s'", oidc.CustomScopes[duplicate].Name)
	}

	for idx, client := range oidc.Clients {
		if err := validateClientCustomScopes(fileClientPath(idx), &client); err != nil {
			return err
		}

		clientNames, _ := uniqueCustomScopeNames(client.CustomScopes)

		for name := range clientNames {
			if _, exists := globalNames[name]; !exists {
				continue
			}

			safeWarn(
				"msg", "client custom scope overrides global custom scope",
				"client_id", client.ClientID,
				"scope", name,
			)
		}
	}

	return nil
}

// validateIDPOIDCGrantAuthSettings rejects grant and client-auth combinations that cannot be safe.
func (f *FileSettings) validateIDPOIDCGrantAuthSettings() error {
	if f == nil || f.IDP == nil {
		return nil
	}

	for idx := range f.IDP.OIDC.Clients {
		if err := validateClientGrantAuth(fileClientPath(idx), &f.IDP.OIDC.Clients[idx]); err != nil {
			return err
		}
	}

	return nil
}

// validateIDPOIDCIntrospectionSettings limits delegated introspection to confidential clients.
func (f *FileSettings) validateIDPOIDCIntrospectionSettings() error {
	if f == nil || f.IDP == nil {
		return nil
	}

	for idx := range f.IDP.OIDC.Clients {
		if err := validateClientBackchannelIntrospection(fileClientPath(idx), &f.IDP.OIDC.Clients[idx]); err != nil {
			return err
		}
	}

	return nil
}

// validateIDPSAMLSigningSettings ensures SAML SP signing requirements have the
// required certificate material available and parseable at startup.
func (f *FileSettings) validateIDPSAMLSigningSettings() error {
	if f == nil || f.IDP == nil || !f.IDP.SAML2.Enabled {
		return nil
	}

	for index := range f.IDP.SAML2.ServiceProviders {
		sp := &f.IDP.SAML2.ServiceProviders[index]

		for _, requirement := range sp.SignedMessages() {
			certStr, err := GetContent(sp.Cert, sp.CertFile)
			if err != nil {
				return fmt.Errorf("identity.saml.service_providers[%s]: failed to read cert: %w", sp.EntityID, err)
			}

			if strings.TrimSpace(certStr) == "" {
				return fmt.Errorf("identity.saml.service_providers[%s]: %s requires cert or cert_file", sp.EntityID, requirement.Setting)
			}

			if err := ValidateSAMLCertificate(certStr); err != nil {
				return fmt.Errorf("identity.saml.service_providers[%s]: invalid cert for %s signature validation: %w", sp.EntityID, requirement.Message, err)
			}
		}
	}

	return nil
}

// validateIDPSAML2SLOSettings ensures SAML SLO configuration values are within safe ranges.
func (f *FileSettings) validateIDPSAML2SLOSettings() error {
	if f == nil || f.IDP == nil || !f.IDP.SAML2.Enabled {
		return nil
	}

	samlCfg := f.IDP.SAML2

	if samlCfg.SLO.RequestTimeout < 0 {
		return fmt.Errorf("identity.saml.slo.request_timeout must be >= 0")
	}

	if samlCfg.SLO.MaxParticipants < 0 {
		return fmt.Errorf("identity.saml.slo.max_participants must be >= 0")
	}

	if samlCfg.SLO.BackChannelMaxRetries < 0 {
		return fmt.Errorf("identity.saml.slo.back_channel_max_retries must be >= 0")
	}

	return nil
}

// ValidateSAMLCertificate reports whether a text holds a PEM certificate a service provider signs with.
func ValidateSAMLCertificate(certPEM string) error {
	_, err := parseFirstPEMCertificate(certPEM)

	return err
}

// SAMLSignedMessage is one kind of message a service provider signs: the setting that requires it and the
// message it names.
type SAMLSignedMessage struct {
	Setting string `mapstructure:"-"`
	Message string `mapstructure:"-"`
}

// SignedMessages returns the kinds of messages the service provider must sign. Each needs its certificate.
func (s *SAML2ServiceProvider) SignedMessages() []SAMLSignedMessage {
	var signed []SAMLSignedMessage

	for _, message := range []struct {
		SAMLSignedMessage
		enabled bool
	}{
		{SAMLSignedMessage{"authn_requests_signed", "authn request"}, s.AreAuthnRequestsSigned()},
		{SAMLSignedMessage{"logout_requests_signed", "logout request"}, s.AreLogoutRequestsSigned()},
		{SAMLSignedMessage{"logout_responses_signed", "logout response"}, s.AreLogoutResponsesSigned()},
	} {
		if message.enabled {
			signed = append(signed, message.SAMLSignedMessage)
		}
	}

	return signed
}

// parseFirstPEMCertificate parses the first certificate of a PEM text.
func parseFirstPEMCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, fmt.Errorf("failed to parse certificate PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse x509 certificate: %w", err)
	}

	return cert, nil
}

// IDPSection represents the configuration for the internal Identity Provider.
type IDPSection struct {
	OIDC                 OIDCConfig    `mapstructure:"oidc"`
	SAML2                SAML2Config   `mapstructure:"saml2"`
	MFAPolicy            MFAPolicy     `mapstructure:"mfa_policy"`
	WebAuthn             WebAuthn      `mapstructure:"webauthn"`
	RememberMeTTL        time.Duration `mapstructure:"remember_me_ttl"`
	TermsOfServiceURL    string        `mapstructure:"terms_of_service_url"`
	PrivacyPolicyURL     string        `mapstructure:"privacy_policy_url"`
	PasswordForgottenURL string        `mapstructure:"password_forgotten_url"`
	// tenant names the tenant of a materialized tenant section; empty for the global section.
	tenant string `mapstructure:"-"`
}

func (i *IDPSection) String() string {
	if i == nil {
		return "IDPSection: <nil>"
	}

	return fmt.Sprintf(
		"IDPSection: {OIDC:%s SAML2:%s MFAPolicy:%v WebAuthn:%s RememberMeTTL:%s TermsOfServiceURL:%s PrivacyPolicyURL:%s PasswordForgottenURL:%s}",
		i.OIDC.String(),
		i.SAML2.String(),
		i.MFAPolicy.GetLevels(nil),
		i.WebAuthn.String(),
		i.RememberMeTTL,
		i.TermsOfServiceURL,
		i.PrivacyPolicyURL,
		i.PasswordForgottenURL,
	)
}

// GetRememberMeTTL returns the global "remember me" session TTL for IDP logins.
func (i *IDPSection) GetRememberMeTTL() time.Duration {
	if i == nil {
		return 0
	}

	return i.RememberMeTTL
}

// GetMFAPolicyLevels returns the effective global MFA assurance level policy.
func (i *IDPSection) GetMFAPolicyLevels() map[string]int {
	if i == nil {
		return DefaultMFAPolicyLevels()
	}

	return i.MFAPolicy.GetLevels(nil)
}

// warnUnsupported returns a list of warnings for unsupported Identity Provider configuration parameters.
func (i *IDPSection) warnUnsupported() []string {
	if i == nil {
		return nil
	}

	var warnings []string

	warnings = append(warnings, i.OIDC.warnUnsupported()...)
	warnings = append(warnings, i.SAML2.warnUnsupported()...)

	return warnings
}

// MFAPolicy maps MFA methods to assurance levels.
type MFAPolicy struct {
	Levels map[string]int `mapstructure:"levels"`
}

// GetLevels merges this policy over parentLevels or the built-in defaults.
func (p *MFAPolicy) GetLevels(parentLevels map[string]int) map[string]int {
	levels := make(map[string]int, len(parentLevels)+len(DefaultMFAPolicyLevels()))
	if len(parentLevels) == 0 {
		parentLevels = DefaultMFAPolicyLevels()
	}

	for method, level := range parentLevels {
		levels[method] = level
	}

	if p == nil {
		return levels
	}

	for method, level := range p.Levels {
		levels[method] = level
	}

	return levels
}

// WebAuthn represents the configuration for WebAuthn.
type WebAuthn struct {
	RPDisplayName           string   `mapstructure:"rp_display_name"`
	RPID                    string   `mapstructure:"rp_id"`
	RPOrigins               []string `mapstructure:"rp_origins"`
	RelatedOrigins          []string `mapstructure:"related_origins"`
	AuthenticatorAttachment string   `mapstructure:"authenticator_attachment" validate:"omitempty,oneof=platform cross-platform"`
	ResidentKey             string   `mapstructure:"resident_key" validate:"omitempty,oneof=discouraged preferred required"`
	UserVerification        string   `mapstructure:"user_verification" validate:"omitempty,oneof=discouraged preferred required"`
	// PasswordlessLogin is the default for OIDC clients and SAML service providers that do not set their own
	// passwordless_login, and the setting of the self-service portal: sign in with a security key and its user
	// verification instead of the password.
	PasswordlessLogin *bool `mapstructure:"passwordless_login"`
}

// GetPasswordlessLogin reports the effective passwordless-login default. Passwordless login is opt-in.
func (w *WebAuthn) GetPasswordlessLogin() bool {
	return w != nil && w.PasswordlessLogin != nil && *w.PasswordlessLogin
}

func (w *WebAuthn) String() string {
	if w == nil {
		return "WebAuthn: <nil>"
	}

	return fmt.Sprintf("WebAuthn: {RPDisplayName:%s RPID:%s RPOrigins:%v RelatedOrigins:%v AuthenticatorAttachment:%s ResidentKey:%s UserVerification:%s PasswordlessLogin:%t}",
		w.RPDisplayName, w.RPID, w.RPOrigins, w.RelatedOrigins, w.AuthenticatorAttachment, w.ResidentKey, w.UserVerification,
		w.GetPasswordlessLogin())
}

// WebAuthnRPID returns the relying-party ID that the WebAuthn of this identity section uses: the configured rp_id,
// or the host of the OIDC issuer while rp_id is unset or only the built-in localhost fallback. The issuer applies
// even while OIDC is disabled, matching the relying party built at startup.
func (i *IDPSection) WebAuthnRPID() string {
	if i == nil {
		return ""
	}

	rpID := i.WebAuthn.RPID
	if rpID != "" && rpID != defaultWebAuthnRPID {
		return rpID
	}

	if i.OIDC.Issuer == "" {
		return rpID
	}

	if parsed, err := url.Parse(i.OIDC.Issuer); err == nil {
		return parsed.Hostname()
	}

	return rpID
}

// AcceptedOrigins returns the origins the relying party accepts: rp_origins followed by the related origins that
// are not already listed. Related origins lie outside the relying-party domain and are announced to browsers through
// the WebAuthn Related Origin Requests document.
func (w *WebAuthn) AcceptedOrigins() []string {
	if w == nil {
		return nil
	}

	origins := slices.Clone(w.RPOrigins)

	for _, origin := range w.RelatedOrigins {
		if !slices.Contains(origins, origin) {
			origins = append(origins, origin)
		}
	}

	return origins
}

// GetAuthenticatorAttachment returns the configured authenticator attachment preference.
// Valid values are "platform" and "cross-platform". An empty string means no preference.
func (w *WebAuthn) GetAuthenticatorAttachment() string {
	if w == nil {
		return ""
	}

	return strings.ToLower(w.AuthenticatorAttachment)
}

// GetResidentKey returns the configured resident key requirement.
// Valid values are "discouraged", "preferred", and "required". Defaults to "discouraged".
func (w *WebAuthn) GetResidentKey() string {
	if w == nil {
		return defaultWebAuthnResidentKey
	}

	value := strings.ToLower(w.ResidentKey)

	switch value {
	case defaultWebAuthnResidentKey, defaultWebAuthnUserVerification, webAuthnRequirementRequired:
		return value
	default:
		return defaultWebAuthnResidentKey
	}
}

// GetUserVerification returns the configured user verification requirement.
// Valid values are "discouraged", "preferred", and "required". Defaults to "preferred".
func (w *WebAuthn) GetUserVerification() string {
	if w == nil {
		return defaultWebAuthnUserVerification
	}

	value := strings.ToLower(w.UserVerification)

	switch value {
	case defaultWebAuthnResidentKey, defaultWebAuthnUserVerification, webAuthnRequirementRequired:
		return value
	default:
		return defaultWebAuthnUserVerification
	}
}

// OIDCConfig represents the configuration for OpenID Connect.
type OIDCConfig struct {
	Enabled                            bool                                `mapstructure:"enabled"`
	Issuer                             string                              `mapstructure:"issuer" validate:"required_if=Enabled true"`
	SigningKeys                        []OIDCKey                           `mapstructure:"signing_keys"`
	AutoKeyRotation                    bool                                `mapstructure:"auto_key_rotation"`
	KeyRotationInterval                time.Duration                       `mapstructure:"key_rotation_interval"`
	KeyMaxAge                          time.Duration                       `mapstructure:"key_max_age"`
	Clients                            []OIDCClient                        `mapstructure:"clients"`
	CustomScopes                       []Oauth2CustomScope                 `mapstructure:"custom_scopes" validate:"omitempty,dive"`
	ScopesSupported                    []string                            `mapstructure:"scopes_supported"`
	ResponseTypesSupported             []string                            `mapstructure:"response_types_supported"`
	SubjectTypesSupported              []string                            `mapstructure:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported   []string                            `mapstructure:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported  []string                            `mapstructure:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported      []string                            `mapstructure:"code_challenge_methods_supported"`
	ClaimsSupported                    []string                            `mapstructure:"claims_supported"`
	FrontChannelLogoutSupported        *bool                               `mapstructure:"front_channel_logout_supported"`
	FrontChannelLogoutSessionSupported *bool                               `mapstructure:"front_channel_logout_session_supported"`
	BackChannelLogoutSupported         *bool                               `mapstructure:"back_channel_logout_supported"`
	BackChannelLogoutSessionSupported  *bool                               `mapstructure:"back_channel_logout_session_supported"`
	AccessTokenType                    string                              `mapstructure:"access_token_type"`
	DefaultAccessTokenLifetime         time.Duration                       `mapstructure:"default_access_token_lifetime"`
	DefaultRefreshTokenLifetime        time.Duration                       `mapstructure:"default_refresh_token_lifetime"`
	RevokeRefreshToken                 *bool                               `mapstructure:"revoke_refresh_token"`
	ConsentTTL                         time.Duration                       `mapstructure:"consent_ttl"`
	ConsentMode                        string                              `mapstructure:"consent_mode" validate:"omitempty,oneof=all_or_nothing granular_optional"`
	TokenEndpointAllowGET              bool                                `mapstructure:"token_endpoint_allow_get"`
	DeviceCodeExpiry                   time.Duration                       `mapstructure:"device_code_expiry"`
	DeviceCodePollingInterval          int                                 `mapstructure:"device_code_polling_interval"`
	DeviceCodeUserCodeLength           int                                 `mapstructure:"device_code_user_code_length"`
	DynamicClientRegistration          OIDCDynamicClientRegistrationConfig `mapstructure:"dynamic_client_registration"`
	// ManagedClients switches managed clients on and bounds what the management API may create.
	ManagedClients OIDCManagedClientsConfig `mapstructure:"managed_clients"`
	// HostedResources lists the protected resources Nauthilus serves itself, such as the MCP support endpoint.
	HostedResources []OIDCHostedResource `mapstructure:"hosted_resources"`
}

// OIDCKey represents a single OIDC signing key.
type OIDCKey struct {
	ID        string       `mapstructure:"id"`
	Key       secret.Value `mapstructure:"key"`
	KeyFile   string       `mapstructure:"key_file"`
	Algorithm string       `mapstructure:"algorithm"`
	Active    bool         `mapstructure:"active"`
}

func (o OIDCKey) String() string {
	return fmt.Sprintf("OIDCKey{ID:%s Key:<hidden> KeyFile:%s Algorithm:%s Active:%t}", o.ID, o.KeyFile, o.GetAlgorithm(), o.Active)
}

// GetAlgorithm returns the algorithm for this key, defaulting to RS256.
func (o OIDCKey) GetAlgorithm() string {
	if o.Algorithm != "" {
		return strings.ToUpper(o.Algorithm)
	}

	return oidcSigningAlgRS256
}

func (o *OIDCConfig) String() string {
	if o == nil {
		return "OIDCConfig: <nil>"
	}

	return fmt.Sprintf("OIDCConfig: {Enabled:%t Issuer:%s Clients:%+v ScopesSupported:%v ResponseTypesSupported:%v SubjectTypesSupported:%v IDTokenSigningAlgValuesSupported:%v TokenEndpointAuthMethodsSupported:%v ClaimsSupported:%v FrontChannelLogoutSupported:%v FrontChannelLogoutSessionSupported:%v BackChannelLogoutSupported:%v BackChannelLogoutSessionSupported:%v DefaultAccessTokenLifetime:%s DefaultRefreshTokenLifetime:%s SigningKeys:%v AutoKeyRotation:%t KeyRotationInterval:%s KeyMaxAge:%s TokenEndpointAllowGET:%t DynamicClientRegistration:%s}",
		o.Enabled, o.Issuer, o.Clients, o.ScopesSupported, o.ResponseTypesSupported, o.SubjectTypesSupported, o.IDTokenSigningAlgValuesSupported, o.TokenEndpointAuthMethodsSupported, o.ClaimsSupported, o.FrontChannelLogoutSupported, o.FrontChannelLogoutSessionSupported, o.BackChannelLogoutSupported, o.BackChannelLogoutSessionSupported, o.DefaultAccessTokenLifetime, o.DefaultRefreshTokenLifetime, o.SigningKeys, o.AutoKeyRotation, o.KeyRotationInterval, o.KeyMaxAge, o.TokenEndpointAllowGET, o.DynamicClientRegistration.String())
}

// GetScopesSupported returns the supported scopes.
func (o *OIDCConfig) GetScopesSupported() []string {
	if len(o.ScopesSupported) > 0 {
		return o.ScopesSupported
	}

	return []string{
		definitions.ScopeOpenID,
		definitions.ScopeProfile,
		definitions.ScopeEmail,
		definitions.ScopeGroups,
		definitions.ScopeOfflineAccess,
	}
}

// GetResponseTypesSupported returns the supported response types.
func (o *OIDCConfig) GetResponseTypesSupported() []string {
	if len(o.ResponseTypesSupported) > 0 {
		return o.ResponseTypesSupported
	}

	return []string{oidcResponseTypeCode}
}

// GetGrantTypesSupported returns the grant types supported by the token endpoint.
func (o *OIDCConfig) GetGrantTypesSupported() []string {
	return oidcGrantTypesSupported()
}

// oidcGrantTypesSupported returns every grant type the token endpoint serves.
func oidcGrantTypesSupported() []string {
	return []string{
		definitions.OIDCFlowAuthorizationCode,
		definitions.OIDCFlowRefreshToken,
		definitions.OIDCFlowClientCredentials,
		definitions.OIDCGrantTypeDeviceCode,
	}
}

// GetSubjectTypesSupported returns the supported subject types.
func (o *OIDCConfig) GetSubjectTypesSupported() []string {
	if len(o.SubjectTypesSupported) > 0 {
		return o.SubjectTypesSupported
	}

	return []string{oidcSubjectTypePublic}
}

// GetIDTokenSigningAlgValuesSupported returns the supported ID token signing algorithms.
func (o *OIDCConfig) GetIDTokenSigningAlgValuesSupported() []string {
	if len(o.IDTokenSigningAlgValuesSupported) > 0 {
		return o.IDTokenSigningAlgValuesSupported
	}

	return []string{oidcSigningAlgRS256, oidcSigningAlgEdDSA}
}

// GetTokenEndpointAuthMethodsSupported returns the supported token endpoint auth methods.
func (o *OIDCConfig) GetTokenEndpointAuthMethodsSupported() []string {
	if len(o.TokenEndpointAuthMethodsSupported) > 0 {
		return o.TokenEndpointAuthMethodsSupported
	}

	return []string{AuthorityClientSecretPostAuth, AuthorityClientSecretBasicAuth, AuthorityPrivateKeyJWTAuth, oidcAuthMethodNone}
}

// GetTokenEndpointAuthSigningAlgValuesSupported returns the signing algorithms
// supported for private_key_jwt client authentication at the token endpoint.
// The metadata value is only relevant when private_key_jwt is advertised.
func (o *OIDCConfig) GetTokenEndpointAuthSigningAlgValuesSupported() []string {
	if slices.Contains(o.GetTokenEndpointAuthMethodsSupported(), AuthorityPrivateKeyJWTAuth) {
		return []string{oidcSigningAlgRS256, oidcSigningAlgEdDSA}
	}

	return nil
}

// GetIntrospectionEndpointAuthMethodsSupported returns the client
// authentication methods accepted by the introspection endpoint.
func (o *OIDCConfig) GetIntrospectionEndpointAuthMethodsSupported() []string {
	return []string{AuthorityClientSecretPostAuth, AuthorityClientSecretBasicAuth, AuthorityPrivateKeyJWTAuth}
}

// GetIntrospectionEndpointAuthSigningAlgValuesSupported returns the signing
// algorithms supported for private_key_jwt client authentication at the
// introspection endpoint.
func (o *OIDCConfig) GetIntrospectionEndpointAuthSigningAlgValuesSupported() []string {
	if slices.Contains(o.GetIntrospectionEndpointAuthMethodsSupported(), AuthorityPrivateKeyJWTAuth) {
		return []string{oidcSigningAlgRS256, oidcSigningAlgEdDSA}
	}

	return nil
}

// GetCodeChallengeMethodsSupported returns the supported PKCE code challenge methods.
// Only S256 is supported; plain is rejected as it provides no additional security.
func (o *OIDCConfig) GetCodeChallengeMethodsSupported() []string {
	return []string{oidcPKCEChallengeS256}
}

// GetClaimsSupported returns the supported claims.
func (o *OIDCConfig) GetClaimsSupported() []string {
	if len(o.ClaimsSupported) > 0 {
		return o.ClaimsSupported
	}

	return []string{oidcClaimSubject, definitions.ClaimName, definitions.ClaimPreferredUserName, definitions.ClaimEmail}
}

// GetFrontChannelLogoutSupported returns true if front-channel logout is supported.
func (o *OIDCConfig) GetFrontChannelLogoutSupported() bool {
	if o.FrontChannelLogoutSupported != nil {
		return *o.FrontChannelLogoutSupported
	}

	return true
}

// GetFrontChannelLogoutSessionSupported returns true if front-channel logout session is supported.
func (o *OIDCConfig) GetFrontChannelLogoutSessionSupported() bool {
	if o.FrontChannelLogoutSessionSupported != nil {
		return *o.FrontChannelLogoutSessionSupported
	}

	return false
}

// GetBackChannelLogoutSupported returns true if back-channel logout is supported.
func (o *OIDCConfig) GetBackChannelLogoutSupported() bool {
	if o.BackChannelLogoutSupported != nil {
		return *o.BackChannelLogoutSupported
	}

	return true
}

// GetBackChannelLogoutSessionSupported returns true if back-channel logout session is supported.
func (o *OIDCConfig) GetBackChannelLogoutSessionSupported() bool {
	if o.BackChannelLogoutSessionSupported != nil {
		return *o.BackChannelLogoutSessionSupported
	}

	return false
}

// GetDefaultAccessTokenLifetime returns the default access token lifetime.
func (o *OIDCConfig) GetDefaultAccessTokenLifetime() time.Duration {
	if o.DefaultAccessTokenLifetime > 0 {
		return o.DefaultAccessTokenLifetime
	}

	return 1 * time.Hour
}

// GetDefaultRefreshTokenLifetime returns the default refresh token lifetime.
func (o *OIDCConfig) GetDefaultRefreshTokenLifetime() time.Duration {
	if o.DefaultRefreshTokenLifetime > 0 {
		return o.DefaultRefreshTokenLifetime
	}

	return 30 * 24 * time.Hour
}

// GetRevokeRefreshToken reports whether refresh token rotation is enabled.
// The secure default is enabled, which means refresh tokens are one-time use.
func (o *OIDCConfig) GetRevokeRefreshToken() bool {
	if o != nil && o.RevokeRefreshToken != nil {
		return *o.RevokeRefreshToken
	}

	return true
}

// GetConsentTTL returns the default consent validity duration for OIDC clients.
func (o *OIDCConfig) GetConsentTTL() time.Duration {
	if o != nil && o.ConsentTTL > 0 {
		return o.ConsentTTL
	}

	return definitions.OIDCConsentDefaultTTL
}

const (
	// OIDCConsentModeAllOrNothing keeps the traditional behavior:
	// user grants or denies the full requested scope set.
	OIDCConsentModeAllOrNothing = "all_or_nothing"
	// OIDCConsentModeGranularOptional allows opting out of optional scopes while required scopes remain mandatory.
	OIDCConsentModeGranularOptional = "granular_optional"

	oidcClaimSubject      = "sub"
	oidcResponseTypeCode  = "code"
	oidcSubjectTypePublic = "public"
	oidcSigningAlgRS256   = "RS256"
	oidcSigningAlgEdDSA   = "EdDSA"
	oidcAuthMethodNone    = "none"
	oidcPKCEChallengeS256 = "S256"
)

// GetConsentMode returns the configured global consent mode.
func (o *OIDCConfig) GetConsentMode() string {
	if o != nil {
		mode := strings.ToLower(strings.TrimSpace(o.ConsentMode))
		if mode == OIDCConsentModeGranularOptional {
			return OIDCConsentModeGranularOptional
		}
	}

	return OIDCConsentModeAllOrNothing
}

// GetAccessTokenType returns the configured access token type (jwt or opaque).
func (o *OIDCConfig) GetAccessTokenType() string {
	if o.AccessTokenType == "" {
		return defaultOIDCAccessTokenType
	}

	return strings.ToLower(o.AccessTokenType)
}

// GetAutoKeyRotation returns true if auto key rotation is enabled.
func (o *OIDCConfig) GetAutoKeyRotation() bool {
	return o.AutoKeyRotation
}

// GetDeviceCodeExpiry returns the device code expiry duration.
// Defaults to OIDCDeviceCodeDefaultExpiry if not configured.
func (o *OIDCConfig) GetDeviceCodeExpiry() time.Duration {
	if o.DeviceCodeExpiry > 0 {
		return o.DeviceCodeExpiry
	}

	return definitions.OIDCDeviceCodeDefaultExpiry
}

// GetDeviceCodePollingInterval returns the polling interval in seconds.
// Defaults to OIDCDeviceCodeDefaultInterval if not configured.
func (o *OIDCConfig) GetDeviceCodePollingInterval() int {
	if o.DeviceCodePollingInterval > 0 {
		return o.DeviceCodePollingInterval
	}

	return definitions.OIDCDeviceCodeDefaultInterval
}

// GetDeviceCodeUserCodeLength returns the user code length.
// Defaults to OIDCDeviceCodeDefaultUserCodeLength if not configured.
func (o *OIDCConfig) GetDeviceCodeUserCodeLength() int {
	if o.DeviceCodeUserCodeLength > 0 {
		return o.DeviceCodeUserCodeLength
	}

	return definitions.OIDCDeviceCodeDefaultUserCodeLength
}

// IsTokenEndpointGETAllowed reports whether GET requests are accepted on /oidc/token.
// Defaults to false (POST only) for stricter handling of secrets and grant data.
func (o *OIDCConfig) IsTokenEndpointGETAllowed() bool {
	if o == nil {
		return false
	}

	return o.TokenEndpointAllowGET
}

// GetKeyRotationInterval returns the interval for auto key rotation.
func (o *OIDCConfig) GetKeyRotationInterval() time.Duration {
	if o.KeyRotationInterval > 0 {
		return o.KeyRotationInterval
	}

	return 24 * time.Hour
}

// GetKeyMaxAge returns the maximum age for OIDC keys.
func (o *OIDCConfig) GetKeyMaxAge() time.Duration {
	if o.KeyMaxAge > 0 {
		return o.KeyMaxAge
	}

	return 7 * 24 * time.Hour
}

// GetSigningKeyID returns the signing key ID.
func (o *OIDCConfig) GetSigningKeyID() string {
	for _, k := range o.SigningKeys {
		if k.Active {
			return k.ID
		}
	}

	return RemoteBackendDefaultName
}

// warnUnsupported returns a list of warnings for unsupported OIDC configuration parameters.
func (o *OIDCConfig) warnUnsupported() []string {
	if !o.Enabled {
		return nil
	}

	var warnings []string

	warnings = append(warnings, unsupportedOIDCResponseTypeWarnings(o.ResponseTypesSupported)...)
	warnings = append(warnings, unsupportedOIDCSubjectTypeWarnings(o.SubjectTypesSupported)...)
	warnings = append(warnings, unsupportedOIDCSigningAlgWarnings(o.IDTokenSigningAlgValuesSupported)...)
	warnings = append(warnings, unsupportedOIDCCodeChallengeWarnings(o.CodeChallengeMethodsSupported)...)
	warnings = append(warnings, unsupportedOIDCLogoutSessionWarnings(o)...)

	return warnings
}

// unsupportedOIDCResponseTypeWarnings returns warnings for unsupported response types.
func unsupportedOIDCResponseTypeWarnings(values []string) []string {
	var warnings []string

	for _, value := range values {
		if value != oidcResponseTypeCode {
			warnings = append(warnings, fmt.Sprintf("oidc.response_types_supported: '%s' is currently not supported (only '%s' is supported)", value, oidcResponseTypeCode))
		}
	}

	return warnings
}

// unsupportedOIDCSubjectTypeWarnings returns warnings for unsupported subject types.
func unsupportedOIDCSubjectTypeWarnings(values []string) []string {
	var warnings []string

	for _, value := range values {
		if value != oidcSubjectTypePublic {
			warnings = append(warnings, fmt.Sprintf("oidc.subject_types_supported: '%s' is currently not supported (only '%s' is supported)", value, oidcSubjectTypePublic))
		}
	}

	return warnings
}

// unsupportedOIDCSigningAlgWarnings returns warnings for unsupported ID token algorithms.
func unsupportedOIDCSigningAlgWarnings(values []string) []string {
	var warnings []string

	for _, value := range values {
		if value != oidcSigningAlgRS256 && value != oidcSigningAlgEdDSA {
			warnings = append(warnings, fmt.Sprintf("oidc.id_token_signing_alg_values_supported: '%s' is currently not supported (only '%s' and '%s' are supported)", value, oidcSigningAlgRS256, oidcSigningAlgEdDSA))
		}
	}

	return warnings
}

// unsupportedOIDCCodeChallengeWarnings returns warnings for unsupported PKCE methods.
func unsupportedOIDCCodeChallengeWarnings(values []string) []string {
	var warnings []string

	for _, value := range values {
		method := strings.TrimSpace(value)
		if !strings.EqualFold(method, "S256") {
			warnings = append(warnings, fmt.Sprintf("oidc.code_challenge_methods_supported: '%s' is not supported (only 'S256' is allowed)", method))
		}
	}

	return warnings
}

// unsupportedOIDCLogoutSessionWarnings returns warnings for unsupported logout session flags.
func unsupportedOIDCLogoutSessionWarnings(config *OIDCConfig) []string {
	var warnings []string

	if config.FrontChannelLogoutSessionSupported != nil && *config.FrontChannelLogoutSessionSupported {
		warnings = append(warnings, "oidc.front_channel_logout_session_supported: setting to 'true' is currently not supported (no effect)")
	}

	if config.BackChannelLogoutSessionSupported != nil && *config.BackChannelLogoutSessionSupported {
		warnings = append(warnings, "oidc.back_channel_logout_session_supported: setting to 'true' is currently not supported (no effect)")
	}

	return warnings
}

// OIDCClient represents an OIDC client configuration.
type OIDCClient struct {
	Name         string       `mapstructure:"name"`
	ClientID     string       `mapstructure:"client_id" validate:"required"`
	ClientSecret secret.Value `mapstructure:"client_secret"`
	// ClientSecretDigest carries the secret as a digest instead of ClientSecret; a client has one form or none.
	ClientSecretDigest       OIDCClientSecretDigest `mapstructure:"client_secret_digest"`
	RedirectURIs             []string               `mapstructure:"redirect_uris"`
	Scopes                   []string               `mapstructure:"scopes"`
	ImpliedScopes            []string               `mapstructure:"implied_scopes"`
	CustomScopes             []Oauth2CustomScope    `mapstructure:"custom_scopes" validate:"omitempty,dive"`
	GrantTypes               []string               `mapstructure:"grant_types"`
	RequireMFA               []string               `mapstructure:"require_mfa" validate:"omitempty,dive,oneof=totp webauthn recovery_codes"`
	SupportedMFA             []string               `mapstructure:"supported_mfa" validate:"omitempty,dive,oneof=totp webauthn recovery_codes passwordless"`
	RequiredMFALevel         int                    `mapstructure:"required_mfa_level"`
	MFAPolicy                MFAPolicy              `mapstructure:"mfa_policy"`
	PostLogoutRedirectURIs   []string               `mapstructure:"post_logout_redirect_uris"`
	BackChannelLogoutURI     string                 `mapstructure:"backchannel_logout_uri"`
	FrontChannelLogoutURI    string                 `mapstructure:"frontchannel_logout_uri"`
	LogoutRedirectURI        string                 `mapstructure:"logout_redirect_uri"`
	AccessTokenType          string                 `mapstructure:"access_token_type"`
	TokenEndpointAuthMethod  string                 `mapstructure:"token_endpoint_auth_method"`
	ClientPublicKey          string                 `mapstructure:"client_public_key"`
	ClientPublicKeyFile      string                 `mapstructure:"client_public_key_file"`
	ClientPublicKeyAlgorithm string                 `mapstructure:"client_public_key_algorithm"`
	IDTokenClaims            IDTokenClaims          `mapstructure:"id_token_claims"`
	AccessTokenClaims        AccessTokenClaims      `mapstructure:"access_token_claims"`
	// Deprecated: use identity.session.remember_me_ttl instead.
	RememberMeTTL                       time.Duration `mapstructure:"remember_me_ttl"`
	AccessTokenLifetime                 time.Duration `mapstructure:"access_token_lifetime"`
	RefreshTokenLifetime                time.Duration `mapstructure:"refresh_token_lifetime"`
	ConsentTTL                          time.Duration `mapstructure:"consent_ttl"`
	ConsentMode                         string        `mapstructure:"consent_mode" validate:"omitempty,oneof=all_or_nothing granular_optional"`
	RequiredScopes                      []string      `mapstructure:"required_scopes"`
	OptionalScopes                      []string      `mapstructure:"optional_scopes" validate:"omitempty,dive,ne=openid"`
	SkipConsent                         bool          `mapstructure:"skip_consent"`
	DelayedResponse                     bool          `mapstructure:"delayed_response"`
	RequirePKCE                         bool          `mapstructure:"require_pkce"`
	AllowBackchannelIntrospection       bool          `mapstructure:"allow_backchannel_introspection"`
	AllowRefreshTokenCombinedClientAuth bool          `mapstructure:"allow_refresh_token_combined_client_auth"`
	RevokeRefreshToken                  *bool         `mapstructure:"revoke_refresh_token"`
	PasswordlessLogin                   *bool         `mapstructure:"passwordless_login"`
	FrontChannelLogoutSessionRequired   bool          `mapstructure:"frontchannel_logout_session_required"`
	// TokenIntrospection lets a confidential resource server introspect user tokens issued to other clients.
	TokenIntrospection OIDCTokenIntrospection `mapstructure:"token_introspection"`
	// DynamicProfile names the registration profile of a materialized dynamic client.
	DynamicProfile string `mapstructure:"-" validate:"-"`
	// Information holds the pages a dynamic client names about itself. Nobody has verified them.
	Information OIDCClientInformation `mapstructure:"-" validate:"-"`
	// Source names the owner of the client. The configuration file cannot set it; a client loaded from the file
	// carries the zero value, which GetSource reports as the file.
	Source OIDCClientSource `mapstructure:"-" validate:"-"`
	// ManagedSince is when a managed client was created. Nothing issued before it belongs to the client; see
	// OwnsStateFrom.
	ManagedSince time.Time `mapstructure:"-" validate:"-"`
}

// OIDCClientSource names the owner of an OIDC client: the one place that may create, change, and remove it.
type OIDCClientSource string

const (
	// OIDCClientSourceFile owns the clients of the configuration file.
	OIDCClientSourceFile OIDCClientSource = "file"

	// OIDCClientSourceManaged owns the clients kept as managed resources.
	OIDCClientSourceManaged OIDCClientSource = "managed"

	// OIDCClientSourceDCR owns the clients created through dynamic client registration.
	OIDCClientSourceDCR OIDCClientSource = "dcr"
)

// GetSource returns the owner of the client. A client without an explicit owner belongs to the file, and so
// does no client at all; a check that grants a privilege must therefore ask IsFileOwned, which refuses nil.
func (c *OIDCClient) GetSource() OIDCClientSource {
	if c == nil || c.Source == "" {
		return OIDCClientSourceFile
	}

	return c.Source
}

// IsManaged reports whether the client is kept as a managed resource.
func (c *OIDCClient) IsManaged() bool {
	return c != nil && c.Source == OIDCClientSourceManaged
}

// OwnsStateFrom reports whether a token, a consent or other state issued at the given time belongs to this
// client. A managed client can be deleted and another one created under its identifier; what was issued for
// the first must not serve the second, so state older than a managed client is not its own. The comparison
// leaves room for the clocks of two instances to differ. State without an issue time belongs to no managed
// client. For every other owner the answer is yes: their identifiers are not handed out again at run time.
func (c *OIDCClient) OwnsStateFrom(issuedAt time.Time) bool {
	if !c.IsManaged() {
		return c != nil
	}

	return !issuedAt.IsZero() && !issuedAt.Before(c.ManagedSince.Add(-definitions.ManagedClientClockTolerance))
}

// IsFileOwned reports whether the configuration file owns the client.
func (c *OIDCClient) IsFileOwned() bool {
	return c != nil && c.GetSource() == OIDCClientSourceFile
}

// IsOperatorOwned reports whether an operator set the client up, in the configuration file or through the
// management API. Privileges such as introspection authority and admission to a hosted resource depend on it: a
// dynamically registered client describes itself and never holds them.
func (c *OIDCClient) IsOperatorOwned() bool {
	return c.IsFileOwned() || c.IsManaged()
}

// OIDCClientInformation holds the web addresses with which a program describes itself at its registration.
type OIDCClientInformation struct {
	Homepage string `mapstructure:"-"`
	Terms    string `mapstructure:"-"`
	Privacy  string `mapstructure:"-"`
}

// IsOpenClient reports a client that registered itself under the open profile.
func (c *OIDCClient) IsOpenClient() bool {
	return c.IsDynamic() && c.DynamicProfile == OIDCDCRProfileOpenClientV1
}

// IsDynamic reports whether the client was created through dynamic client registration and so follows the
// registration profile instead of its own configuration.
func (c *OIDCClient) IsDynamic() bool {
	return c != nil && c.Source == OIDCClientSourceDCR
}

// GetEffectiveCustomScopes returns the merged custom scopes for a client.
// Client-level scopes fully replace global scopes when names collide.
func (o *OIDCConfig) GetEffectiveCustomScopes(client *OIDCClient) []Oauth2CustomScope {
	if o == nil {
		if client == nil {
			return nil
		}

		return mergeCustomScopes(nil, client.CustomScopes)
	}

	return mergeCustomScopes(o.CustomScopes, client.GetCustomScopes())
}

func mergeCustomScopes(baseScopes []Oauth2CustomScope, clientScopes []Oauth2CustomScope) []Oauth2CustomScope {
	if len(baseScopes) == 0 && len(clientScopes) == 0 {
		return nil
	}

	result := make([]Oauth2CustomScope, 0, len(baseScopes)+len(clientScopes))
	indexByName := make(map[string]int, len(baseScopes)+len(clientScopes))

	for _, scope := range baseScopes {
		name := strings.TrimSpace(scope.Name)
		if name != "" {
			indexByName[name] = len(result)
		}

		result = append(result, scope)
	}

	for _, scope := range clientScopes {
		name := strings.TrimSpace(scope.Name)
		if name == "" {
			result = append(result, scope)

			continue
		}

		if idx, exists := indexByName[name]; exists {
			result[idx] = scope

			continue
		}

		indexByName[name] = len(result)
		result = append(result, scope)
	}

	return result
}

// IsPublicClient reports whether the client holds no client secret or uses the "none" token endpoint auth
// method. It counts a client that signs in with its key alone as well: such a client and a public one MUST use
// PKCE for the authorization code flow (RFC 9700). Whether a grant that asks for a confidential client may be
// used is HasConfidentialClientAuth, not this method.
func (c *OIDCClient) IsPublicClient() bool {
	if c == nil {
		return false
	}

	return !c.HasClientSecret() || c.TokenEndpointAuthMethod == oidcAuthMethodNone
}

// RequiresPKCE reports whether authorization-code requests must use PKCE.
func (c *OIDCClient) RequiresPKCE() bool {
	if c == nil {
		return false
	}

	return c.RequirePKCE || c.IsPublicClient()
}

// AllowsBackchannelIntrospection reports explicit resource inspection authority for a static confidential client.
func (c *OIDCClient) AllowsBackchannelIntrospection() bool {
	if c == nil || !c.AllowBackchannelIntrospection {
		return false
	}

	return c.hasConfidentialOperatorAuth()
}

// hasConfidentialOperatorAuth reports whether a client an operator set up authenticates with a secret or a
// registered key. It backs introspection authority, so a dynamically registered client never has it.
func (c *OIDCClient) hasConfidentialOperatorAuth() bool {
	return c.IsOperatorOwned() && c.HasConfidentialClientAuth()
}

// HasConfidentialClientAuth reports whether the client authenticates in a way only it can: with its secret over a
// secret method, or with a registered key over private_key_jwt (RFC 7523). It is the test for a confidential
// client where the grant asks for one, such as client_credentials, and does not look at who wrote the client.
func (c *OIDCClient) HasConfidentialClientAuth() bool {
	if c == nil {
		return false
	}

	switch c.TokenEndpointAuthMethod {
	case AuthorityPrivateKeyJWTAuth:
		return c.ClientPublicKey != "" || c.ClientPublicKeyFile != ""
	case "", AuthorityClientSecretBasicAuth, AuthorityClientSecretPostAuth:
		return c.HasClientSecret()
	default:
		return false
	}
}

// AllowsRefreshTokenCombinedClientAuth reports whether this client is allowed
// to use a compatibility mode for refresh token requests that carry
// credentials in both HTTP Basic auth and the request body.
func (c *OIDCClient) AllowsRefreshTokenCombinedClientAuth() bool {
	if c == nil {
		return false
	}

	return c.AllowRefreshTokenCombinedClientAuth
}

// GetPasswordlessLogin resolves the client-specific passwordless-login setting or falls back to the provided
// default. A missing client never allows passwordless login.
func (c *OIDCClient) GetPasswordlessLogin(defaultValue bool) bool {
	if c == nil {
		return false
	}

	return resolveOptionalBool(c.PasswordlessLogin, defaultValue)
}

// GetRevokeRefreshToken resolves the client-specific refresh token rotation
// setting or falls back to the provided global default.
func (c *OIDCClient) GetRevokeRefreshToken(defaultValue bool) bool {
	if c == nil {
		return defaultValue
	}

	return resolveOptionalBool(c.RevokeRefreshToken, defaultValue)
}

func (c *OIDCClient) String() string {
	if c == nil {
		return configStringNil
	}

	return fmt.Sprintf("OIDCClient{Name:%s ClientID:%s ClientSecret:<hidden> RedirectURIs:%v GrantTypes:%v TokenEndpointAuthMethod:%s}", c.Name, c.ClientID, c.RedirectURIs, c.GrantTypes, c.TokenEndpointAuthMethod)
}

// GetRequireMFA returns the list of MFA methods required for this client.
// An empty list means no MFA registration is enforced.
func (c *OIDCClient) GetRequireMFA() []string {
	if c == nil {
		return nil
	}

	return c.RequireMFA
}

// GetSupportedMFA returns the list of MFA methods supported for this client.
// An empty list means all available methods are supported.
func (c *OIDCClient) GetSupportedMFA() []string {
	if c == nil {
		return nil
	}

	return c.SupportedMFA
}

// GetRequiredMFALevel returns the browser SSO assurance level required by this client.
func (c *OIDCClient) GetRequiredMFALevel() int {
	if c == nil {
		return 0
	}

	return c.RequiredMFALevel
}

// GetMFAPolicyLevels returns the effective MFA assurance policy for this client.
func (c *OIDCClient) GetMFAPolicyLevels(parentLevels map[string]int) map[string]int {
	if c == nil {
		return (&MFAPolicy{}).GetLevels(parentLevels)
	}

	return c.MFAPolicy.GetLevels(parentLevels)
}

// GetAllowedScopes returns the allowed scopes for this client. If no scopes are configured, a default set of scopes is returned.
func (c *OIDCClient) GetAllowedScopes() []string {
	if c == nil {
		return nil
	}

	if len(c.Scopes) == 0 {
		return []string{
			definitions.ScopeOpenID,
			definitions.ScopeProfile,
			definitions.ScopeEmail,
			definitions.ScopeGroups,
			definitions.ScopeOfflineAccess,
		}
	}

	return c.Scopes
}

// GetImpliedScopes returns the configured implied scopes for this client.
func (c *OIDCClient) GetImpliedScopes() []string {
	if c == nil || len(c.ImpliedScopes) == 0 {
		return nil
	}

	return c.ImpliedScopes
}

// GetCustomScopes returns the client-level custom scopes.
func (c *OIDCClient) GetCustomScopes() []Oauth2CustomScope {
	if c == nil || len(c.CustomScopes) == 0 {
		return nil
	}

	return c.CustomScopes
}

// IsDelayedResponse returns true if delayed response is enabled for this client.
func (c *OIDCClient) IsDelayedResponse() bool {
	if c == nil {
		return false
	}

	return c.DelayedResponse
}

// GetConsentTTL returns the client-specific consent validity duration.
// When not explicitly configured at client level, the provided defaultTTL is used.
func (c *OIDCClient) GetConsentTTL(defaultTTL time.Duration) time.Duration {
	if c != nil && c.ConsentTTL > 0 {
		return c.ConsentTTL
	}

	if defaultTTL > 0 {
		return defaultTTL
	}

	return definitions.OIDCConsentDefaultTTL
}

// GetConsentMode resolves the client-specific consent mode or falls back to the global default.
func (c *OIDCClient) GetConsentMode(defaultMode string) string {
	mode := strings.ToLower(strings.TrimSpace(defaultMode))
	if mode != OIDCConsentModeGranularOptional {
		mode = OIDCConsentModeAllOrNothing
	}

	if c != nil {
		clientMode := strings.ToLower(strings.TrimSpace(c.ConsentMode))
		if clientMode == OIDCConsentModeGranularOptional {
			return OIDCConsentModeGranularOptional
		}

		if clientMode == OIDCConsentModeAllOrNothing {
			return OIDCConsentModeAllOrNothing
		}
	}

	return mode
}

// GetAccessTokenType returns the configured access token type for the client (jwt or opaque).
func (c *OIDCClient) GetAccessTokenType(defaultType string) string {
	if c.AccessTokenType == "" {
		return defaultType
	}

	return strings.ToLower(c.AccessTokenType)
}

// GetGrantTypes returns the allowed grant types for this client.
// If none are configured, defaults to ["authorization_code"].
func (c *OIDCClient) GetGrantTypes() []string {
	if c == nil {
		return nil
	}

	if len(c.GrantTypes) == 0 {
		return []string{definitions.OIDCFlowAuthorizationCode}
	}

	return c.GrantTypes
}

// SupportsGrantType returns true if the client supports the given grant type.
func (c *OIDCClient) SupportsGrantType(grantType string) bool {
	if c == nil {
		return false
	}

	return slices.Contains(c.GetGrantTypes(), grantType)
}

// GetClientPublicKeyAlgorithm returns the algorithm for the client's public key.
// Defaults to "RS256" if not configured.
func (c *OIDCClient) GetClientPublicKeyAlgorithm() string {
	if c == nil || c.ClientPublicKeyAlgorithm == "" {
		return oidcSigningAlgRS256
	}

	return c.ClientPublicKeyAlgorithm
}

// SAML2Config represents the configuration for SAML 2.0.
type SAML2Config struct {
	Enabled           bool                   `mapstructure:"enabled"`
	EntityID          string                 `mapstructure:"entity_id" validate:"required_if=Enabled true"`
	Cert              string                 `mapstructure:"cert" validate:"required_if=Enabled true CertFile ''"`
	CertFile          string                 `mapstructure:"cert_file" validate:"required_if=Enabled true Cert ''"`
	Key               secret.Value           `mapstructure:"key" validate:"required_if=Enabled true KeyFile ''"`
	KeyFile           string                 `mapstructure:"key_file" validate:"required_if=Enabled true Key ''"`
	ServiceProviders  []SAML2ServiceProvider `mapstructure:"service_providers"`
	SignatureMethod   string                 `mapstructure:"signature_method"`
	DefaultExpireTime time.Duration          `mapstructure:"default_expire_time"`
	NameIDFormat      string                 `mapstructure:"name_id_format"`
	SLO               SAML2SLOConfig         `mapstructure:"slo"`
	// ManagedServiceProviders switches managed service providers on and bounds what the management API may
	// create.
	ManagedServiceProviders SAMLManagedServiceProvidersConfig `mapstructure:"managed_service_providers"`
}

// SAML2SLOConfig describes the exported SAML2SLOConfig type.
type SAML2SLOConfig struct {
	Enabled               *bool         `mapstructure:"enabled"`
	FrontChannelEnabled   *bool         `mapstructure:"front_channel_enabled"`
	BackChannelEnabled    *bool         `mapstructure:"back_channel_enabled"`
	RequestTimeout        time.Duration `mapstructure:"request_timeout"`
	MaxParticipants       int           `mapstructure:"max_participants"`
	BackChannelMaxRetries int           `mapstructure:"back_channel_max_retries"`
}

const (
	defaultSLOEnabled            = true
	defaultSLOFrontChannel       = true
	defaultSLOBackChannel        = false
	defaultSLORequestTimeout     = 3 * time.Second
	defaultSLOMaxParticipants    = 64
	defaultSLOBackChannelRetries = 1
)

func (s *SAML2Config) String() string {
	if s == nil {
		return "SAML2Config: <nil>"
	}

	return fmt.Sprintf("SAML2Config: {Enabled:%t EntityID:%s ServiceProviders:%+v SignatureMethod:%s DefaultExpireTime:%s NameIDFormat:%s}",
		s.Enabled, s.EntityID, s.ServiceProviders, s.SignatureMethod, s.DefaultExpireTime, s.NameIDFormat)
}

// GetSignatureMethod returns the signature method.
func (s *SAML2Config) GetSignatureMethod() string {
	if s.SignatureMethod != "" {
		return s.SignatureMethod
	}

	return defaultSAMLSignatureMethod
}

// GetDefaultExpireTime returns the default expire time.
func (s *SAML2Config) GetDefaultExpireTime() time.Duration {
	if s.DefaultExpireTime > 0 {
		return s.DefaultExpireTime
	}

	return time.Hour
}

// GetNameIDFormat returns the NameID format.
func (s *SAML2Config) GetNameIDFormat() string {
	if s.NameIDFormat != "" {
		return s.NameIDFormat
	}

	return defaultSAMLNameIDFormat
}

// GetSLOEnabled returns true when protocol-aware SAML SLO handling is enabled.
func (s *SAML2Config) GetSLOEnabled() bool {
	if s == nil {
		return defaultSLOEnabled
	}

	if s.SLO.Enabled != nil {
		return *s.SLO.Enabled
	}

	return defaultSLOEnabled
}

// GetSLOFrontChannelEnabled returns true when browser-based SLO fanout is enabled.
func (s *SAML2Config) GetSLOFrontChannelEnabled() bool {
	if s == nil {
		return defaultSLOFrontChannel
	}

	if s.SLO.FrontChannelEnabled != nil {
		return *s.SLO.FrontChannelEnabled
	}

	return defaultSLOFrontChannel
}

// GetSLOBackChannelEnabled returns true when server-side SAML SLO back-channel delivery is enabled.
func (s *SAML2Config) GetSLOBackChannelEnabled() bool {
	if s == nil {
		return defaultSLOBackChannel
	}

	if s.SLO.BackChannelEnabled != nil {
		return *s.SLO.BackChannelEnabled
	}

	return defaultSLOBackChannel
}

// GetSLORequestTimeout returns the request timeout used by SLO HTTP dispatches.
func (s *SAML2Config) GetSLORequestTimeout() time.Duration {
	if s == nil {
		return defaultSLORequestTimeout
	}

	if s.SLO.RequestTimeout > 0 {
		return s.SLO.RequestTimeout
	}

	return defaultSLORequestTimeout
}

// GetSLOMaxParticipants returns the maximum number of participants processed per fanout run.
func (s *SAML2Config) GetSLOMaxParticipants() int {
	if s == nil || s.SLO.MaxParticipants <= 0 {
		return defaultSLOMaxParticipants
	}

	return s.SLO.MaxParticipants
}

// GetSLOBackChannelTimeout returns the request timeout for SAML SLO back-channel delivery.
func (s *SAML2Config) GetSLOBackChannelTimeout() time.Duration {
	return s.GetSLORequestTimeout()
}

// GetSLOBackChannelMaxRetries returns the number of retry attempts after the first back-channel request.
func (s *SAML2Config) GetSLOBackChannelMaxRetries() int {
	if s == nil {
		return defaultSLOBackChannelRetries
	}

	retries := s.SLO.BackChannelMaxRetries

	if retries == 0 {
		return defaultSLOBackChannelRetries
	}

	if retries < 0 {
		return 0
	}

	return retries
}

// warnUnsupported returns a list of warnings for unsupported SAML2 configuration parameters.
func (s *SAML2Config) warnUnsupported() []string {
	if !s.Enabled {
		return nil
	}

	var warnings []string

	if s.SignatureMethod != "" && s.SignatureMethod != "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" {
		warnings = append(warnings, fmt.Sprintf("saml2.signature_method: '%s' is currently not supported (only 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' is supported)", s.SignatureMethod))
	}

	if !s.GetSLOEnabled() && (s.GetSLOFrontChannelEnabled() || s.GetSLOBackChannelEnabled()) {
		warnings = append(warnings, "saml2.slo.enabled: set to 'false' disables front_channel_enabled and back_channel_enabled")
	}

	return warnings
}

// GetContent provides the exported GetContent function.
func GetContent(raw any, path string) (string, error) {
	switch value := raw.(type) {
	case string:
		if value != "" {
			return value, nil
		}
	case secret.Value:
		if !value.IsZero() {
			return value.String(), nil
		}
	}

	if path != "" {
		content, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}

		return string(content), nil
	}

	return "", nil
}

// SAML2ServiceProvider represents a SAML 2.0 service provider configuration.
type SAML2ServiceProvider struct {
	Name                  string    `mapstructure:"name"`
	EntityID              string    `mapstructure:"entity_id" validate:"required"`
	ACSURL                string    `mapstructure:"acs_url" validate:"required"`
	SLOURL                string    `mapstructure:"slo_url"`
	SLOBackChannelURL     string    `mapstructure:"slo_back_channel_url"`
	Cert                  string    `mapstructure:"cert"`
	CertFile              string    `mapstructure:"cert_file"`
	AuthnRequestsSigned   bool      `mapstructure:"authn_requests_signed"`
	LogoutRequestsSigned  *bool     `mapstructure:"logout_requests_signed"`
	LogoutResponsesSigned *bool     `mapstructure:"logout_responses_signed"`
	AllowedAttributes     []string  `mapstructure:"allowed_attributes"`
	RequireMFA            []string  `mapstructure:"require_mfa" validate:"omitempty,dive,oneof=totp webauthn recovery_codes"`
	SupportedMFA          []string  `mapstructure:"supported_mfa" validate:"omitempty,dive,oneof=totp webauthn recovery_codes passwordless"`
	RequiredMFALevel      int       `mapstructure:"required_mfa_level"`
	MFAPolicy             MFAPolicy `mapstructure:"mfa_policy"`
	LogoutRedirectURI     string    `mapstructure:"logout_redirect_uri"`
	// Deprecated: use identity.session.remember_me_ttl instead.
	RememberMeTTL     time.Duration `mapstructure:"remember_me_ttl"`
	DelayedResponse   bool          `mapstructure:"delayed_response"`
	PasswordlessLogin *bool         `mapstructure:"passwordless_login"`
}

// GetRequireMFA returns the list of MFA methods required for this service provider.
// An empty list means no MFA registration is enforced.
func (s *SAML2ServiceProvider) GetRequireMFA() []string {
	if s == nil {
		return nil
	}

	return s.RequireMFA
}

// GetSupportedMFA returns the list of MFA methods supported for this service provider.
// An empty list means all available methods are supported.
func (s *SAML2ServiceProvider) GetSupportedMFA() []string {
	if s == nil {
		return nil
	}

	return s.SupportedMFA
}

// GetRequiredMFALevel returns the browser SSO assurance level required by this service provider.
func (s *SAML2ServiceProvider) GetRequiredMFALevel() int {
	if s == nil {
		return 0
	}

	return s.RequiredMFALevel
}

// GetMFAPolicyLevels returns the effective MFA assurance policy for this service provider.
func (s *SAML2ServiceProvider) GetMFAPolicyLevels(parentLevels map[string]int) map[string]int {
	if s == nil {
		return (&MFAPolicy{}).GetLevels(parentLevels)
	}

	return s.MFAPolicy.GetLevels(parentLevels)
}

// AreAuthnRequestsSigned returns whether this SP signs AuthnRequests.
func (s *SAML2ServiceProvider) AreAuthnRequestsSigned() bool {
	if s == nil {
		return false
	}

	return s.AuthnRequestsSigned
}

// AreLogoutRequestsSigned returns whether this SP must sign LogoutRequests.
func (s *SAML2ServiceProvider) AreLogoutRequestsSigned() bool {
	if s == nil || s.LogoutRequestsSigned == nil {
		return false
	}

	return *s.LogoutRequestsSigned
}

// AreLogoutResponsesSigned returns whether this SP must sign LogoutResponses.
func (s *SAML2ServiceProvider) AreLogoutResponsesSigned() bool {
	if s == nil || s.LogoutResponsesSigned == nil {
		return false
	}

	return *s.LogoutResponsesSigned
}

// FindSAMLServiceProviderByEntityID returns the configured SAML service provider
// that matches the given entity ID.
func FindSAMLServiceProviderByEntityID(serviceProviders []SAML2ServiceProvider, entityID string) (*SAML2ServiceProvider, bool) {
	entityID = strings.TrimSpace(entityID)
	if entityID == "" {
		return nil, false
	}

	for index := range serviceProviders {
		if samlServiceProviderEntityIDMatches(serviceProviders[index].EntityID, entityID) {
			return &serviceProviders[index], true
		}
	}

	return nil, false
}

// samlServiceProviderEntityIDMatches reports whether two entity IDs name one service provider.
func samlServiceProviderEntityIDMatches(configuredEntityID, incomingEntityID string) bool {
	configured := CanonicalSAMLEntityID(configuredEntityID)

	return configured != "" && configured == CanonicalSAMLEntityID(incomingEntityID)
}

// CanonicalSAMLEntityID returns the form an entity ID is compared in: normalized when it is a URL with a host,
// trimmed otherwise. Two entity IDs name one service provider exactly when their canonical forms are equal.
func CanonicalSAMLEntityID(entityID string) string {
	if normalized, ok := normalizeSAMLServiceProviderEntityID(entityID); ok {
		return normalized
	}

	return strings.TrimSpace(entityID)
}

func normalizeSAMLServiceProviderEntityID(entityID string) (string, bool) {
	parsedEntityID, err := url.Parse(strings.TrimSpace(entityID))
	if err != nil || parsedEntityID.Scheme == "" || parsedEntityID.Host == "" {
		return "", false
	}

	parsedEntityID.Scheme = strings.ToLower(parsedEntityID.Scheme)
	parsedEntityID.Host = strings.ToLower(parsedEntityID.Host)
	parsedEntityID.Fragment = ""

	if parsedEntityID.Path != "/" {
		parsedEntityID.Path = strings.TrimRight(parsedEntityID.Path, "/")
	}

	return parsedEntityID.String(), true
}

// GetAllowedAttributes returns the allowed attributes for this SP.
// If empty, all attributes are allowed.
func (s *SAML2ServiceProvider) GetAllowedAttributes() []string {
	if s == nil {
		return nil
	}

	return s.AllowedAttributes
}

// GetSLOBackChannelURL returns the optional SAML SLO back-channel endpoint for this SP.
func (s *SAML2ServiceProvider) GetSLOBackChannelURL() string {
	if s == nil {
		return ""
	}

	return s.SLOBackChannelURL
}

// GetPasswordlessLogin resolves the service-provider passwordless-login setting or falls back to the provided
// default. A missing service provider never allows passwordless login.
func (s *SAML2ServiceProvider) GetPasswordlessLogin(defaultValue bool) bool {
	if s == nil {
		return false
	}

	return resolveOptionalBool(s.PasswordlessLogin, defaultValue)
}

// IsDelayedResponse returns true if delayed response is enabled for this service provider.
func (s *SAML2ServiceProvider) IsDelayedResponse() bool {
	if s == nil {
		return false
	}

	return s.DelayedResponse
}

// GetIDP retrieves the IDPSection from the FileSettings instance. Returns nil if the FileSettings is nil.
func (f *FileSettings) GetIDP() *IDPSection {
	if f == nil {
		return &IDPSection{}
	}

	if f.IDP == nil {
		f.materializeLegacySections()
	}

	if f.IDP == nil {
		return &IDPSection{}
	}

	return f.IDP
}
