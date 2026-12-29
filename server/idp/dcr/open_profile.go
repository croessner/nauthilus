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

package dcr

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
)

// The open profile follows draft-ietf-mailmaint-oauth-public, sections 4 and 5.1.

// openLoopbackOrigins are the origins a loopback redirect of the open profile starts with. The port follows at login.
var openLoopbackOrigins = []string{"http://" + loopbackIPv4, "http://[" + loopbackIPv6 + "]"}

// privateSchemePattern matches a URI scheme that is named after a domain, so it holds at least one dot. It has no plus,
// because a web page can claim schemes that begin with "web+" and would then receive the code.
var privateSchemePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*(\.[A-Za-z0-9-]+)+$`)

// registeredDottedSchemes are the schemes with a dot in the IANA registry, which are not for private use.
var registeredDottedSchemes = []string{
	"iris.beep", "iris.lwz", "iris.xpc", "iris.xpcs", "soap.beep", "soap.beeps", "vnd.ms.radio", "xmlrpc.beep",
	"xmlrpc.beeps", "z39.50", "z39.50r", "z39.50s",
}

// PrivateRedirectScheme returns the lower-case private scheme of a redirect URI, or false for any other URI.
func PrivateRedirectScheme(redirectURI string) (string, bool) {
	scheme, rest, found := strings.Cut(redirectURI, ":")
	scheme = strings.ToLower(scheme)

	if !found || rest == "" || !privateSchemePattern.MatchString(scheme) || slices.Contains(registeredDottedSchemes, scheme) {
		return "", false
	}

	return scheme, true
}

// MatchOpenRedirectURI reports whether a candidate is a registered redirect URI. Only a loopback address may differ,
// and only by an added port.
func MatchOpenRedirectURI(registered []string, candidate string) bool {
	return slices.Contains(registered, candidate) || slices.Contains(registered, withoutLoopbackPort(candidate))
}

// withoutLoopbackPort removes a valid port from a loopback URI. Any other value comes back empty.
func withoutLoopbackPort(candidate string) string {
	for _, origin := range openLoopbackOrigins {
		rest, found := strings.CutPrefix(candidate, origin+":")
		if !found {
			continue
		}

		port, path, hasPath := strings.Cut(rest, "/")

		number, err := strconv.ParseUint(port, 10, 16)
		if !hasPath || err != nil || number == 0 {
			return ""
		}

		return origin + "/" + path
	}

	return ""
}

// buildOpenMetadata validates request metadata against the open profile. It requires what the draft requires, replaces
// what a program cannot choose, and leaves out scopes that are not offered.
func buildOpenMetadata(request RegistrationRequest, policy config.OIDCDynamicClientRegistrationConfig) (EffectiveMetadata, *ProtocolError) {
	limits := policy.GetLimits()

	redirectURIs, err := validateOpenRedirectURIs(request.RedirectURIs, limits.GetRedirectURIs(), limits.StringBytes)
	if err != nil {
		return EffectiveMetadata{}, err
	}

	if err := validateOpenDescription(request, limits); err != nil {
		return EffectiveMetadata{}, err
	}

	if request.TokenEndpointAuthMethod != TokenEndpointAuthMethodNone {
		return EffectiveMetadata{}, invalidClientMetadata("token_endpoint_auth_method must be none")
	}

	if !slices.Contains(request.GrantTypes, GrantAuthorizationCode) || !slices.Contains(request.GrantTypes, GrantRefreshToken) {
		return EffectiveMetadata{}, invalidClientMetadata("grant_types must contain authorization_code and refresh_token")
	}

	if !slices.Contains(request.ResponseTypes, ResponseTypeCode) {
		return EffectiveMetadata{}, invalidClientMetadata("response_types must contain code")
	}

	scopes, err := offeredScopes(request.Scope, policy, limits.GetScopes())
	if err != nil {
		return EffectiveMetadata{}, err
	}

	return EffectiveMetadata{
		RedirectURIs:             redirectURIs,
		GrantTypes:               []string{GrantAuthorizationCode, GrantRefreshToken},
		ResponseTypes:            []string{ResponseTypeCode},
		ClientName:               request.ClientName,
		Scope:                    strings.Join(scopes, " "),
		TokenEndpointAuthMethod:  TokenEndpointAuthMethodNone,
		ApplicationType:          ApplicationTypeNative,
		SubjectType:              SubjectTypePublic,
		IDTokenSignedResponseAlg: IDTokenSigningAlgorithm,
		SoftwareID:               request.SoftwareID,
		SoftwareVersion:          request.SoftwareVersion,
		ClientURI:                request.ClientURI,
		LogoURI:                  request.LogoURI,
		TermsURI:                 request.TermsURI,
		PolicyURI:                request.PolicyURI,
	}, nil
}

// validateOpenDescription checks what a program says about itself. People read it on the consent page, so it must not
// hold characters that hide or reorder text.
func validateOpenDescription(request RegistrationRequest, limits config.OIDCDynamicClientRegistrationLimits) *ProtocolError {
	if strings.TrimSpace(request.ClientName) == "" {
		return invalidClientMetadata("client_name is required")
	}

	if err := validateBoundedString(metadataClientName, request.ClientName, limits.StringBytes, limits.ClientNameRunes); err != nil {
		return err
	}

	if strings.ContainsFunc(request.ClientName, hidesText) {
		return invalidClientMetadata("client_name contains invisible characters")
	}

	for _, field := range []struct{ name, value string }{
		{metadataSoftwareID, request.SoftwareID},
		{metadataSoftwareVersion, request.SoftwareVersion},
	} {
		if err := validateBoundedString(field.name, field.value, limits.StringBytes, limits.StringBytes); err != nil {
			return err
		}
	}

	for _, field := range []struct{ name, value string }{
		{metadataClientURI, request.ClientURI},
		{metadataLogoURI, request.LogoURI},
		{metadataTermsURI, request.TermsURI},
		{metadataPolicyURI, request.PolicyURI},
	} {
		if field.value != "" && !validInformationURI(field.value, limits.StringBytes) {
			return invalidClientMetadata(fmt.Sprintf("metadata %s must be an https URL", field.name))
		}
	}

	return nil
}

// hidesText reports characters that change how surrounding text is shown without being visible themselves.
func hidesText(value rune) bool {
	return unicode.Is(unicode.Cf, value) || unicode.Is(unicode.Zl, value) || unicode.Is(unicode.Zp, value)
}

// validInformationURI accepts a bounded https URL without user information.
func validInformationURI(value string, maximumBytes int) bool {
	if len(value) > maximumBytes || strings.ContainsFunc(value, unsafeURICharacter) {
		return false
	}

	parsed, err := url.Parse(value)

	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil
}

// validateOpenRedirectURIs validates the redirect URIs of the open profile and removes repeated ones.
func validateOpenRedirectURIs(values []string, maximum int, maximumBytes int) ([]string, *ProtocolError) {
	if len(values) == 0 || len(values) > maximum {
		return nil, invalidRedirectURI("redirect_uris must contain between one and the configured maximum number of values")
	}

	result := make([]string, 0, len(values))

	for _, value := range values {
		if len(value) > maximumBytes {
			return nil, invalidRedirectURI("redirect URI exceeds the configured string limit")
		}

		if !validOpenRedirectURI(value) {
			return nil, invalidRedirectURI("redirect URI must start with http://127.0.0.1/, http://[::1]/ or a private scheme that contains a dot, without fragment or two consecutive dots")
		}

		if !slices.Contains(result, value) {
			result = append(result, value)
		}
	}

	return result, nil
}

// validOpenRedirectURI applies section 4.2 of the draft to one redirect URI.
func validOpenRedirectURI(value string) bool {
	if strings.Contains(value, "..") || strings.Contains(value, "#") || strings.ContainsFunc(value, unsafeURICharacter) {
		return false
	}

	if _, err := url.Parse(value); err != nil {
		return false
	}

	if _, private := PrivateRedirectScheme(value); private {
		return true
	}

	return slices.ContainsFunc(openLoopbackOrigins, func(origin string) bool {
		return strings.HasPrefix(value, origin+"/")
	})
}

// unsafeURICharacter reports a character that RFC 3986 allows nowhere in a URI.
func unsafeURICharacter(value rune) bool {
	return value <= ' ' || value > '~' || strings.ContainsRune("\"<>\\^`{|}", value)
}

// offeredScopes returns the requested scopes the profile offers, always with offline_access, because a program of this
// profile holds a refresh token. A request that names nothing on offer is refused.
func offeredScopes(raw string, policy config.OIDCDynamicClientRegistrationConfig, maximum int) ([]string, *ProtocolError) {
	requested := strings.Fields(raw)
	if len(requested) == 0 {
		return nil, invalidClientMetadata("scope is required")
	}

	if len(requested) > maximum || slices.ContainsFunc(requested, func(scope string) bool { return !definitions.IsOAuthScopeToken(scope) }) {
		return nil, invalidClientMetadata("scope contains too many or malformed values")
	}

	offered := slices.Concat(policy.RequiredScopes, policy.OptionalScopes)
	result := make([]string, 0, len(requested)+1)

	for _, scope := range requested {
		if scope != definitions.ScopeOfflineAccess && slices.Contains(offered, scope) && !slices.Contains(result, scope) {
			result = append(result, scope)
		}
	}

	if len(result) == 0 {
		return nil, invalidClientMetadata("none of the requested scopes is offered")
	}

	return append(result, definitions.ScopeOfflineAccess), nil
}
