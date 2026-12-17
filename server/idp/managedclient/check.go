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
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
	"github.com/croessner/nauthilus/v4/server/idp/signing"
)

const (
	maxURIs   = 32
	maxScopes = 64
	// maxGrantTypes bounds the grant types of a client above the four the provider supports, so that a check
	// never compares a long list entry by entry.
	maxGrantTypes = 8

	maxCustomScopes     = 32
	maxCustomClaims     = 32
	maxDescriptions     = 16
	maxDescriptionBytes = 512
	maxClaimMappings    = 64
	maxIntrospected     = 64

	// maxResources bounds the resource indicators of one client: each is a claim record the write reads and
	// changes in its transaction.
	maxResources = 16

	// maxConsentTTL bounds how long a consent lasts far above any sensible value, so that the seconds never
	// overflow a duration.
	maxConsentTTL = int64(10 * 366 * 24 * 60 * 60)

	maxPublicKeyBytes = 8192
	minRSAKeyBits     = 2048
	maxRSAKeyBits     = 8192
	rsaPublicExponent = 65537
	publicKeyPEMType  = "PUBLIC KEY"

	fieldClientID       = "client_id"
	fieldRedirectURIs   = "redirect_uris"
	fieldScopes         = "scopes"
	fieldImpliedScopes  = "implied_scopes"
	fieldRequiredScopes = "required_scopes"
	fieldOptionalScopes = "optional_scopes"
	fieldCustomScopes   = "custom_scopes"
	fieldGrantTypes     = "grant_types"
	fieldAuthMethod     = "token_endpoint_auth_method"
	fieldSecret         = "client_secret"
	fieldSecretDigest   = "client_secret_digest"
	fieldPublicKey      = "client_public_key"
	fieldKeyAlgorithm   = "client_public_key_algorithm"
	fieldPostLogoutURIs = "post_logout_redirect_uris"
	fieldFrontChannel   = "frontchannel_logout_uri"
	fieldBackChannel    = "backchannel_logout_uri"
	fieldRequireMFA     = managedresource.FieldRequireMFA

	schemeHTTP  = "http"
	schemeHTTPS = "https"

	detailNoSecret = "only a client that signs in with a secret holds one"
)

// loopbackHosts are the hosts a plain http redirect may name: a native application listens there.
var loopbackHosts = []string{"127.0.0.1", "localhost", "::1"}

// CheckClientID reports why an identifier cannot name a managed client: it has to fit a record key, and the
// prefix of dynamically registered clients belongs to them.
func CheckClientID(clientID string) []FieldError {
	if err := Key(config.DefaultTenantName, clientID).Validate(); err != nil {
		return []FieldError{{
			Field:  fieldClientID,
			Detail: "must be 1 to 128 characters of letters, digits and \"._~-\" and start with a letter or a digit",
		}}
	}

	if strings.HasPrefix(clientID, dcr.ClientIDPrefix) {
		return []FieldError{{Field: fieldClientID, Detail: "must not start with the prefix of dynamically registered clients"}}
	}

	return nil
}

// Check reports every rule a resource breaks. It needs nothing but the resource and the rules of the tenant,
// so the instance that writes a record and every instance that reads it reach the same verdict.
func (r *Rules) Check(clientID string, resource *Resource) []FieldError {
	var found managedresource.Findings

	found = append(found, CheckClientID(clientID)...)

	managedresource.CheckName(resource.Name, &found)

	r.checkRedirectURIs(resource, &found)
	r.checkScopes(resource, &found)
	r.checkCustomScopes(resource, &found)
	r.checkGrantTypes(resource, &found)
	r.checkAuthentication(resource, &found)
	r.checkLogout(resource, &found)
	r.checkTokens(resource, &found)
	checkSizes(resource, &found)

	if len(found) == 0 {
		r.checkFileRules(clientID, resource, &found)
	}

	return found
}

// usesAuthorizationCode reports whether a client signs users in through the browser.
func usesAuthorizationCode(resource *Resource) bool {
	return slices.Contains(resource.GrantTypes, definitions.OIDCFlowAuthorizationCode)
}

// checkRedirectURIs holds each redirect URI to a plain URI within the patterns of the file, where the file names
// them. A client may list none, like a client of the file: a resource server that only introspects needs no
// redirect URI, and an authorization request of a client without one fails at the redirect check.
func (r *Rules) checkRedirectURIs(resource *Resource, found *managedresource.Findings) {
	checkURIList(fieldRedirectURIs, resource.RedirectURIs, r.redirects, checkRedirectForm, found)
}

// checkURIList applies the form rule and the bound to every URI of a list and refuses repeated ones.
func checkURIList(
	field string, uris []string, bound managedresource.URIBound, form func(*url.URL) error, found *managedresource.Findings,
) {
	if len(uris) > maxURIs {
		found.Add(field, fmt.Sprintf("must list at most %d URIs", maxURIs))

		return
	}

	for index, uri := range uris {
		path := fmt.Sprintf("%s[%d]", field, index)

		if slices.Contains(uris[:index], uri) {
			found.Add(path, managedresource.DetailDuplicate)

			continue
		}

		if err := managedresource.CheckURI(uri, bound, form); err != nil {
			found.Add(path, err.Error())
		}
	}
}

// browserSchemes are schemes a browser handles itself, by running script, opening local or inline content, or
// showing its own pages and extensions. The list is not exhaustive: it refuses the targets that are never the
// callback of an application, while allowed_redirect_uris narrows the rest where an operator wants that.
var browserSchemes = []string{
	"about", "blob", "chrome", "chrome-extension", "data", "edge", "file", "filesystem", "javascript", "moz-extension",
	"resource", "vbscript",
}

// checkRedirectForm admits https, plain http to a loopback host, and the scheme of a native application with a
// host or a path. RFC 8252 asks private-use schemes for reverse domain notation; short names with a host are
// admitted on purpose, because mobile applications ship them and clients of the file carry them.
func checkRedirectForm(parsed *url.URL) error {
	switch scheme := strings.ToLower(parsed.Scheme); {
	case scheme == schemeHTTPS && parsed.Hostname() != "":
		return nil
	case scheme == schemeHTTP && slices.Contains(loopbackHosts, strings.ToLower(parsed.Hostname())):
		return nil
	case scheme != schemeHTTP && scheme != schemeHTTPS && !slices.Contains(browserSchemes, scheme) &&
		(parsed.Host != "" || parsed.Path != ""):
		return nil
	}

	return errors.New("must use https, http to a loopback host, or the scheme of a native application")
}

// checkScopes requires at least one scope, each allowed for managed clients or a custom scope of the client's
// own. The scope offline_access stands for a refresh token, so it needs the refresh grant: without this rule a
// client could hold refresh tokens although the bound of the file leaves that grant out. The implied, required
// and optional scopes are scopes of the client.
func (r *Rules) checkScopes(resource *Resource, found *managedresource.Findings) {
	if len(resource.Scopes) == 0 || len(resource.Scopes) > maxScopes {
		found.Add(fieldScopes, fmt.Sprintf("must list 1 to %d scopes", maxScopes))

		return
	}

	for index, scope := range resource.Scopes {
		path := fmt.Sprintf("%s[%d]", fieldScopes, index)

		switch {
		case pluginapi.ValidateScopeToken(scope) != nil:
			found.Add(path, "must be a scope token of RFC 6749")
		case slices.Contains(resource.Scopes[:index], scope):
			found.Add(path, managedresource.DetailDuplicate)
		case !r.mayAskFor(resource, scope):
			found.Add(path, "is no scope a managed client may ask for")
		case scope == definitions.ScopeOfflineAccess && !slices.Contains(resource.GrantTypes, definitions.OIDCFlowRefreshToken):
			found.Add(path, "needs the grant type refresh_token")
		}
	}

	for _, list := range resource.narrowingScopeLists() {
		checkScopeSubset(list.field, list.scopes, resource.Scopes, found)
	}
}

// scopeList is one list of scopes of a client together with its field.
type scopeList struct {
	field  string
	scopes []string
}

// narrowingScopeLists returns the lists of a client that pick scopes out of its scopes.
func (r *Resource) narrowingScopeLists() []scopeList {
	return []scopeList{
		{fieldImpliedScopes, r.ImpliedScopes},
		{fieldRequiredScopes, r.RequiredScopes},
		{fieldOptionalScopes, r.OptionalScopes},
	}
}

// mayAskFor reports whether a client may ask for a scope: one of the bound, or a custom scope of its own while
// the file names no bound of scopes. A bound the file names narrows the custom scopes of a client as well.
func (r *Rules) mayAskFor(resource *Resource, scope string) bool {
	if r.scopes[scope] {
		return true
	}

	return !r.scopesBound && slices.ContainsFunc(resource.CustomScopes, func(custom CustomScope) bool { return custom.Name == scope })
}

// checkScopeSubset requires every scope of a list to be a scope of the client, and each only once. A list past
// the bound is refused as a whole before its entries are compared with each other.
func checkScopeSubset(field string, scopes, of []string, found *managedresource.Findings) {
	if len(scopes) > maxScopes {
		found.Add(field, fmt.Sprintf("must list at most %d scopes", maxScopes))

		return
	}

	for index, scope := range scopes {
		path := fmt.Sprintf("%s[%d]", field, index)

		switch {
		case slices.Contains(scopes[:index], scope):
			found.Add(path, managedresource.DetailDuplicate)
		case !slices.Contains(of, scope):
			found.Add(path, "must be one of the scopes of the client")
		}
	}
}

// checkCustomScopes bounds the custom scopes of a client. A custom scope never takes the name of a scope Nauthilus
// defines, whose meaning is fixed; who may describe another right, such as the scope of a hook, CheckAuthority
// decides.
func (r *Rules) checkCustomScopes(resource *Resource, found *managedresource.Findings) {
	if len(resource.CustomScopes) > maxCustomScopes {
		found.Add(fieldCustomScopes, fmt.Sprintf("must list at most %d scopes", maxCustomScopes))

		return
	}

	for index := range resource.CustomScopes {
		scope := &resource.CustomScopes[index]
		path := fmt.Sprintf("%s[%d]", fieldCustomScopes, index)

		// The scopes Nauthilus defines keep their meaning; a scope the operator names in its namespace, such as the
		// scope of a hook, may be described, and the rule against escalation decides who may do so.
		if slices.Contains(definitions.BuiltinScopes(), scope.Name) {
			found.Add(path+".name", "must not be the name of a scope Nauthilus defines")
		}

		if len(scope.Claims) > maxCustomClaims {
			found.Add(path+".claims", fmt.Sprintf("must list at most %d claims", maxCustomClaims))
		}

		if len(scope.Descriptions) > maxDescriptions {
			found.Add(path, fmt.Sprintf("must carry at most %d localized descriptions", maxDescriptions))
		}

		for key, description := range scope.Descriptions {
			if len(description) > maxDescriptionBytes {
				found.Add(path+"."+key, fmt.Sprintf("must be at most %d bytes", maxDescriptionBytes))
			}
		}

		if len(scope.Description) > maxDescriptionBytes {
			found.Add(path+".description", fmt.Sprintf("must be at most %d bytes", maxDescriptionBytes))
		}
	}
}

// checkGrantTypes requires at least one grant, each within the file's bound. A refresh token comes from a grant
// that signs a user in, so the refresh grant needs the authorization code or the device grant.
func (r *Rules) checkGrantTypes(resource *Resource, found *managedresource.Findings) {
	if len(resource.GrantTypes) == 0 || len(resource.GrantTypes) > maxGrantTypes {
		found.Add(fieldGrantTypes, fmt.Sprintf("must list 1 to %d grant types", maxGrantTypes))

		return
	}

	for index, grantType := range resource.GrantTypes {
		path := fmt.Sprintf("%s[%d]", fieldGrantTypes, index)

		switch {
		case slices.Contains(resource.GrantTypes[:index], grantType):
			found.Add(path, managedresource.DetailDuplicate)
		case !slices.Contains(r.grantTypes, grantType):
			found.Add(path, "is no grant type a managed client may use")
		case grantType == definitions.OIDCFlowRefreshToken && !usesAuthorizationCode(resource) &&
			!slices.Contains(resource.GrantTypes, definitions.OIDCGrantTypeDeviceCode):
			found.Add(path, "needs the grant type authorization_code or the device grant")
		}
	}
}

// checkAuthentication ties the credentials to the authentication method: a client that signs in with a
// secret, over a method it names or over Basic or the form when it names none, holds a usable digest; a public client and a client that signs in with its key hold none and, when
// they use the authorization code grant, have to use PKCE, as the protocol paths ask of every client without a
// secret.
func (r *Rules) checkAuthentication(resource *Resource, found *managedresource.Findings) {
	digest := config.OIDCClientSecretDigest(resource.ClientSecretDigest)

	switch resource.TokenEndpointAuthMethod {
	case AuthMethodNone, config.AuthorityPrivateKeyJWTAuth:
		if !digest.IsZero() {
			found.Add(fieldSecret, detailNoSecret)
		}

		if !resource.RequirePKCE && usesAuthorizationCode(resource) {
			found.Add("require_pkce", "a client without a secret has to use PKCE")
		}
	case "", config.AuthorityClientSecretBasicAuth, config.AuthorityClientSecretPostAuth:
		if digest.IsZero() {
			found.Add(fieldSecret, "a client that signs in with a secret needs one")
		} else if err := digest.Validate(); err != nil {
			found.Add(fieldSecretDigest, err.Error())
		}
	default:
		found.Add(fieldAuthMethod, "must be none, client_secret_basic, client_secret_post or private_key_jwt")
	}

	checkPublicKey(resource, found)
}

// checkPublicKey ties the public key to key based authentication: such a client holds one usable key of a
// known algorithm, and no other client holds a key.
func checkPublicKey(resource *Resource, found *managedresource.Findings) {
	if !resource.UsesKey() {
		if resource.ClientPublicKey != "" {
			found.Add(fieldPublicKey, "only a private_key_jwt client holds a public key")
		}

		if resource.ClientPublicKeyAlgorithm != "" {
			found.Add(fieldKeyAlgorithm, "only a private_key_jwt client names a key algorithm")
		}

		return
	}

	// The names are held to their exact spelling, so that every reader of a record sees one form.
	if !slices.Contains([]string{"", signing.AlgorithmRS256, signing.AlgorithmEdDSA}, resource.ClientPublicKeyAlgorithm) {
		found.Add(fieldKeyAlgorithm, "must be RS256 or EdDSA")

		return
	}

	if detail := publicKeyFault(resource.ClientPublicKey, resource.ClientPublicKeyAlgorithm); detail != "" {
		found.Add(fieldPublicKey, detail)
	}
}

// publicKeyFault returns the rule a public key breaks, or nothing for a usable key. The parse error is not
// passed on: a reason never repeats content of the client.
func publicKeyFault(key, algorithm string) string {
	switch {
	case key == "":
		return "a private_key_jwt client needs a public key"
	case len(key) > maxPublicKeyBytes:
		return fmt.Sprintf("must be at most %d bytes", maxPublicKeyBytes)
	case !isOnePublicKeyBlock(key):
		return "must be one PEM block of type PUBLIC KEY and nothing else"
	}

	verifier, err := signing.NewPublicKeyVerifier(key, algorithm)
	if err != nil {
		return "must be a PEM-encoded public key of the algorithm"
	}

	if rsaVerifier, ok := verifier.(*signing.RS256Verifier); ok && !isAcceptedRSAKey(rsaVerifier.PublicKey()) {
		return fmt.Sprintf("an RSA key must have %d to %d bits and the public exponent %d", minRSAKeyBits, maxRSAKeyBits, rsaPublicExponent)
	}

	return ""
}

// isOnePublicKeyBlock reports whether the text is one PEM block of a public key in its standard form and
// nothing else. The field is stored and returned by every read, so it must not carry what a parser would pass
// over: text around the block, headers, a second block such as the private key of a combined file, or bytes
// behind the key inside its encoding.
func isOnePublicKeyBlock(key string) bool {
	block, ok := managedresource.OnePEMBlock(key, publicKeyPEMType)

	return ok && isStandardKeyEncoding(block.Bytes)
}

// isStandardKeyEncoding reports whether the bytes are the one standard encoding of the public key they hold:
// encoding the key that was read gives the same bytes again.
func isStandardKeyEncoding(der []byte) bool {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}

	standard, err := x509.MarshalPKIXPublicKey(key)

	return err == nil && bytes.Equal(standard, der)
}

// isAcceptedRSAKey bounds an RSA key: long enough to be safe, short enough that checking a signature stays
// cheap for a request nobody authenticated yet, and with the one exponent every common tool generates.
func isAcceptedRSAKey(key *rsa.PublicKey) bool {
	bits := key.N.BitLen()

	return bits >= minRSAKeyBits && bits <= maxRSAKeyBits && key.E == rsaPublicExponent
}

// checkLogout bounds the URIs a logout uses. A back-channel logout URI makes the server send a request, so it
// needs a pattern of its own and is refused without one; the URIs a browser is sent to are narrowed only where
// the file names patterns.
func (r *Rules) checkLogout(resource *Resource, found *managedresource.Findings) {
	checkURIList(fieldPostLogoutURIs, resource.PostLogoutRedirectURIs, r.postLogout, checkRedirectForm, found)

	if uri := resource.LogoutRedirectURI; uri != "" {
		if err := managedresource.CheckURI(uri, r.postLogout, checkRedirectForm); err != nil {
			found.Add("logout_redirect_uri", err.Error())
		}
	}

	if uri := resource.FrontChannelLogoutURI; uri != "" {
		if err := managedresource.CheckURI(uri, r.postLogout, managedresource.HTTPSForm); err != nil {
			found.Add(fieldFrontChannel, err.Error())
		}
	} else if resource.FrontChannelLogoutSessionRequired {
		found.Add("frontchannel_logout_session_required", "needs a front-channel logout URI")
	}

	if uri := resource.BackChannelLogoutURI; uri != "" {
		if err := managedresource.CheckURI(uri, r.backchannel, managedresource.HTTPSForm); err != nil {
			found.Add(fieldBackChannel, err.Error())
		}
	}
}

// checkTokens bounds the token type, the lifetimes and how long a consent lasts.
func (r *Rules) checkTokens(resource *Resource, found *managedresource.Findings) {
	if !slices.Contains([]string{"", accessTokenTypeJWT, accessTokenTypeOpaque}, resource.AccessTokenType) {
		found.Add("access_token_type", "must be jwt or opaque")
	}

	managed := r.section.OIDC.ManagedClients

	for _, lifetime := range []struct {
		field   string
		value   int64
		maximum int64
	}{
		{"access_token_lifetime", resource.AccessTokenLifetime, int64(managed.GetMaximumAccessTokenLifetime().Seconds())},
		{"refresh_token_lifetime", resource.RefreshTokenLifetime, int64(managed.GetMaximumRefreshTokenLifetime().Seconds())},
	} {
		if lifetime.value < 0 || lifetime.value > lifetime.maximum {
			found.Add(lifetime.field, fmt.Sprintf("must be 0 to %d seconds", lifetime.maximum))
		}
	}

	if resource.ConsentTTL < 0 || resource.ConsentTTL > maxConsentTTL {
		found.Add("consent_ttl", fmt.Sprintf("must be 0 to %d seconds", maxConsentTTL))
	}
}

// checkSizes bounds the lists of claims and of introspected clients, so that a check never walks a long list.
func checkSizes(resource *Resource, found *managedresource.Findings) {
	for _, list := range []struct {
		mappings *ClaimMappings
		field    string
	}{
		{resource.IDTokenClaims, "id_token_claims"},
		{resource.AccessTokenClaims, "access_token_claims"},
	} {
		if list.mappings != nil && len(list.mappings.Mappings) > maxClaimMappings {
			found.Add(list.field+".mappings", fmt.Sprintf("must list at most %d claims", maxClaimMappings))
		}
	}

	if introspection := resource.TokenIntrospection; introspection != nil &&
		len(introspection.Clients)+len(introspection.DynamicClientProfiles) > maxIntrospected {
		found.Add("token_introspection", fmt.Sprintf("must name at most %d clients and profiles", maxIntrospected))
	}

	if introspection := resource.TokenIntrospection; introspection != nil && len(introspection.Resources) > maxResources {
		found.Add("token_introspection.resources", fmt.Sprintf("must list at most %d resource indicators", maxResources))
	}
}

// checkFileRules applies the per-client rules of the configuration file to the client the protocol paths would
// use: the validation tags, custom scopes, grants, introspection and MFA. It runs once the rules of the managed
// client hold, so that it judges a client within the bounds.
func (r *Rules) checkFileRules(clientID string, resource *Resource, found *managedresource.Findings) {
	*found = append(*found, managedresource.ConfigFindings(r.section.ManagedClientProblems(r.Build(clientID, resource)))...)
}

// isRight reports whether a scope grants a right at the server: a scope in the namespace of Nauthilus or a scope
// the configuration requires at a hook, which may carry any name.
func (r *Rules) isRight(scope string) bool {
	return strings.HasPrefix(scope, definitions.ScopeNauthilusPrefix) || r.hostScopes[scope]
}

// CheckAuthority reports every scope of Nauthilus a client would carry or describe that the caller may not hand
// on. A scope of Nauthilus is a right at the management API or at a backchannel or hook of the server, whatever
// the name the operator gave a hook scope; a caller hands on only those it holds. The finding names the place of the scope, not the scope. A scope is read
// trimmed, as the issuer reads the scopes of a client.
func (r *Rules) CheckAuthority(authority managedresource.Authority, resource *Resource) []FieldError {
	var found managedresource.Findings

	refuse := func(place, listed string) {
		if scope := strings.TrimSpace(listed); r.isRight(scope) && !authority.MayGrant(scope) {
			found.Add(place, "is a scope of Nauthilus the caller does not hold")
		}
	}

	for _, list := range append([]scopeList{{fieldScopes, resource.Scopes}}, resource.narrowingScopeLists()...) {
		for index, listed := range list.scopes {
			refuse(fmt.Sprintf("%s[%d]", list.field, index), listed)
		}
	}

	for index := range resource.CustomScopes {
		refuse(fmt.Sprintf("%s[%d].name", fieldCustomScopes, index), resource.CustomScopes[index].Name)
	}

	return found
}

var _ managedresource.AuthorityRules[Resource] = (*Rules)(nil)
