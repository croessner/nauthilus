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
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/dcr"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

const (
	maxNameRunes = 200
	maxURIs      = 32
	maxURIBytes  = 2048
	maxScopes    = 64

	fieldClientID       = "client_id"
	fieldRedirectURIs   = "redirect_uris"
	fieldScopes         = "scopes"
	fieldGrantTypes     = "grant_types"
	fieldAuthMethod     = "token_endpoint_auth_method"
	fieldSecret         = "client_secret"
	fieldPostLogoutURIs = "post_logout_redirect_uris"
	fieldFrontChannel   = "frontchannel_logout_uri"
	fieldBackChannel    = "backchannel_logout_uri"
	fieldRequireMFA     = "require_mfa"

	schemeHTTP  = "http"
	schemeHTTPS = "https"

	detailDuplicate = "occurs twice"
	detailNoSecret  = "a public client holds no secret"
)

// loopbackHosts are the hosts a plain http redirect may name: a native application listens there.
var loopbackHosts = []string{"127.0.0.1", "localhost", "::1"}

// FieldError names one field of a client that breaks a rule. Detail describes the rule and never repeats a
// value of the client: it ends up in logs and in the status of every instance.
type FieldError struct {
	Field  string
	Detail string
}

// Error returns the field and the rule it breaks.
func (e FieldError) Error() string {
	return e.Field + ": " + e.Detail
}

// findings collects the field errors of one check.
type findings []FieldError

// add records a broken rule for a field.
func (f *findings) add(field, detail string) {
	*f = append(*f, FieldError{Field: field, Detail: detail})
}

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
	var found findings

	found = append(found, CheckClientID(clientID)...)

	if utf8.RuneCountInString(resource.Name) > maxNameRunes || strings.ContainsFunc(resource.Name, unicode.IsControl) {
		found.add("name", fmt.Sprintf("must be at most %d characters without control characters", maxNameRunes))
	}

	r.checkRedirectURIs(resource, &found)
	r.checkScopes(resource, &found)
	r.checkGrantTypes(resource, &found)
	r.checkAuthentication(resource, &found)
	r.checkLogout(resource, &found)
	r.checkTokens(resource, &found)
	r.checkMFA(resource, &found)

	return found
}

// checkRedirectURIs requires at least one redirect URI, each a plain URI within a pattern of the file.
func (r *Rules) checkRedirectURIs(resource *Resource, found *findings) {
	if len(resource.RedirectURIs) == 0 {
		found.add(fieldRedirectURIs, "must list at least one URI")
	}

	checkURIList(fieldRedirectURIs, resource.RedirectURIs, r.redirects, checkRedirectForm, found)
}

// checkURIList applies the form rule and the patterns to every URI of a list and refuses repeated ones.
func checkURIList(
	field string, uris []string, patterns []config.OIDCRedirectURIPattern, form func(*url.URL) error, found *findings,
) {
	if len(uris) > maxURIs {
		found.add(field, fmt.Sprintf("must list at most %d URIs", maxURIs))

		return
	}

	for index, uri := range uris {
		path := fmt.Sprintf("%s[%d]", field, index)

		if slices.Contains(uris[:index], uri) {
			found.add(path, detailDuplicate)

			continue
		}

		if err := checkURI(uri, patterns, form); err != nil {
			found.add(path, err.Error())
		}
	}
}

// checkURI reports why one URI is refused: its form, or no pattern of the file that admits it.
func checkURI(uri string, patterns []config.OIDCRedirectURIPattern, form func(*url.URL) error) error {
	if len(uri) > maxURIBytes || strings.Contains(uri, "*") {
		return fmt.Errorf("must be at most %d bytes and contain no wildcard", maxURIBytes)
	}

	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme == "" || parsed.Opaque != "" || parsed.User != nil || parsed.Fragment != "" || strings.HasSuffix(uri, "#") {
		return errors.New("must be an absolute URI without a user and without a fragment")
	}

	if err = form(parsed); err != nil {
		return err
	}

	if !slices.ContainsFunc(patterns, func(pattern config.OIDCRedirectURIPattern) bool { return pattern.Matches(uri) }) {
		return errors.New("lies within no pattern the configuration allows")
	}

	return nil
}

// checkRedirectForm admits https, plain http to a loopback host, and a private-use scheme of a native
// application, which carries a dot and names no host (RFC 8252).
func checkRedirectForm(parsed *url.URL) error {
	switch scheme := strings.ToLower(parsed.Scheme); {
	case scheme == schemeHTTPS && parsed.Hostname() != "":
		return nil
	case scheme == schemeHTTP && slices.Contains(loopbackHosts, strings.ToLower(parsed.Hostname())):
		return nil
	case scheme != schemeHTTP && scheme != schemeHTTPS && strings.Contains(scheme, ".") && parsed.Host == "":
		return nil
	}

	return errors.New("must use https, http to a loopback host, or a private-use scheme with a dot and no host")
}

// checkHTTPSForm admits https only. It guards the URIs the server or a browser requests on logout.
func checkHTTPSForm(parsed *url.URL) error {
	if strings.ToLower(parsed.Scheme) != schemeHTTPS || parsed.Hostname() == "" {
		return errors.New("must use https")
	}

	return nil
}

// checkScopes requires at least one scope, each allowed for managed clients. The scope offline_access stands for
// a refresh token, so it needs the refresh grant: without this rule a client could hold refresh tokens although
// the bound of the file leaves that grant out.
func (r *Rules) checkScopes(resource *Resource, found *findings) {
	if len(resource.Scopes) == 0 || len(resource.Scopes) > maxScopes {
		found.add(fieldScopes, fmt.Sprintf("must list 1 to %d scopes", maxScopes))

		return
	}

	for index, scope := range resource.Scopes {
		path := fmt.Sprintf("%s[%d]", fieldScopes, index)

		switch {
		case slices.Contains(resource.Scopes[:index], scope):
			found.add(path, detailDuplicate)
		case !r.scopes[scope]:
			found.add(path, "is no scope a managed client may ask for")
		case scope == definitions.ScopeOfflineAccess && !slices.Contains(resource.GrantTypes, definitions.OIDCFlowRefreshToken):
			found.add(path, "needs the grant type refresh_token")
		}
	}
}

// checkGrantTypes requires the authorization code grant and admits only the grants of the file's bound. The
// client credentials grant is in no bound: a client the API can create must never become a service caller.
func (r *Rules) checkGrantTypes(resource *Resource, found *findings) {
	if !slices.Contains(resource.GrantTypes, definitions.OIDCFlowAuthorizationCode) {
		found.add(fieldGrantTypes, "must include authorization_code")
	}

	for index, grantType := range resource.GrantTypes {
		path := fmt.Sprintf("%s[%d]", fieldGrantTypes, index)

		switch {
		case slices.Contains(resource.GrantTypes[:index], grantType):
			found.add(path, detailDuplicate)
		case !slices.Contains(r.grantTypes, grantType):
			found.add(path, "is no grant type a managed client may use")
		}
	}
}

// checkAuthentication ties the secret to the authentication method: a confidential client holds a usable
// digest, a public client holds none and has to use PKCE.
func (r *Rules) checkAuthentication(resource *Resource, found *findings) {
	digest := config.OIDCClientSecretDigest(resource.ClientSecretDigest)

	switch resource.TokenEndpointAuthMethod {
	case AuthMethodNone:
		if !digest.IsZero() {
			found.add(fieldSecret, detailNoSecret)
		}

		if !resource.RequirePKCE {
			found.add("require_pkce", "a public client has to use PKCE")
		}
	case config.AuthorityClientSecretBasicAuth, config.AuthorityClientSecretPostAuth:
		if digest.IsZero() {
			found.add(fieldSecret, "a confidential client needs a secret")
		} else if err := digest.Validate(); err != nil {
			found.add("client_secret_digest", err.Error())
		}
	default:
		found.add(fieldAuthMethod, "must be none, client_secret_basic or client_secret_post")
	}
}

// checkLogout bounds the URIs a logout uses. A back-channel logout URI makes the server send a request, so it
// needs a pattern of its own and is refused without one.
func (r *Rules) checkLogout(resource *Resource, found *findings) {
	checkURIList(fieldPostLogoutURIs, resource.PostLogoutRedirectURIs, r.postLogout, checkRedirectForm, found)

	if uri := resource.FrontChannelLogoutURI; uri != "" {
		if err := checkURI(uri, r.postLogout, checkHTTPSForm); err != nil {
			found.add(fieldFrontChannel, err.Error())
		}
	} else if resource.FrontChannelLogoutSessionRequired {
		found.add("frontchannel_logout_session_required", "needs a front-channel logout URI")
	}

	if uri := resource.BackChannelLogoutURI; uri != "" {
		if err := checkURI(uri, r.backchannel, checkHTTPSForm); err != nil {
			found.add(fieldBackChannel, err.Error())
		}
	}
}

// checkTokens bounds the token type and the lifetimes.
func (r *Rules) checkTokens(resource *Resource, found *findings) {
	if !slices.Contains([]string{"", accessTokenTypeJWT, accessTokenTypeOpaque}, resource.AccessTokenType) {
		found.add("access_token_type", "must be jwt or opaque")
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
			found.add(lifetime.field, fmt.Sprintf("must be 0 to %d seconds", lifetime.maximum))
		}
	}
}

// checkMFA applies the MFA rules of file clients.
func (r *Rules) checkMFA(resource *Resource, found *findings) {
	probe := &config.OIDCClient{
		RequireMFA: resource.RequireMFA, SupportedMFA: resource.SupportedMFA, RequiredMFALevel: resource.RequiredMFALevel,
	}

	if err := r.section.ValidateClientMFA("", probe); err != nil {
		*found = append(*found, mfaFinding(err))
	}
}

// mfaFinding turns the error of the configuration check into the setting it names and the rule. The rules of
// that check name no value. A text of another form keeps the field of the first MFA setting.
func mfaFinding(err error) FieldError {
	_, text, _ := strings.Cut(err.Error(), "field '")

	field, rule, ok := strings.Cut(text, "' ")
	if !ok || !slices.Contains([]string{fieldRequireMFA, "supported_mfa", "required_mfa_level"}, field) {
		return FieldError{Field: fieldRequireMFA, Detail: "the MFA settings break a rule"}
	}

	return FieldError{Field: field, Detail: rule}
}

// checkRecord applies Check to a record of the store and returns its first finding as the reason the record
// is refused for.
func (r *Rules) checkRecord(key managedstore.Key, resource *Resource) error {
	if _, owned := r.file.Lookup(key.ID); owned {
		return errors.New("shadowed: a client of the configuration file has this identifier, and the file wins")
	}

	if resource.CreatedAt.IsZero() {
		return FieldError{Field: "created_at", Detail: "is missing"}
	}

	if found := r.Check(key.ID, resource); len(found) > 0 {
		return found[0]
	}

	return nil
}
