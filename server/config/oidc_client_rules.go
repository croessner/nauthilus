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

package config

import (
	"fmt"
	"strings"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

// managedClientStructRoot is the struct namespace a managed client is validated below, so that the validation
// tags name configuration paths that the client prefix can be cut from.
const managedClientStructRoot = "FileSettings.Identity.OIDC.Clients[0]"

// fileClientPath returns the configuration path prefix of a client of the file, named by its position or its
// identifier.
func fileClientPath[K int | string](key K) string {
	return fmt.Sprintf("identity.oidc.clients[%v].", key)
}

// ManagedClientProblems reports every per-client rule of the file that a client of the management API breaks:
// the validation tags of a client, unique custom scope names, the confidential authentication the client
// credentials grant and introspection need, the token introspection allowlist, and the MFA settings. Every
// problem names its setting relative to the client, and no rule repeats a value of the client.
func (i *IDPSection) ManagedClientProblems(client *OIDCClient) []Problem {
	var problems []Problem

	for _, err := range []error{
		validateClientCustomScopes("", client),
		validateClientGrantAuth("", client),
		validateClientBackchannelIntrospection("", client),
		newOIDCTokenIntrospectionValidator(&i.OIDC).validateClient(-1, "", client),
		i.ValidateClientMFA("", client),
	} {
		problems = append(problems, ProblemsOf(err)...)
	}

	return append(problems, managedClientTagProblems(client)...)
}

// managedClientTagProblems applies the validation tags of a client of the file to a managed client.
func managedClientTagProblems(client *OIDCClient) []Problem {
	validate, err := newConfigValidator()
	if err != nil {
		return []Problem{{Kind: configProblemValidation, Message: "the rules of a client are unavailable"}}
	}

	problems := ProblemsOf(validateConfigStruct(validate, client, managedClientStructRoot))
	prefix := fileClientPath(0)

	for index := range problems {
		problems[index].Path = strings.TrimPrefix(problems[index].Path, prefix)
	}

	return problems
}

// validateClientCustomScopes refuses a custom scope of a client that repeats the name of an earlier one. The
// problem names the position, not the name.
func validateClientCustomScopes(pathPrefix string, client *OIDCClient) error {
	if _, duplicate := uniqueCustomScopeNames(client.CustomScopes); duplicate >= 0 {
		return NewValidationProblem(fmt.Sprintf("%scustom_scopes[%d].name", pathPrefix, duplicate), "repeats the name of an earlier custom scope")
	}

	return nil
}

// validateClientGrantAuth refuses the client credentials grant to a client without confidential authentication.
func validateClientGrantAuth(pathPrefix string, client *OIDCClient) error {
	if client.SupportsGrantType(definitions.OIDCFlowClientCredentials) && !client.HasConfidentialClientAuth() {
		return NewValidationProblem(pathPrefix+"grant_types", "client_credentials requires confidential client authentication")
	}

	return nil
}

// validateClientBackchannelIntrospection limits delegated introspection to confidential clients.
func validateClientBackchannelIntrospection(pathPrefix string, client *OIDCClient) error {
	if client.AllowBackchannelIntrospection && !client.AllowsBackchannelIntrospection() {
		return NewValidationProblem(pathPrefix+"allow_backchannel_introspection", "backchannel introspection requires confidential client authentication")
	}

	return nil
}
