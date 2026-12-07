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
	"net/url"
	"slices"
)

const (
	// globalWebAuthnPath is the configuration path of the WebAuthn relying party of the default tenant.
	globalWebAuthnPath = "identity.mfa.webauthn"
	// globalWebAuthnRelatedOriginsPath is the configuration path of the related origins of the default tenant.
	globalWebAuthnRelatedOriginsPath = globalWebAuthnPath + ".related_origins"
)

// parseWebAuthnOrigin parses one configured WebAuthn origin and requires an absolute https origin; plain http is
// accepted in developer mode only.
func (f *FileSettings) parseWebAuthnOrigin(path string, origin string) (*url.URL, error) {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || (parsed.Scheme != uriSchemeHTTPS && (parsed.Scheme != uriSchemeHTTP || !f.developerMode)) {
		return nil, NewValidationProblem(path, "must be an absolute https origin")
	}

	return parsed, nil
}

// validateWebAuthnRelatedOrigins checks the related origins of one relying party: they need a relying party, and
// each entry is a bare https origin without path, query, fragment or user info, listed once.
func (f *FileSettings) validateWebAuthnRelatedOrigins(path string, webAuthn WebAuthn) error {
	origins := webAuthn.RelatedOrigins
	if len(origins) > 0 && NormalizeTenantHost(webAuthn.RPID) == "" {
		return NewValidationProblem(path, "requires a relying party: set rp_id or an OIDC issuer")
	}

	for index, origin := range origins {
		entryPath := fmt.Sprintf("%s[%d]", path, index)

		parsed, err := f.parseWebAuthnOrigin(entryPath, origin)
		if err != nil {
			return err
		}

		// A trailing slash is a path too: browsers and the relying party compare origins as exact strings.
		if parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
			return NewValidationProblem(entryPath, "must be an origin without path, query, fragment or user info")
		}

		if slices.Contains(origins[:index], origin) {
			return NewValidationProblem(entryPath, fmt.Sprintf("%q is listed twice", origin))
		}
	}

	return nil
}

// validateGlobalWebAuthnRelatedOrigins checks the related origins of the default tenant.
func (f *FileSettings) validateGlobalWebAuthnRelatedOrigins() error {
	if f == nil || f.IDP == nil {
		return nil
	}

	return f.validateWebAuthnRelatedOrigins(globalWebAuthnRelatedOriginsPath, f.IDP.WebAuthn)
}
