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
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

const (
	samlManagedServiceProvidersPath = "identity.saml.managed_service_providers."

	samlManagedKeyAllowedACSURLs      = "allowed_acs_urls"
	samlManagedKeyAllowedAttributes   = "allowed_attributes"
	samlManagedKeyDeletionGracePeriod = "deletion_grace_period"
)

// SAMLManagedServiceProvidersConfig switches managed SAML service providers on for one identity section and
// bounds what the management API may create there. The bounds are file-owned on purpose: a credential that may
// write service providers must not be able to widen them.
type SAMLManagedServiceProvidersConfig struct {
	// AllowedACSURLs lists the patterns an assertion consumer service URL of a managed service provider has to
	// lie within.
	AllowedACSURLs []string `mapstructure:"allowed_acs_urls"`
	// AllowedLogoutURLs lists the patterns for single logout URLs and logout redirect URIs, which a browser is
	// sent to. Without it the patterns of AllowedACSURLs apply.
	AllowedLogoutURLs []string `mapstructure:"allowed_logout_urls"`
	// AllowedBackchannelLogoutURLs lists the patterns for back-channel logout URLs, which make the server send
	// requests. Without it no managed service provider may carry one.
	AllowedBackchannelLogoutURLs []string `mapstructure:"allowed_backchannel_logout_urls"`
	// AllowedAttributes lists the attributes a managed service provider may receive. A service provider names a
	// part of them or receives them all; it cannot bring others, because an attribute releases backend data.
	AllowedAttributes []string `mapstructure:"allowed_attributes"`
	// DeletionGracePeriod is how long the entity ID of a deleted service provider stays unusable.
	DeletionGracePeriod time.Duration `mapstructure:"deletion_grace_period"`
	Enabled             bool          `mapstructure:"enabled"`
}

// GetDeletionGracePeriod returns how long the entity ID of a deleted service provider stays unusable.
func (c SAMLManagedServiceProvidersConfig) GetDeletionGracePeriod() time.Duration {
	return defaultDuration(c.DeletionGracePeriod, managedDefaultDeletionGracePeriod)
}

// GetLogoutURLPatterns returns the pattern texts for single logout URLs and logout redirect URIs.
func (c SAMLManagedServiceProvidersConfig) GetLogoutURLPatterns() []string {
	if len(c.AllowedLogoutURLs) > 0 {
		return c.AllowedLogoutURLs
	}

	return c.AllowedACSURLs
}

// validateIDPSAMLManagedServiceProviders checks the switch and the bounds of managed service providers of one
// identity section.
func (f *FileSettings) validateIDPSAMLManagedServiceProviders() error {
	if f == nil || f.IDP == nil || !f.IDP.SAML2.ManagedServiceProviders.Enabled {
		return nil
	}

	managed := f.IDP.SAML2.ManagedServiceProviders

	if !f.IDP.SAML2.Enabled {
		return NewValidationProblem("identity.saml.enabled", "must be enabled when managed service providers are enabled")
	}

	if !f.GetEtcd().IsEnabled() {
		return NewValidationProblem(samlManagedServiceProvidersPath+"enabled", "needs the managed resource store: set storage.etcd.endpoints")
	}

	if len(managed.AllowedACSURLs) == 0 {
		return NewValidationProblem(samlManagedServiceProvidersPath+samlManagedKeyAllowedACSURLs, "must list at least one pattern")
	}

	// A service provider without a list of attributes receives every attribute, so the bound needs one.
	if len(managed.AllowedAttributes) == 0 {
		return NewValidationProblem(samlManagedServiceProvidersPath+samlManagedKeyAllowedAttributes, "must list at least one attribute")
	}

	for _, patterns := range []struct {
		key   string
		texts []string
	}{
		{samlManagedKeyAllowedACSURLs, managed.AllowedACSURLs},
		{"allowed_logout_urls", managed.AllowedLogoutURLs},
		{"allowed_backchannel_logout_urls", managed.AllowedBackchannelLogoutURLs},
	} {
		if err := validateOIDCRedirectPatterns(samlManagedServiceProvidersPath+patterns.key, patterns.texts); err != nil {
			return err
		}
	}

	return validateManagedDeletionGrace(samlManagedServiceProvidersPath+samlManagedKeyDeletionGracePeriod, managed.DeletionGracePeriod)
}

// validateManagedDeletionGrace refuses a negative grace period of a managed kind and one shorter than the
// shortest grace every managed kind keeps.
func validateManagedDeletionGrace(path string, configured time.Duration) error {
	if configured < 0 {
		return NewValidationProblem(path, "must not be negative")
	}

	if minimum := definitions.ManagedClientMinimumDeletionGrace; defaultDuration(configured, managedDefaultDeletionGracePeriod) < minimum {
		return NewValidationProblem(path, fmt.Sprintf("must be at least %s", minimum))
	}

	return nil
}
