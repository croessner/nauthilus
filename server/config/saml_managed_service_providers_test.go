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
	"testing"
	"time"
)

// managedServiceProviderSettings returns file settings whose managed service providers are switched on with the
// given bounds.
func managedServiceProviderSettings(managed SAMLManagedServiceProvidersConfig) *FileSettings {
	managed.Enabled = true

	return &FileSettings{
		Storage: &StorageSection{Etcd: EtcdSection{Endpoints: []string{"etcd-0:2379"}}},
		IDP: &IDPSection{SAML2: SAML2Config{
			Enabled:                 true,
			EntityID:                "https://idp.example.com/saml",
			ManagedServiceProviders: managed,
		}},
	}
}

// TestManagedServiceProviderSettingsValidation pins what the bounds of managed service providers refuse.
func TestManagedServiceProviderSettingsValidation(t *testing.T) {
	acs := []string{"https://*.example.com/saml/acs"}
	attributes := []string{"mail", "displayName"}

	tests := map[string]struct {
		managed SAMLManagedServiceProvidersConfig
		change  func(*FileSettings)
		want    string
	}{
		"valid":                  {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs, AllowedAttributes: attributes}},
		"valid with every bound": {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs, AllowedAttributes: attributes, AllowedLogoutURLs: acs, AllowedBackchannelLogoutURLs: acs, DeletionGracePeriod: time.Hour}},
		"no ACS pattern":         {managed: SAMLManagedServiceProvidersConfig{AllowedAttributes: attributes}, want: "allowed_acs_urls' must list at least one pattern"},
		"no attribute":           {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs}, want: "allowed_attributes' must list at least one attribute"},
		"broken ACS pattern":     {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: []string{"https://*/acs"}, AllowedAttributes: attributes}, want: "allowed_acs_urls[0]"},
		"broken logout pattern":  {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs, AllowedAttributes: attributes, AllowedLogoutURLs: []string{"nothing"}}, want: "allowed_logout_urls[0]"},
		"broken backchannel":     {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs, AllowedAttributes: attributes, AllowedBackchannelLogoutURLs: []string{"nothing"}}, want: "allowed_backchannel_logout_urls[0]"},
		"negative grace":         {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs, AllowedAttributes: attributes, DeletionGracePeriod: -time.Second}, want: "deletion_grace_period' must not be negative"},
		"short grace":            {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs, AllowedAttributes: attributes, DeletionGracePeriod: 10 * time.Minute}, want: "deletion_grace_period' must be at least 11m0s"},
		"without the store":      {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs, AllowedAttributes: attributes}, change: func(f *FileSettings) { f.Storage = nil }, want: "needs the managed resource store"},
		"without the provider":   {managed: SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs, AllowedAttributes: attributes}, change: func(f *FileSettings) { f.IDP.SAML2.Enabled = false }, want: "identity.saml.enabled"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			settings := managedServiceProviderSettings(test.managed)
			if test.change != nil {
				test.change(settings)
			}

			assertValidationOutcome(t, settings.validateIDPSAMLManagedServiceProviders(), test.want)
		})
	}

	off := managedServiceProviderSettings(SAMLManagedServiceProvidersConfig{})
	off.IDP.SAML2.ManagedServiceProviders.Enabled = false

	assertValidationOutcome(t, off.validateIDPSAMLManagedServiceProviders(), "")
}

// TestManagedServiceProviderLogoutPatternsFallBackToACS pins that the logout bound is the ACS bound unless the
// file names one of its own.
func TestManagedServiceProviderLogoutPatternsFallBackToACS(t *testing.T) {
	acs := []string{"https://sp.example.com/acs"}
	logout := []string{"https://sp.example.com/logout"}

	if got := (SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs}).GetLogoutURLPatterns(); len(got) != 1 || got[0] != acs[0] {
		t.Fatalf("logout patterns without a bound of their own = %v", got)
	}

	if got := (SAMLManagedServiceProvidersConfig{AllowedACSURLs: acs, AllowedLogoutURLs: logout}).GetLogoutURLPatterns(); len(got) != 1 || got[0] != logout[0] {
		t.Fatalf("logout patterns with a bound of their own = %v", got)
	}

	if got := (SAMLManagedServiceProvidersConfig{}).GetDeletionGracePeriod(); got != 15*time.Minute {
		t.Fatalf("default grace period = %s", got)
	}
}
