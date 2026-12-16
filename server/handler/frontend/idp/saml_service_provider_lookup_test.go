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

package idp

import (
	"log/slog"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	serveridp "github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp/managedsptest"
)

// TestServiceProviderReadersMatchTheEntityIDAlike covers the readers that compared an entity ID as text while
// the login compares it normalized: the name a page shows and the certificate a signed logout request is
// checked with find the service provider by every spelling the login accepts.
func TestServiceProviderReadersMatchTheEntityIDAlike(t *testing.T) {
	_, _, certificatePEM := mustGenerateRSACertificate(t, "sp.example.test")
	configured := &config.FileSettings{IDP: &config.IDPSection{SAML2: config.SAML2Config{
		Enabled: true,
		ServiceProviders: []config.SAML2ServiceProvider{{
			Name: "Wiki", EntityID: "https://sp.example.test/metadata/", ACSURL: "https://sp.example.test/acs",
			Cert: string(certificatePEM),
		}},
	}}}
	dependencies := &deps.Deps{Cfg: configured, Logger: slog.Default()}
	spelling := "https://SP.example.test/metadata"

	if _, found := dependencies.FindServiceProvider(spelling); !found {
		t.Fatal("the lookup of the login does not find the service provider by another spelling")
	}

	name := resolveIDPClientName(basePageSessionData{
		flowType: definitions.ProtoSAML, samlEntityID: spelling, serviceProvider: dependencies.FindServiceProvider,
	})
	if name != "Wiki" {
		t.Errorf("the page names the service provider %q, want Wiki", name)
	}

	handler := &SAMLHandler{deps: dependencies}

	certificates, found, err := handler.resolveConfiguredLogoutRequestSigningCerts(spelling)
	if err != nil || !found || len(certificates) != 1 {
		t.Errorf("the certificate of a logout request = %d, %v, %v; want the configured one", len(certificates), found, err)
	}
}

// TestAManagedServiceProviderServesTheSAMLPaths creates a managed service provider and reads it through the
// paths of a login and a logout: the metadata the SAML library takes carries its ACS URL and its inline
// certificate, the page names it, and a signed logout request is checked with its certificate.
func TestAManagedServiceProviderServesTheSAMLPaths(t *testing.T) {
	_, _, certificatePEM := mustGenerateRSACertificate(t, "sp.example.test")
	configured := managedsptest.Config()
	service, store := managedsptest.Start(t, configured, nil)

	resource := managedsptest.Resource()
	resource.Cert, resource.LogoutRequestsSigned = string(certificatePEM), true
	managedsptest.Create(t, service, store, resource)

	dependencies := &deps.Deps{Cfg: configured, Logger: slog.Default(), ManagedServiceProviders: service}
	handler := NewSAMLHandler(dependencies, serveridp.NewNauthilusIDP(dependencies))
	spelling := "HTTPS://sp.example.test/saml/metadata/"

	metadata, err := handler.GetServiceProvider(nil, spelling)
	if err != nil || len(metadata.SPSSODescriptors) != 1 {
		t.Fatalf("metadata = %+v, %v", metadata, err)
	}

	descriptor := metadata.SPSSODescriptors[0]
	if descriptor.AssertionConsumerServices[0].Location != managedsptest.ACSURL || len(descriptor.KeyDescriptors) != 1 {
		t.Fatalf("the metadata of the managed service provider = %+v", descriptor)
	}

	name := resolveIDPClientName(basePageSessionData{
		flowType: definitions.ProtoSAML, samlEntityID: spelling, serviceProvider: dependencies.FindServiceProvider,
	})
	if name != resource.Name {
		t.Errorf("the page names the service provider %q, want %q", name, resource.Name)
	}

	certificates, found, err := handler.resolveConfiguredLogoutRequestSigningCerts(spelling)
	if err != nil || !found || len(certificates) != 1 {
		t.Errorf("the certificate of a logout request = %d, %v, %v; want the managed one", len(certificates), found, err)
	}

	if !handler.logoutRequestSignatureRequired(spelling) {
		t.Error("a logout request of the managed service provider needs no signature")
	}
}
