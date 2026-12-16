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

package managedsp

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

const (
	// maxEntityIDBytes is the bound SAML core sets on an entity ID.
	maxEntityIDBytes = 1024

	// maxCertBytes bounds the certificate of a service provider.
	maxCertBytes = 16 * 1024

	fieldCert              = "cert"
	pemCertificateType     = "CERTIFICATE"
	fieldACSURL            = "acs_url"
	fieldAllowedAttributes = "allowed_attributes"
)

// Check reports every rule a resource breaks. It needs nothing but the resource and the rules of the tenant,
// so the instance that writes a record and every instance that reads it reach the same verdict.
func (r *Rules) Check(id string, resource *Resource) []managedresource.FieldError {
	var found managedresource.Findings

	checkEntityID(id, resource.EntityID, &found)
	managedresource.CheckName(resource.Name, &found)
	r.checkURLs(resource, &found)
	checkCertificate(resource, &found)
	r.checkAttributes(resource.AllowedAttributes, &found)
	r.checkMFA(resource, &found)

	return found
}

// checkEntityID requires an absolute URI within the bound of SAML core, written without surrounding space, that
// names the record it is stored under.
func checkEntityID(id, entityID string, found *managedresource.Findings) {
	parsed, err := url.Parse(entityID)

	switch {
	case entityID == "":
		found.Add(FieldEntityID, "is missing")
	case len(entityID) > maxEntityIDBytes || strings.ContainsFunc(entityID, unicode.IsSpace) || strings.ContainsFunc(entityID, unicode.IsControl):
		found.Add(FieldEntityID, fmt.Sprintf("must be at most %d bytes without space or control characters", maxEntityIDBytes))
	case err != nil || parsed.Scheme == "":
		found.Add(FieldEntityID, "must be an absolute URI")
	case ID(entityID) != id:
		found.Add(FieldEntityID, "must name the service provider the request names")
	}
}

// checkURLs requires an assertion consumer service URL and bounds every URL a login or a logout sends a browser
// to or requests. A back-channel logout URL makes the server send a request, so it needs a pattern of its own
// and is refused without one.
func (r *Rules) checkURLs(resource *Resource, found *managedresource.Findings) {
	if resource.ACSURL == "" {
		found.Add(fieldACSURL, "is missing")
	}

	for _, field := range []struct {
		name     string
		value    string
		patterns []config.OIDCRedirectURIPattern
	}{
		{fieldACSURL, resource.ACSURL, r.acs},
		{"slo_url", resource.SLOURL, r.logout},
		{"logout_redirect_uri", resource.LogoutRedirectURI, r.logout},
		{"slo_back_channel_url", resource.SLOBackChannelURL, r.backchannel},
	} {
		if field.value == "" {
			continue
		}

		if err := managedresource.CheckURI(field.value, field.patterns, managedresource.HTTPSForm); err != nil {
			found.Add(field.name, err.Error())
		}
	}
}

// checkCertificate requires a certificate for every kind of message the service provider signs, and admits
// nothing but one PEM certificate, so that a private key pasted along with it is never stored.
func checkCertificate(resource *Resource, found *managedresource.Findings) {
	probe := &config.SAML2ServiceProvider{
		AuthnRequestsSigned:   resource.AuthnRequestsSigned,
		LogoutRequestsSigned:  &resource.LogoutRequestsSigned,
		LogoutResponsesSigned: &resource.LogoutResponsesSigned,
	}

	if resource.Cert == "" {
		if signed := probe.SignedMessages(); len(signed) > 0 {
			found.Add(fieldCert, "is required when "+signed[0].Setting+" is set")
		}

		return
	}

	if len(resource.Cert) > maxCertBytes || !isOneCertificate(resource.Cert) {
		found.Add(fieldCert, fmt.Sprintf("must be one PEM certificate of at most %d bytes", maxCertBytes))
	}
}

// isOneCertificate reports whether a text is exactly one PEM block of the type CERTIFICATE, a certificate that
// parses, with nothing but white space around it.
func isOneCertificate(text string) bool {
	if _, ok := managedresource.OnePEMBlock(text, pemCertificateType); !ok {
		return false
	}

	return config.ValidateSAMLCertificate(text) == nil
}

// checkAttributes admits only attributes of the list of the file, each once. A list longer than that of the
// file breaks the rule whatever it holds, so it is refused before its entries are compared, which keeps the
// work of a check bounded by the list of the file.
func (r *Rules) checkAttributes(attributes []string, found *managedresource.Findings) {
	if len(attributes) > len(r.attributes) {
		found.Add(fieldAllowedAttributes, fmt.Sprintf("must list at most the %d attributes the configuration allows", len(r.attributes)))

		return
	}

	seen := make(map[string]bool, len(attributes))

	for index, attribute := range attributes {
		path := fmt.Sprintf("%s[%d]", fieldAllowedAttributes, index)

		switch {
		case seen[attribute]:
			found.Add(path, managedresource.DetailDuplicate)
		case !r.allowed[attribute]:
			found.Add(path, "lies outside the attributes the configuration allows")
		}

		seen[attribute] = true
	}
}

// checkMFA applies the MFA rules of the service providers of the file.
func (r *Rules) checkMFA(resource *Resource, found *managedresource.Findings) {
	probe := &config.SAML2ServiceProvider{
		RequireMFA: resource.RequireMFA, SupportedMFA: resource.SupportedMFA, RequiredMFALevel: resource.RequiredMFALevel,
	}

	if err := r.section.ValidateServiceProviderMFA("", probe); err != nil {
		*found = append(*found, managedresource.MFAFinding(err))
	}
}
