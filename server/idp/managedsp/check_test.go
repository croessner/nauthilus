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

package managedsp_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp"
	"github.com/croessner/nauthilus/v4/server/idp/managedsp/managedsptest"
	"github.com/croessner/nauthilus/v4/server/testing/testpki"
)

// checkCase is one service provider held against the rules: valid, or refused for a field.
type checkCase struct {
	change func(resource *managedsp.Resource)
	name   string
	id     string
	field  string
}

// TestServiceProvidersAreHeldToTheBoundsOfTheFile pins every rule a managed service provider keeps, one field
// at a time, and that a refusal repeats no value of the record.
func TestServiceProvidersAreHeldToTheBoundsOfTheFile(t *testing.T) {
	material := testpki.NewSelfSigned(t)
	certificate := string(material.CertificatePEM)
	rules := managedsp.NewRuleSet(managedsptest.Config())[config.DefaultTenantName]

	for _, test := range checkCases(certificate, string(material.PrivateKeyPEM)) {
		t.Run(test.name, func(t *testing.T) {
			resource := managedsptest.Resource()
			test.change(&resource)

			id := test.id
			if id == "" {
				id = managedsp.ID(resource.EntityID)
			}

			found := rules.Check(id, &resource)
			if test.field == "" {
				if len(found) > 0 {
					t.Fatalf("a valid service provider is refused: %v", found)
				}

				return
			}

			if len(found) != 1 || found[0].Field != test.field {
				t.Fatalf("findings = %v; want one for %s", found, test.field)
			}

			for _, value := range []string{resource.EntityID, resource.ACSURL, resource.SLOBackChannelURL, "sms-code"} {
				if value != "" && strings.Contains(found[0].Detail, value) {
					t.Fatalf("the finding repeats a value: %v", found[0])
				}
			}
		})
	}
}

// checkCases are the cases of TestServiceProvidersAreHeldToTheBoundsOfTheFile.
func checkCases(certificate, privateKey string) []checkCase {
	return []checkCase{
		{name: "valid", change: func(*managedsp.Resource) {}},
		{name: "valid with every field", change: func(r *managedsp.Resource) {
			r.SLOURL, r.LogoutRedirectURI = "https://sp.example.test/saml/slo", "https://sp.example.test/"
			r.SLOBackChannelURL = "https://sp.example.test/saml/slo/back"
			r.Cert, r.AuthnRequestsSigned, r.LogoutRequestsSigned, r.LogoutResponsesSigned = certificate, true, true, true
			r.AllowedAttributes, r.RequireMFA, r.SupportedMFA = []string{"mail", "uid"}, []string{"totp"}, []string{"totp", "webauthn"}
		}},
		{name: "valid urn entity", change: func(r *managedsp.Resource) { r.EntityID = "urn:example:sp" }},
		{name: "no entity", field: managedsp.FieldEntityID, id: "x", change: func(r *managedsp.Resource) { r.EntityID = "" }},
		{name: "relative entity", field: managedsp.FieldEntityID, change: func(r *managedsp.Resource) { r.EntityID = "sp.example.test" }},
		{name: "entity with space", field: managedsp.FieldEntityID, change: func(r *managedsp.Resource) { r.EntityID += " " }},
		{name: "long entity", field: managedsp.FieldEntityID, change: func(r *managedsp.Resource) { r.EntityID += strings.Repeat("a", 1024) }},
		{name: "entity of another record", field: managedsp.FieldEntityID, id: managedsp.ID("urn:other"), change: func(*managedsp.Resource) {}},
		{name: "long name", field: "name", change: func(r *managedsp.Resource) { r.Name = strings.Repeat("n", 201) }},
		{name: "no acs", field: "acs_url", change: func(r *managedsp.Resource) { r.ACSURL = "" }},
		{name: "plain http acs", field: "acs_url", change: func(r *managedsp.Resource) { r.ACSURL = "http://sp.example.test/saml/acs" }},
		{name: "acs elsewhere", field: "acs_url", change: func(r *managedsp.Resource) { r.ACSURL = "https://unknown.example.test/acs" }},
		{name: "slo elsewhere", field: "slo_url", change: func(r *managedsp.Resource) { r.SLOURL = "https://unknown.example.test/slo" }},
		{name: "logout redirect elsewhere", field: "logout_redirect_uri", change: func(r *managedsp.Resource) {
			r.LogoutRedirectURI = "https://unknown.example.test/"
		}},
		{name: "back channel outside its patterns", field: "slo_back_channel_url", change: func(r *managedsp.Resource) {
			r.SLOBackChannelURL = "https://sp.example.test/saml/acs"
		}},
		{name: "signed without cert", field: "cert", change: func(r *managedsp.Resource) { r.LogoutResponsesSigned = true }},
		{name: "no certificate", field: "cert", change: func(r *managedsp.Resource) { r.Cert = "unknown" }},
		{name: "certificate with its key", field: "cert", change: func(r *managedsp.Resource) { r.Cert = certificate + privateKey }},
		{name: "key alone", field: "cert", change: func(r *managedsp.Resource) { r.Cert = privateKey }},
		{name: "more attributes than the file allows", field: "allowed_attributes", change: func(r *managedsp.Resource) {
			r.AllowedAttributes = append(slices.Clone(managedsptest.Attributes), "mail")
		}},
		{name: "text before the certificate", field: "cert", change: func(r *managedsp.Resource) { r.Cert = "notes\n" + certificate }},
		{name: "malformed block before the certificate", field: "cert", change: func(r *managedsp.Resource) {
			r.Cert = "-----BEGIN CERTIFICATE-----\n!!!\n" + certificate
		}},
		{name: "certificate under another label", field: "cert", change: func(r *managedsp.Resource) {
			r.Cert = strings.ReplaceAll(certificate, "CERTIFICATE", "TRUSTED CERTIFICATE")
		}},
		{name: "attribute outside the list", field: "allowed_attributes[1]", change: func(r *managedsp.Resource) {
			r.AllowedAttributes = []string{"mail", "unknown"}
		}},
		{name: "attribute twice", field: "allowed_attributes[1]", change: func(r *managedsp.Resource) {
			r.AllowedAttributes = []string{"mail", "mail"}
		}},
		{name: "unknown mfa method", field: "require_mfa", change: func(r *managedsp.Resource) { r.RequireMFA = []string{"sms-code"} }},
	}
}

// TestPlainHTTPIsRefusedWhereThePatternsAdmitIt pins that a service provider uses https for every URL, also
// when a pattern of the file would admit plain http.
func TestPlainHTTPIsRefusedWhereThePatternsAdmitIt(t *testing.T) {
	configured := managedsptest.Config()
	configured.IDP.SAML2.ManagedServiceProviders.AllowedACSURLs = []string{"http://sp.example.test/*", "https://sp.example.test/*"}
	rules := managedsp.NewRuleSet(configured)[config.DefaultTenantName]

	resource := managedsptest.Resource()
	resource.SLOURL = "http://sp.example.test/saml/slo"

	found := rules.Check(managedsp.ID(resource.EntityID), &resource)
	if len(found) != 1 || found[0].Field != "slo_url" {
		t.Fatalf("findings = %v; want one for slo_url", found)
	}
}

// TestEveryEntityIDSpellingNamesOneRecord pins that the record identifier follows the comparison of a login:
// spellings a login takes for one service provider share it, and other entity IDs do not.
func TestEveryEntityIDSpellingNamesOneRecord(t *testing.T) {
	id := managedsp.ID(managedsptest.EntityID)

	if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
		t.Fatalf("the record identifier %q is no hexadecimal SHA-256", id)
	}

	for _, same := range []string{"HTTPS://SP.Example.Test/saml/metadata", managedsptest.EntityID + "/", " " + managedsptest.EntityID} {
		if managedsp.ID(same) != id {
			t.Errorf("%q names another record", same)
		}
	}

	for _, other := range []string{"https://sp.example.test/saml/Metadata", "urn:example:sp", ""} {
		if managedsp.ID(other) == id {
			t.Errorf("%q names the record of %s", other, managedsptest.EntityID)
		}
	}

	if managedsp.ID("") != "" {
		t.Error("an empty entity ID names a record")
	}
}
