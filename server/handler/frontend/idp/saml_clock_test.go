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

package idp

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	slodomain "github.com/croessner/nauthilus/v4/server/idp/slo"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
)

// TestNewSAMLHandlerUsesRealSAMLClock proves production handlers read the real system time.
func TestNewSAMLHandlerUsesRealSAMLClock(t *testing.T) {
	handler := NewSAMLHandler(&deps.Deps{Cfg: &mockSAMLCfg{}}, nil)

	if !assert.NotNil(t, handler.clock) {
		t.FailNow()
	}

	assert.WithinDuration(t, time.Now().UTC(), handler.samlNow(), time.Minute)
	assert.Equal(t, time.UTC, handler.samlNow().Location())
	assert.WithinDuration(t, time.Now().UTC(), (*SAMLHandler)(nil).samlNow(), time.Minute)
}

// TestSAMLHandlerClockDrivesSLOTimestampsAndChecks proves the handler clock, not a package-level global,
// stamps outbound SLO messages, bounds inbound IssueInstant checks and is handed to the SAML identity provider.
func TestSAMLHandlerClockDrivesSLOTimestampsAndChecks(t *testing.T) {
	fixed := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	handler := newSAMLClockTestHandler(t)
	handler.clock = dsig.NewFakeClockAt(fixed)

	assert.Equal(t, fixed, handler.samlNow())

	idpObj, err := handler.getSAMLIDP()
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	assert.Same(t, handler.clock, idpObj.Clock)

	request := handler.newSLOFanoutLogoutRequest(
		"id-clock", "https://sp.example.com/saml/slo", "https://sp.example.com/saml/metadata",
		"alice@example.com", slodomain.ParticipantSession{}, idpObj,
	)
	assert.Equal(t, fixed, request.IssueInstant)

	response := &saml.LogoutResponse{
		ID:           "id-clock-response",
		InResponseTo: "id-clock",
		Version:      samlProtocolVersion,
		IssueInstant: time.Now().UTC(),
		Destination:  "https://auth.example.com/saml/slo",
		Issuer:       &saml.Issuer{Value: "https://sp.example.com/saml/metadata"},
		Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
	}

	assert.ErrorContains(t, handler.validateInboundLogoutResponseProtocol(response), "IssueInstant is too old")

	response.IssueInstant = fixed
	assert.NoError(t, handler.validateInboundLogoutResponseProtocol(response))
}

// newSAMLClockTestHandler builds a handler with a generated IdP signing key pair.
func newSAMLClockTestHandler(t *testing.T) *SAMLHandler {
	t.Helper()

	key, _, certPEM := mustGenerateRSACertificate(t, "auth.example.com")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	return NewSAMLHandler(&deps.Deps{
		Cfg: &mockSAMLCfg{
			entityID:    "https://auth.example.com/saml/metadata",
			certificate: string(certPEM),
			key:         string(keyPEM),
		},
	}, nil)
}
