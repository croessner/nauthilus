// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
)

const (
	testWebAuthnRPID   = "login.example.test"
	testWebAuthnOrigin = "https://login.example.test"
)

// testWebAuthnAuthenticator signs assertions for one Ed25519 credential, like a security key would.
type testWebAuthnAuthenticator struct {
	privateKey   ed25519.PrivateKey
	credentialID []byte
	publicKey    []byte
}

// newTestWebAuthnAuthenticator creates a fresh Ed25519 credential with its COSE public key.
func newTestWebAuthnAuthenticator(t *testing.T) *testWebAuthnAuthenticator {
	t.Helper()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)

	cosePublicKey, err := webauthncbor.Marshal(webauthncose.OKPPublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{
			KeyType:   int64(webauthncose.OctetKey),
			Algorithm: int64(webauthncose.AlgEdDSA),
		},
		Curve:  int64(webauthncose.Ed25519),
		XCoord: publicKey,
	})
	requireNoError(t, err)

	return &testWebAuthnAuthenticator{
		privateKey:   privateKey,
		credentialID: []byte("test-security-key"),
		publicKey:    cosePublicKey,
	}
}

// user returns a backend user that owns the authenticator's credential.
func (a *testWebAuthnAuthenticator) user() *backend.User {
	return &backend.User{
		ID:   "user-id",
		Name: "alice",
		Credentials: []mfa.PersistentCredential{{
			Credential: webauthn.Credential{
				ID:              a.credentialID,
				PublicKey:       a.publicKey,
				AttestationType: "none",
			},
		}},
	}
}

// assertion builds a signed assertion response body for the session challenge with the given client outputs; the
// authenticator reports user presence and user verification.
func (a *testWebAuthnAuthenticator) assertion(
	t *testing.T,
	user *backend.User,
	sessionData *webauthn.SessionData,
	clientExtensionResults string,
) []byte {
	t.Helper()

	return a.assertionWithFlags(
		t, user, sessionData, clientExtensionResults, protocol.FlagUserPresent|protocol.FlagUserVerified,
	)
}

// assertionWithFlags builds a signed assertion response body with the given authenticator data flags.
func (a *testWebAuthnAuthenticator) assertionWithFlags(
	t *testing.T,
	user *backend.User,
	sessionData *webauthn.SessionData,
	clientExtensionResults string,
	flags protocol.AuthenticatorFlags,
) []byte {
	t.Helper()

	clientDataJSON, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   sessionData.Challenge,
		"origin":      testWebAuthnOrigin,
		"crossOrigin": false,
	})
	requireNoError(t, err)

	rpIDHash := sha256.Sum256([]byte(testWebAuthnRPID))
	authenticatorData := append(rpIDHash[:], byte(flags))
	authenticatorData = binary.BigEndian.AppendUint32(authenticatorData, 1)

	clientDataHash := sha256.Sum256(clientDataJSON)
	signature := ed25519.Sign(a.privateKey, append(bytes.Clone(authenticatorData), clientDataHash[:]...))

	encode := base64.RawURLEncoding.EncodeToString
	body, err := json.Marshal(map[string]any{
		"id":    encode(a.credentialID),
		"rawId": encode(a.credentialID),
		"type":  "public-key",
		"response": map[string]string{
			"authenticatorData": encode(authenticatorData),
			"clientDataJSON":    encode(clientDataJSON),
			"signature":         encode(signature),
			"userHandle":        encode(user.WebAuthnID()),
		},
		"clientExtensionResults": json.RawMessage(clientExtensionResults),
	})
	requireNoError(t, err)

	return body
}

// attestation builds a registration response body with a "none" attestation of the authenticator's credential for
// challenge, wrapped with a device name like the registration page sends it.
func (a *testWebAuthnAuthenticator) attestation(t *testing.T, challenge string) []byte {
	t.Helper()

	clientDataJSON, err := json.Marshal(map[string]any{
		"type": "webauthn.create", "challenge": challenge, "origin": testWebAuthnOrigin, "crossOrigin": false,
	})
	requireNoError(t, err)

	rpIDHash := sha256.Sum256([]byte(testWebAuthnRPID))
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified | protocol.FlagAttestedCredentialData
	authenticatorData := append(rpIDHash[:], byte(flags))
	authenticatorData = binary.BigEndian.AppendUint32(authenticatorData, 0)
	authenticatorData = append(authenticatorData, make([]byte, 16)...)
	authenticatorData = binary.BigEndian.AppendUint16(authenticatorData, uint16(len(a.credentialID)))
	authenticatorData = append(append(authenticatorData, a.credentialID...), a.publicKey...)

	attestationObject, err := webauthncbor.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": authenticatorData,
	})
	requireNoError(t, err)

	encode := base64.RawURLEncoding.EncodeToString
	credential, err := json.Marshal(map[string]any{
		"id": encode(a.credentialID), "rawId": encode(a.credentialID), "type": "public-key",
		"response": map[string]string{
			"clientDataJSON": encode(clientDataJSON), "attestationObject": encode(attestationObject),
		},
		"clientExtensionResults": map[string]any{},
	})
	requireNoError(t, err)

	body, err := json.Marshal(map[string]any{"name": "test key", "credential": json.RawMessage(credential)})
	requireNoError(t, err)

	return body
}

// useTestWebAuthn installs a relying party for the test origin and restores the previous one afterwards.
func useTestWebAuthn(t *testing.T) {
	t.Helper()

	useTestWebAuthnParties(t, &config.IDPSection{}, map[string]string{config.DefaultTenantName: testWebAuthnRPID})
}

// TestVerifyWebAuthnLoginResponseToleratesUnsolicitedAppIDOutput reproduces the Safari 27 login failure: the browser
// returns an "appid" client extension output the relying party never requested, which go-webauthn rejects.
func TestVerifyWebAuthnLoginResponseToleratesUnsolicitedAppIDOutput(t *testing.T) {
	useTestWebAuthn(t)

	authenticator := newTestWebAuthnAuthenticator(t)

	for _, testCase := range []struct {
		name                   string
		clientExtensionResults string
		wantErr                string
	}{
		{name: "no outputs", clientExtensionResults: `{}`},
		{name: "unsolicited appid false", clientExtensionResults: `{"appid":false}`},
		{name: "unsolicited appid true", clientExtensionResults: `{"appid":true}`},
		{name: "unsolicited appid null", clientExtensionResults: `{"appid":null}`},
		{name: "unsolicited appid case variant", clientExtensionResults: `{"AppID":false}`},
		{
			name:                   "other unsolicited output stays rejected",
			clientExtensionResults: `{"appid":false,"credProps":{"rk":true}}`,
			wantErr:                `Client returned the "credProps" extension output which was not requested`,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			user := authenticator.user()

			_, sessionData, err := beginWebAuthnLoginOptions(context.Background(), user)
			requireNoError(t, err)

			body := authenticator.assertion(t, user, sessionData, testCase.clientExtensionResults)

			credential, err := verifyWebAuthnLoginResponse(context.Background(), user, sessionData, bytes.NewReader(body))
			if testCase.wantErr != "" {
				assert.Error(t, err)
				assert.Contains(t, webAuthnErrorDetail(err), testCase.wantErr)

				return
			}

			if !assert.NoError(t, err, webAuthnErrorDetail(err)) {
				return
			}

			assert.Equal(t, authenticator.credentialID, credential.ID)
			assert.Equal(t, uint32(1), credential.Authenticator.SignCount)
		})
	}
}

// requireNoError stops the test on a setup failure.
func requireNoError(t *testing.T, err error) {
	t.Helper()

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestFinishWebAuthnLoginAssertionHidesVerificationDetails reproduces the raw go-webauthn error text that reached the
// browser after a rejected assertion: the browser must get the generic message, the detail stays in the log.
func TestFinishWebAuthnLoginAssertionHidesVerificationDetails(t *testing.T) {
	useTestWebAuthn(t)

	authenticator := newTestWebAuthnAuthenticator(t)
	user := authenticator.user()

	_, sessionData, err := beginWebAuthnLoginOptions(context.Background(), user)
	requireNoError(t, err)

	body := authenticator.assertion(t, user, sessionData, `{"credProps":{"rk":true}}`)

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/login/webauthn/finish", bytes.NewReader(body))

	failures := stats.GetMetrics().GetIdpMfaOperationsTotal().WithLabelValues("login", "webauthn", "fail")
	before := testutil.ToFloat64(failures)

	_, rejection := finishWebAuthnLoginAssertion(ctx, nil, user, sessionData, nil)

	assert.ErrorIs(t, rejection, ErrWebAuthnAssertionRejected)
	assert.Equal(t, before, testutil.ToFloat64(failures), "the caller counts the attempt once, with its method")
	assert.False(t, ctx.Writer.Written(), "the rejection answer belongs to the caller")

	AnswerRejectedWebAuthnLogin(ctx, AuthDeps{})

	assert.Equal(t, http.StatusBadRequest, recorder.Code)
	assert.Equal(t, webAuthnLoginRejectedMessage, recorder.Body.String())
	assert.NotContains(t, recorder.Body.String(), "credProps")
}

// TestWebAuthnErrorDetail covers the log text of go-webauthn protocol errors, whose Error method omits DevInfo.
func TestWebAuthnErrorDetail(t *testing.T) {
	for _, testCase := range []struct {
		err  error
		name string
		want string
	}{
		{name: "nil error", err: nil, want: ""},
		{name: "plain error", err: errors.New("broken body"), want: "broken body"},
		{
			name: "protocol error with info",
			err:  protocol.ErrBadRequest.WithDetails("Error validating the client extension outputs").WithInfo("appid"),
			want: "Error validating the client extension outputs: appid",
		},
		{
			name: "protocol error without info",
			err:  protocol.ErrBadRequest.WithDetails("Error validating origin"),
			want: "Error validating origin",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			assert.Equal(t, testCase.want, webAuthnErrorDetail(testCase.err))
		})
	}
}

// TestDropUnsolicitedAppIDOutputs covers the AppID filter for both ceremonies, including requested AppID outputs.
func TestDropUnsolicitedAppIDOutputs(t *testing.T) {
	appIDRequested := protocol.SessionExtensions{
		Requested: []string{protocol.ExtensionAppID, protocol.ExtensionAppIDExclude},
	}

	for _, testCase := range []struct {
		requested protocol.SessionExtensions
		name      string
		response  string
		want      string
	}{
		{
			name:     "unsolicited appid is dropped",
			response: `{"id":"x","clientExtensionResults":{"appid":false,"credProps":{"rk":true}}}`,
			want:     `{"id":"x","clientExtensionResults":{"credProps":{"rk":true}}}`,
		},
		{
			name:     "unsolicited appidExclude is dropped on registration",
			response: `{"id":"x","clientExtensionResults":{"appidExclude":false}}`,
			want:     `{"id":"x","clientExtensionResults":{}}`,
		},
		{
			name:      "requested AppID outputs are kept",
			requested: appIDRequested,
			response:  `{"id":"x","clientExtensionResults":{"appid":true,"appidExclude":false}}`,
			want:      `{"id":"x","clientExtensionResults":{"appid":true,"appidExclude":false}}`,
		},
		{
			name:     "response without AppID outputs is unchanged",
			response: `{"id":"x","clientExtensionResults":{"credProps":{"rk":true}}}`,
			want:     `{"id":"x","clientExtensionResults":{"credProps":{"rk":true}}}`,
		},
		{name: "non-object body is unchanged", response: `[1,2]`, want: `[1,2]`},
		{name: "null outputs are unchanged", response: `{"clientExtensionResults":null}`, want: `{"clientExtensionResults":null}`},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			got := dropUnsolicitedAppIDOutputs([]byte(testCase.response), testCase.requested)

			assert.JSONEq(t, testCase.want, string(got))
		})
	}
}
