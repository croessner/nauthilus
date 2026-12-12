// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"bytes"
	"context"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/assert"
)

// TestWebAuthnLoginRequiresUserVerificationOnDemand pins that a ceremony which must prove user verification asks
// the browser for it and stores the requirement, even when the configured default is only "preferred".
func TestWebAuthnLoginRequiresUserVerificationOnDemand(t *testing.T) {
	useTestWebAuthn(t)

	user := newTestWebAuthnAuthenticator(t).user()

	for _, required := range []bool{false, true} {
		options, sessionData, err := beginWebAuthnLoginOptions(context.Background(), user, webAuthnLoginOptions(required)...)
		requireNoError(t, err)

		want := protocol.VerificationPreferred
		if required {
			want = protocol.VerificationRequired
		}

		assert.Equal(t, want, options.Response.UserVerification)
		assert.Equal(t, want, sessionData.UserVerification)
	}
}

// TestWebAuthnLoginRejectsAssertionWithoutUserVerification pins that a required user verification rejects an
// assertion whose authenticator did not verify the user.
func TestWebAuthnLoginRejectsAssertionWithoutUserVerification(t *testing.T) {
	useTestWebAuthn(t)

	authenticator := newTestWebAuthnAuthenticator(t)
	user := authenticator.user()

	_, sessionData, err := beginWebAuthnLoginOptions(context.Background(), user, webAuthnLoginOptions(true)...)
	requireNoError(t, err)

	body := authenticator.assertionWithFlags(t, user, sessionData, `{}`, protocol.FlagUserPresent)

	_, err = verifyWebAuthnLoginResponse(context.Background(), user, sessionData, bytes.NewReader(body))
	assert.Error(t, err, "an assertion without user verification passed a required ceremony")
}

// TestWebAuthnLoginAcceptsUserVerificationOfKeyEnrolledWithoutIt reproduces a rejected passwordless step-up: a key
// whose stored flags never recorded user verification proves it in this assertion. The check must follow the
// ceremony requirement go-webauthn enforced, not the stored verification latch of the credential.
func TestWebAuthnLoginAcceptsUserVerificationOfKeyEnrolledWithoutIt(t *testing.T) {
	useTestWebAuthn(t)

	authenticator := newTestWebAuthnAuthenticator(t)
	user := authenticator.user()

	_, sessionData, err := beginWebAuthnLoginOptions(context.Background(), user, webAuthnLoginOptions(true)...)
	requireNoError(t, err)

	body := authenticator.assertion(t, user, sessionData, `{}`)

	credential, err := verifyWebAuthnLoginResponse(context.Background(), user, sessionData, bytes.NewReader(body))
	if !assert.NoError(t, err, webAuthnErrorDetail(err)) {
		return
	}

	assert.False(t, credential.Flags.UserVerified, "fixture must keep the stored latch unset")
	assert.True(t, webAuthnUserVerificationSatisfied(sessionData, true))
}

// TestWebAuthnUserVerificationSatisfied pins that a required verification needs a ceremony that stored it.
func TestWebAuthnUserVerificationSatisfied(t *testing.T) {
	requiredSession := &webauthn.SessionData{UserVerification: protocol.VerificationRequired}
	preferredSession := &webauthn.SessionData{UserVerification: protocol.VerificationPreferred}

	cases := []struct {
		session  *webauthn.SessionData
		name     string
		required bool
		want     bool
	}{
		{name: "not required", session: preferredSession, want: true},
		{name: "required and asked", session: requiredSession, required: true, want: true},
		{name: "required but ceremony did not ask", session: preferredSession, required: true},
		{name: "required without ceremony", required: true},
	}

	for _, tc := range cases {
		if got := webAuthnUserVerificationSatisfied(tc.session, tc.required); got != tc.want {
			t.Errorf("%s: webAuthnUserVerificationSatisfied() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
