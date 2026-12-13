// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"bytes"
	stderrors "errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// newWebAuthnFailureAnswerState returns an auth state without any backend, so every credential write fails with the
// backend error, and a recorder that shows whether core wrote anything to the browser.
func newWebAuthnFailureAnswerState(t *testing.T) (*gin.Context, *httptest.ResponseRecorder, *AuthState) {
	t.Helper()

	gin.SetMode(gin.TestMode)

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/login/webauthn/finish", nil)

	deps := AuthDeps{Cfg: &config.FileSettings{Server: &config.ServerSection{}}, Logger: slog.New(slog.DiscardHandler)}
	authState := NewAuthStateFromContextWithDeps(ctx, deps).(*AuthState)

	return ctx, recorder, authState
}

// assertNoWebAuthnBrowserAnswer fails when core answered the browser through the request context the auth state
// captured; the handler answers persistence failures with a generic temporary error.
func assertNoWebAuthnBrowserAnswer(t *testing.T, ctx *gin.Context, recorder *httptest.ResponseRecorder) {
	t.Helper()

	if ctx.Writer.Written() || recorder.Body.Len() > 0 {
		t.Fatalf("core answered the browser: status %d, body %q", recorder.Code, recorder.Body.String())
	}
}

func TestWebAuthnLoginPersistenceFailureStaysOffTheBrowser(t *testing.T) {
	ctx, recorder, authState := newWebAuthnFailureAnswerState(t)
	stored := mfa.PersistentCredential{
		Credential: webauthn.Credential{ID: []byte("device-a"), Authenticator: webauthn.Authenticator{SignCount: 3}},
	}
	user := &backend.User{ID: "uid-1", Name: "alice", Credentials: []mfa.PersistentCredential{stored}}
	assertion := webAuthnLoginAssertion{
		credential: &webauthn.Credential{
			ID: []byte("device-a"), Authenticator: webauthn.Authenticator{SignCount: 4},
		},
		existingCredentials: user.Credentials,
	}

	err := persistWebAuthnLoginCredentialUpdate(authState, user, assertion)

	if !stderrors.Is(err, ErrWebAuthnStateUnavailable) || !stderrors.Is(err, errors.ErrUnknownDatabaseBackend) {
		t.Fatalf("persistWebAuthnLoginCredentialUpdate() error = %v, want state unavailable wrapping the backend error", err)
	}

	assertNoWebAuthnBrowserAnswer(t, ctx, recorder)
}

func TestWebAuthnRegistrationPersistenceFailureStaysOffTheBrowser(t *testing.T) {
	ctx, recorder, authState := newWebAuthnFailureAnswerState(t)
	credential := &mfa.PersistentCredential{Credential: webauthn.Credential{ID: []byte("device-new")}}

	err := persistRegistrationCredential(authState, credential)

	if !stderrors.Is(err, errors.ErrUnknownDatabaseBackend) {
		t.Fatalf("persistRegistrationCredential() error = %v, want the backend error", err)
	}

	assertNoWebAuthnBrowserAnswer(t, ctx, recorder)
}

func TestRejectedWebAuthnAssertionCarriesItsReasonToTheCaller(t *testing.T) {
	err := rejectedWebAuthnAssertion("WebAuthn sign count rollback detected")

	if !stderrors.Is(err, ErrWebAuthnAssertionRejected) {
		t.Fatalf("rejectedWebAuthnAssertion() = %v, want ErrWebAuthnAssertionRejected", err)
	}

	if !strings.Contains(err.Error(), "sign count rollback") {
		t.Fatalf("rejectedWebAuthnAssertion() = %q, want the verification reason for the caller's log", err)
	}
}

// TestRejectedWebAuthnRegistrationCarriesItsCauseToTheCaller pins that a rejected registration keeps a loggable cause
// for every error kind: the details and developer information of a protocol error, the text of any other error.
func TestRejectedWebAuthnRegistrationCarriesItsCauseToTheCaller(t *testing.T) {
	cases := map[string]struct {
		err  error
		want string
	}{
		"protocol error": {
			err:  &protocol.Error{Type: "verification_error", Details: "Error validating challenge", DevInfo: "challenge mismatch"},
			want: "Error validating challenge: challenge mismatch",
		},
		"body read error": {err: stderrors.New("unexpected EOF"), want: "unexpected EOF"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := rejectedWebAuthnRegistration(tc.err)
			if !stderrors.Is(err, ErrWebAuthnRegistrationRejected) || !strings.HasSuffix(err.Error(), ": "+tc.want) {
				t.Fatalf("rejectedWebAuthnRegistration() = %v, want ErrWebAuthnRegistrationRejected with %q", err, tc.want)
			}
		})
	}

	if err := rejectedWebAuthnRegistration(nil); err != nil {
		t.Fatalf("rejectedWebAuthnRegistration(nil) = %v, want nil", err)
	}
}

// TestCompleteCanonicalWebAuthnRegistrationLeavesRejectionsToTheCaller pins that a registration the relying party
// rejects returns a rejected registration and writes nothing, so the handler answers with the generic message. The
// matching challenge is the control: the same response then verifies and fails only at the credential write.
func TestCompleteCanonicalWebAuthnRegistrationLeavesRejectionsToTheCaller(t *testing.T) {
	idpCfg := &config.IDPSection{}
	idpCfg.WebAuthn.RPDisplayName = "Nauthilus"
	useTestWebAuthnParties(t, idpCfg, map[string]string{config.DefaultTenantName: testWebAuthnRPID})

	cases := map[string]struct {
		challenge func(options *protocol.CredentialCreation) string
		rejected  bool
	}{
		"foreign challenge": {challenge: func(*protocol.CredentialCreation) string { return "Zm9yZWlnbi1jaGFsbGVuZ2U" }, rejected: true},
		"own challenge": {challenge: func(options *protocol.CredentialCreation) string {
			return options.Response.Challenge.String()
		}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			handle := sessionstate.Handle("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF")
			flow := sessionstate.Handle("GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG")
			session := &cookie.CanonicalSession{
				Handle: handle, Stores: newCanonicalCeremonyTestStores(t, "canonical-register", handle),
			}
			authenticator := newTestWebAuthnAuthenticator(t)
			user := &backend.User{ID: "user-id", Name: "alice"}

			options, ceremony, err := BeginCanonicalWebAuthnRegistration(t.Context(), session, flow, "subject", "oidc", user)
			if err != nil {
				t.Fatalf("begin registration: %v", err)
			}

			ctx, recorder, authState := newWebAuthnFailureAnswerState(t)
			ctx.Request = httptest.NewRequest(http.MethodPost, "/mfa/webauthn/register/finish",
				bytes.NewReader(authenticator.attestation(t, tc.challenge(options))))

			err = CompleteCanonicalWebAuthnRegistration(
				ctx, authState.deps, session, ceremony, flow, "subject", "oidc", user, authState,
			)
			// A verified response reaches the credential write, which fails without a backend.
			if tc.rejected && !stderrors.Is(err, ErrWebAuthnRegistrationRejected) ||
				!tc.rejected && !stderrors.Is(err, errors.ErrUnknownDatabaseBackend) {
				t.Fatalf("registration error = %v, want rejected = %t", err, tc.rejected)
			}

			assertNoWebAuthnBrowserAnswer(t, ctx, recorder)
		})
	}
}
