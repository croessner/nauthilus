// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/webauthn"
)

// TestCompleteCanonicalWebAuthnDecoyLoginRejectsEveryKey pins that a decoy ceremony rejects a valid assertion of a
// foreign key and an assertion that names a filler credential, leaves the answer to the caller and is single-use.
func TestCompleteCanonicalWebAuthnDecoyLoginRejectsEveryKey(t *testing.T) {
	useTestWebAuthn(t)

	filler := make([]byte, 32)
	if _, err := rand.Read(filler); err != nil {
		t.Fatalf("filler: %v", err)
	}

	foreign := newTestWebAuthnAuthenticator(t)
	forged := newTestWebAuthnAuthenticator(t)
	forged.credentialID = filler

	for name, authenticator := range map[string]*testWebAuthnAuthenticator{"foreign key": foreign, "filler ID": forged} {
		t.Run(name, func(t *testing.T) {
			handle := sessionstate.Handle("DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD")
			flow := sessionstate.Handle("EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE")
			session := &cookie.CanonicalSession{
				Handle: handle, Stores: newCanonicalCeremonyTestStores(t, "canonical-decoy", handle),
			}

			decoy := backend.NewUser("alice", "alice", "decoy-subject")
			decoy.Credentials = []mfa.PersistentCredential{{Credential: webauthn.Credential{ID: filler}}}

			options, ceremony, err := BeginCanonicalWebAuthnLogin(
				t.Context(), session, flow, "decoy-subject", "oidc", decoy, true,
			)
			if err != nil {
				t.Fatalf("begin decoy ceremony: %v", err)
			}

			body := authenticator.assertion(
				t, decoy, &webauthn.SessionData{Challenge: options.Response.Challenge.String()}, `{}`,
			)

			for attempt, want := range []error{ErrWebAuthnAssertionRejected, ErrWebAuthnCeremonyUnavailable} {
				recorder := httptest.NewRecorder()
				ctx, _ := gin.CreateTestContext(recorder)
				ctx.Request = httptest.NewRequest(http.MethodPost, "/login/webauthn/finish", bytes.NewReader(body))

				err = CompleteCanonicalWebAuthnDecoyLogin(ctx, AuthDeps{}, CanonicalWebAuthnLoginBinding{
					Session: session, User: decoy, Ceremony: ceremony, Flow: flow, Identity: "decoy-subject",
					Protocol: "oidc",
				})
				if !errors.Is(err, want) || ctx.Writer.Written() {
					t.Fatalf("attempt %d: err = %v, written = %t, want %v unanswered", attempt, err, ctx.Writer.Written(), want)
				}
			}
		})
	}
}
