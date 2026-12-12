// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/mfastate"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/gin-gonic/gin"
)

// TestFilterCanonicalMFAAvailabilityOffersSecurityKeyWithUserVerification pins when the security-key option needs
// user verification: only when the passwordless level is what satisfies the step-up.
func TestFilterCanonicalMFAAvailabilityOffersSecurityKeyWithUserVerification(t *testing.T) {
	t.Parallel()

	cases := []struct {
		levels       map[string]int
		name         string
		supported    []string
		requested    int
		haveKey      bool
		wantKey      bool
		wantVerified bool
	}{
		{name: "webauthn level suffices", haveKey: true, requested: 3, wantKey: true},
		{name: "passwordless level needed", haveKey: true, requested: 4, wantKey: true, wantVerified: true},
		{name: "only webauthn supported", haveKey: true, requested: 4, supported: []string{"webauthn"}},
		{
			name: "only passwordless supported", haveKey: true, requested: 2, supported: []string{"passwordless"},
			wantKey: true, wantVerified: true,
		},
		{
			name: "raised webauthn level", haveKey: true, requested: 4, wantKey: true,
			levels: map[string]int{definitions.MFAMethodWebAuthn: 4, definitions.MFAMethodPasswordless: 4},
		},
		{name: "no registered key", requested: 4},
	}

	for _, tc := range cases {
		levels := tc.levels
		if levels == nil {
			levels = config.DefaultMFAPolicyLevels()
		}

		availability := filterCanonicalMFAAvailability(
			mfaAvailability{haveWebAuthn: tc.haveKey}, tc.supported, tc.requested, levels,
		)

		if availability.haveWebAuthn != tc.wantKey || availability.webAuthnUserVerification != tc.wantVerified {
			t.Errorf("%s: availability = %#v, want key %v verified %v",
				tc.name, availability, tc.wantKey, tc.wantVerified)
		}
	}
}

// TestCanonicalSecurityKeyProofMethod pins the assurance method a verified security key earns and that the method
// survives the round trip through a pending step-up's supported methods.
func TestCanonicalSecurityKeyProofMethod(t *testing.T) {
	t.Parallel()

	plain := mfaAvailability{haveWebAuthn: true}
	verified := mfaAvailability{haveWebAuthn: true, webAuthnUserVerification: true}

	if plain.webAuthnProofMethod() != definitions.MFAMethodWebAuthn ||
		verified.webAuthnProofMethod() != definitions.MFAMethodPasswordless {
		t.Fatalf("proof methods = %q/%q, want webauthn/passwordless",
			plain.webAuthnProofMethod(), verified.webAuthnProofMethod())
	}

	methods := canonicalAvailabilityMethods(verified)
	if len(methods) != 1 || methods[0] != definitions.MFAMethodPasswordless {
		t.Fatalf("pending supported methods = %v, want [passwordless]", methods)
	}

	restored := filterCanonicalMFAAvailability(
		canonicalPendingAvailability(methods), methods, 4, config.DefaultMFAPolicyLevels(),
	)
	if !restored.haveWebAuthn || !restored.webAuthnUserVerification {
		t.Fatalf("restored pending availability = %#v, want security key with user verification", restored)
	}

	if lastMFAMethodPreference(definitions.MFAMethodPasswordless) != mfaMethodWebAuthn {
		t.Fatal("a passwordless proof does not keep recommending the security key")
	}
}

// TestCanonicalWebAuthnStepUpWithUserVerificationEarnsPasswordless pins that a step-up which only the passwordless
// level satisfies requires user verification and publishes the passwordless assurance.
func TestCanonicalWebAuthnStepUpWithUserVerificationEarnsPasswordless(t *testing.T) {
	t.Parallel()

	runtime, browserCookie, flowID := seedCanonicalIDPFlow(t, canonicalDecisionOIDCState(""))
	authenticateCanonicalFixture(t, runtime, browserCookie)
	stepUpHandle := seedCanonicalPasswordlessStepUp(t, runtime, browserCookie, flowID)

	handler := newLoginMFAViewHandler(t)
	handler.canonicalMFAAvailabilityResolver = canonicalWebAuthnAvailability
	handler.canonicalWebAuthnFinish = func(
		_ *gin.Context,
		selection canonicalMFASelectionState,
		_ sessionstate.Handle,
	) (*backend.User, error) {
		if !selection.availability.webAuthnUserVerification {
			t.Fatal("passwordless step-up finished without requiring user verification")
		}

		return nil, nil
	}

	router := gin.New()
	router.POST(
		"/login/webauthn/finish",
		cookie.CanonicalMiddleware(runtime, cookie.CanonicalContinuation),
		handler.PostLoginWebAuthnFinish,
	)

	request := httptest.NewRequest(http.MethodPost,
		"/login/webauthn/finish?flow="+string(stepUpHandle)+"&ceremony=ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
		strings.NewReader(`{"id":"opaque-credential"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(browserCookie)

	writer := httptest.NewRecorder()
	router.ServeHTTP(writer, request)

	if writer.Code != http.StatusOK {
		t.Fatalf("passwordless step-up finish = status %d body %q", writer.Code, writer.Body.String())
	}

	session := openCanonicalFixture(t, runtime, browserCookie)

	assurance, ok := session.Assurance(session.EvaluationTime())
	if !ok || assurance.Method != definitions.MFAMethodPasswordless || assurance.Level != 4 {
		t.Fatalf("passwordless step-up assurance = %#v, ok = %t", assurance, ok)
	}
}

// seedCanonicalPasswordlessStepUp stores a step-up that requests the passwordless level with the default levels.
func seedCanonicalPasswordlessStepUp(
	t *testing.T,
	runtime *cookie.CanonicalRuntime,
	browserCookie *http.Cookie,
	flowID string,
) sessionstate.Handle {
	t.Helper()

	session := openCanonicalFixture(t, runtime, browserCookie)

	handle := sessionstate.Handle("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	if err := mfastate.NewAggregate(session.Stores, session.Handle, 10*time.Minute).BeginStepUp(
		context.Background(),
		&sessionstate.StepUpRecord{
			Record: sessionstate.Record{Handle: handle}, Session: session.Handle,
			Flow: sessionstate.Handle(flowID), RequestedLevel: 4,
			MethodLevels: config.DefaultMFAPolicyLevels(), Scope: "oidc:client-a",
		},
	); err != nil {
		t.Fatalf("seed passwordless step-up: %v", err)
	}

	return handle
}
