// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/gin-gonic/gin"
)

// TestCanonicalTOTPSuccessRemembersTheMethod proves that a completed factor feeds the recommendation on the
// selection page again, while a rejected code leaves the remembered method untouched.
func TestCanonicalTOTPSuccessRemembersTheMethod(t *testing.T) {
	t.Parallel()

	runtime, browserCookie, flowID := seedCanonicalIDPFlow(t, canonicalDecisionOIDCState(""))
	authenticateCanonicalFixture(t, runtime, browserCookie)
	stepUpHandle := seedCanonicalTOTPStepUp(t, runtime, browserCookie, flowID)

	handler := newLoginMFAViewHandler(t)
	handler.canonicalMFAAvailabilityResolver = canonicalTOTPAvailability
	handler.canonicalTOTPVerifier = func(_ *gin.Context, _ canonicalMFASelectionState, code string) (bool, error) {
		return code == "123456", nil
	}

	router, _ := canonicalTOTPTestRouter(t, runtime, handler)
	csrfCookie, token := loadCanonicalTOTPForm(t, router, browserCookie, stepUpHandle)

	rejected := postCanonicalTOTP(t, router, browserCookie, csrfCookie, stepUpHandle, token, "000000")
	if remembered := lastMFAMethodCookie(rejected); remembered != nil {
		t.Fatalf("rejected TOTP code set %s=%q", remembered.Name, remembered.Value)
	}

	retryToken := canonicalTOTPTemplateValue(t, rejected.Body.String(), "csrf")

	success := postCanonicalTOTP(t, router, browserCookie, csrfCookie, stepUpHandle, retryToken, "123456")
	if success.Code != http.StatusFound {
		t.Fatalf("successful TOTP response = %d, want %d", success.Code, http.StatusFound)
	}

	remembered := lastMFAMethodCookie(success)
	if remembered == nil || remembered.Value != mfaMethodTOTP {
		t.Fatalf("successful TOTP remembered %#v, want %q", remembered, mfaMethodTOTP)
	}

	if !remembered.HttpOnly || remembered.Path != "/" || remembered.MaxAge <= 0 ||
		remembered.SameSite != http.SameSiteLaxMode {
		t.Fatalf("remembered method cookie attributes = %#v", remembered)
	}
}

// TestLastMFAMethodPreferenceMatchesTheSelectionPage maps verified factors onto the values the selection page reads.
func TestLastMFAMethodPreferenceMatchesTheSelectionPage(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		definitions.MFAMethodTOTP:          mfaMethodTOTP,
		definitions.MFAMethodWebAuthn:      mfaMethodWebAuthn,
		definitions.MFAMethodRecoveryCodes: mfaMethodRecovery,
		"unknown":                          "",
	}

	for method, want := range tests {
		if got := lastMFAMethodPreference(method); got != want {
			t.Errorf("lastMFAMethodPreference(%q) = %q, want %q", method, got, want)
		}
	}
}

// lastMFAMethodCookie returns the remembered-method cookie a response sets, if any.
func lastMFAMethodCookie(response *httptest.ResponseRecorder) *http.Cookie {
	for _, candidate := range response.Result().Cookies() {
		if candidate.Name == definitions.LastMFAMethodCookieName {
			return candidate
		}
	}

	return nil
}
