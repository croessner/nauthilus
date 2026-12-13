// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/backend/priorityqueue"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
	coreauth "github.com/croessner/nauthilus/v4/server/core/auth"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	flowdomain "github.com/croessner/nauthilus/v4/server/idp/flow"
	"github.com/croessner/nauthilus/v4/server/security"
	"github.com/gin-gonic/gin"
	"github.com/go-ldap/ldap/v3"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
)

// canonicalMFACacheFixture models a cache-first lookup independently of LDAP writes.
type canonicalMFACacheFixture struct {
	*recordingBackendDataApplication
	coreauth.DefaultCacheService
	mu     sync.Mutex
	stored bktype.AttributeMapping
	// modifyErr, when set, fails every LDAP modification like an unreachable directory.
	modifyErr error
	cached    *core.AuthOutcome
	purged    []string
}

// LookupIdentity returns the cached snapshot until the account is explicitly purged.
func (f *canonicalMFACacheFixture) LookupIdentity(_ context.Context, _ core.AuthInput) (*core.AuthOutcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.cached == nil {
		snapshot := *f.outcome
		snapshot.Attributes = maps.Clone(f.stored)
		f.cached = &snapshot
	}

	return f.cached, nil
}

// Purge invalidates only the canonical account, which differs from the login alias.
func (f *canonicalMFACacheFixture) Purge(_ *core.AuthState, username string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.purged = append(f.purged, username)
	if username == backendDataUsername {
		f.cached = nil
	}
}

// serve handles real manager requests against an independently mutable LDAP image.
func (f *canonicalMFACacheFixture) serve(pool string, done chan<- struct{}) {
	defer close(done)

	for {
		req := priorityqueue.LDAPQueue.Pop(pool)
		if req == nil || req.LDAPReplyChan == nil {
			return
		}

		f.mu.Lock()

		reply := &bktype.LDAPReply{}

		switch {
		case req.Command == definitions.LDAPSearch:
			reply.Result = maps.Clone(f.stored)
		case f.modifyErr != nil:
			reply.Err = f.modifyErr
		default:
			for field, values := range req.ModifyAttributes {
				switch req.SubCommand {
				case definitions.LDAPModifyDelete:
					reply.Err = f.deleteValues(field, values)

				default:
					replaced := make([]any, len(values))
					for i, value := range values {
						replaced[i] = value
					}

					f.stored[field] = replaced
				}
			}
		}
		f.mu.Unlock()

		req.LDAPReplyChan <- reply
	}
}

// deleteValues models LDAP exact-value deletion without permissive modify semantics.
func (f *canonicalMFACacheFixture) deleteValues(field string, values []string) error {
	remaining := []any{}
	found := len(values) == 0

	for _, old := range f.stored[field] {
		matched := len(values) == 0
		for _, value := range values {
			matched = matched || old == value
		}

		if matched {
			found = true
		} else {
			remaining = append(remaining, old)
		}
	}

	if !found {
		return ldap.NewError(ldap.LDAPResultNoSuchAttribute, nil)
	}

	f.stored[field] = remaining

	return nil
}

// newCanonicalMFACacheFixture binds canonical handlers to cached identity reads and LDAP writes.
func newCanonicalMFACacheFixture(t *testing.T) (*FrontendHandler, *gin.Context, canonicalEnrollmentSelectionState, *canonicalMFACacheFixture) {
	t.Helper()
	base := newBackendDataLDAPFixture(t)
	application := base.application.(*recordingBackendDataApplication)
	f := &canonicalMFACacheFixture{recordingBackendDataApplication: application, stored: maps.Clone(application.outcome.Attributes)}
	delete(f.stored, backendDataAttrTOTPSecret)
	delete(f.stored, backendDataAttrRecoveryCode)
	base.application = f
	h := newBackendDataFrontendHandler(base.backendDataBaseFixture)
	h.deps.HostServices = newMFACacheHostServices(t, f)

	runtime, browser, _ := seedCanonicalIDPFlow(t, canonicalDecisionOIDCState(""))
	session := openCanonicalFixture(t, runtime, browser)
	assert.NoError(t, session.CommitIdentity(context.Background(), cookie.IdentityUpdate{
		Reference: backendDataUniqueUserID, Account: backendDataUsername, Subject: backendDataUniqueUserID, Protocol: definitions.ProtoIDP,
	}))
	identity, _ := session.Identity()
	ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctx.Request = httptest.NewRequest(http.MethodGet, "/mfa/register", nil)
	ctx.Set(definitions.CtxServiceKey, definitions.ServIDP)
	// Backend data may probe the optional WebAuthn cache on every lookup.
	base.mock.MatchExpectationsInOrder(false)

	for range 20 {
		base.expectEmptyWebAuthnCache(backendDataUniqueUserID)
	}

	done := make(chan struct{})
	go f.serve(base.poolName, done)

	t.Cleanup(func() { priorityqueue.LDAPQueue.Push(&bktype.LDAPRequest{PoolName: base.poolName}, 0); <-done })

	return h, ctx, canonicalEnrollmentSelectionState{session: session, identity: identity, parent: &flowdomain.State{Protocol: flowdomain.FlowProtocolInternal}}, f
}

// TestCanonicalEnrollmentInvalidatesCachedFactors reproduces the required-MFA enrollment loop.
func TestCanonicalEnrollmentInvalidatesCachedFactors(t *testing.T) {
	for _, method := range []string{definitions.MFAMethodTOTP, definitions.MFAMethodRecoveryCodes} {
		t.Run(method, func(t *testing.T) {
			h, ctx, selection, f := newCanonicalMFACacheFixture(t)
			missing, err := h.canonicalMissingRequiredMFA(ctx, selection.session, selection.parent, selection.identity, []string{method})
			assert.NoError(t, err)
			assert.Equal(t, []string{method}, missing)

			if method == definitions.MFAMethodTOTP {
				code, codeErr := totp.GenerateCode(backendDataTOTPSecret, time.Now())
				assert.NoError(t, codeErr)

				valid, finishErr := h.finishCanonicalTOTPEnrollment(ctx, selection, canonicalTOTPEnrollmentPending{Secret: backendDataTOTPSecret}, "operation", code)
				assert.NoError(t, finishErr)
				assert.True(t, valid)
			} else {
				assert.NoError(t, h.persistCanonicalRecoveryEnrollment(ctx, selection, "operation", []string{"single-use-code"}))
			}

			missing, err = h.canonicalMissingRequiredMFA(ctx, selection.session, selection.parent, selection.identity, []string{method})
			assert.NoError(t, err)
			assert.Empty(t, missing, "successful enrollment must be visible to the next required-MFA check")
			assert.Contains(t, f.purged, selection.identity.Account)
		})
	}
}

// TestCanonicalRecoveryRejectsCachedReplay consumes a code in separate verification attempts.
func TestCanonicalRecoveryRejectsCachedReplay(t *testing.T) {
	for _, variant := range []string{"encrypted", "duplicate_ciphertexts", "totp_step", "corrupt_value"} {
		name := variant

		t.Run(name, func(t *testing.T) {
			h, ctx, enrollment, f := newCanonicalMFACacheFixture(t)

			f.stored[backendDataAttrRecoveryCode] = encryptedRecoveryFixtureValues(t, h, "single-use-code", "other-code")
			if variant == "duplicate_ciphertexts" {
				f.stored[backendDataAttrRecoveryCode] = append(f.stored[backendDataAttrRecoveryCode], encryptedRecoveryFixtureValues(t, h, "single-use-code")...)
			}

			if variant == "corrupt_value" {
				f.stored[backendDataAttrRecoveryCode] = append([]any{"{ENC}broken"}, f.stored[backendDataAttrRecoveryCode]...)
			}
			// The passdb snapshot is already decrypted by the identity application.
			snapshot := *f.outcome
			snapshot.Attributes = maps.Clone(f.stored)
			snapshot.Attributes[backendDataAttrRecoveryCode] = []any{"single-use-code", "other-code"}
			f.cached = &snapshot

			selection := canonicalMFASelectionState{identity: enrollment.identity, parent: enrollment.parent, session: enrollment.session}

			verify := h.verifyCanonicalRecovery
			if variant == "totp_step" {
				verify = h.verifyCanonicalTOTP
			}

			valid, err := verify(ctx, selection, "single-use-code")
			assert.NoError(t, err)
			assert.True(t, valid)
			// Restore a stale snapshot even after purge: replay safety must not depend on cache availability.
			f.mu.Lock()
			f.cached = &snapshot
			f.mu.Unlock()

			valid, err = verify(ctx, selection, "single-use-code")
			assert.NoError(t, err)
			assert.False(t, valid, "consumed recovery code must not be accepted from a stale cache")
			assert.Contains(t, f.purged, enrollment.identity.Account)
		})
	}
}

// TestCanonicalRecoveryReportsAFailedConsumeAsVerifierError keeps a backend fault during recovery-code consumption
// apart from a wrong code on both entry points, so the browser sees a retryable error instead of "invalid code".
func TestCanonicalRecoveryReportsAFailedConsumeAsVerifierError(t *testing.T) {
	for _, totpStep := range []bool{false, true} {
		name := "recovery"
		if totpStep {
			name = "totp"
		}

		t.Run(name, func(t *testing.T) {
			h, ctx, enrollment, f := newCanonicalMFACacheFixture(t)

			f.stored[backendDataAttrRecoveryCode] = encryptedRecoveryFixtureValues(t, h, "single-use-code")
			f.modifyErr = ldap.NewError(ldap.LDAPResultBusy, nil)

			selection := canonicalMFASelectionState{identity: enrollment.identity, parent: enrollment.parent, session: enrollment.session}

			verify := h.verifyCanonicalRecovery
			if totpStep {
				verify = h.verifyCanonicalTOTP
			}

			valid, err := verify(ctx, selection, "single-use-code")
			assert.False(t, valid)
			assert.Error(t, err, "a failed consumption must not read as a wrong code")
		})
	}
}

// TestCanonicalTOTPRejectsAWrongCodeWithoutRecoveryField keeps a wrong TOTP code a wrong code on an LDAP backend
// that stores no recovery codes, since totp_recovery_field is optional and the recovery fallback has nothing to check.
func TestCanonicalTOTPRejectsAWrongCodeWithoutRecoveryField(t *testing.T) {
	h, ctx, enrollment, _ := newCanonicalMFACacheFixture(t)

	cfg, ok := h.deps.Cfg.(*config.FileSettings)
	if !ok {
		t.Fatalf("handler config = %T, want *config.FileSettings", h.deps.Cfg)
	}

	cfg.LDAP.Search[0].TOTPRecoveryField = ""

	selection := canonicalMFASelectionState{identity: enrollment.identity, parent: enrollment.parent, session: enrollment.session}

	valid, err := h.verifyCanonicalTOTP(ctx, selection, "000000")
	assert.NoError(t, err, "a wrong code must not read as a verifier error")
	assert.False(t, valid)
}

// TestCanonicalRecoveryConcurrentConsumeAllowsOneWinner exercises exact-value LDAP deletion.
func TestCanonicalRecoveryConcurrentConsumeAllowsOneWinner(t *testing.T) {
	for _, totpStep := range []bool{false, true} {
		name := "recovery"
		if totpStep {
			name = "totp"
		}

		t.Run(name, func(t *testing.T) { assertConcurrentRecoverySingleUse(t, totpStep) })
	}
}

// assertConcurrentRecoverySingleUse exercises both entry points against the same LDAP atomic delete.
func assertConcurrentRecoverySingleUse(t *testing.T, totpStep bool) {
	t.Helper()
	h, ctx, enrollment, f := newCanonicalMFACacheFixture(t)
	f.stored[backendDataAttrRecoveryCode] = encryptedRecoveryFixtureValues(t, h, "single-use-code", "other-code")
	other := f.stored[backendDataAttrRecoveryCode][1]
	data, err := h.canonicalEnrollmentBackendData(ctx, enrollment)
	assert.NoError(t, err)

	manager := data.AuthState.GetBackendManager(data.AuthState.Runtime.UsedPassDBBackend, data.AuthState.Runtime.BackendName)

	consumer, ok := manager.(core.TOTPRecoveryCodeConsumer)
	if !assert.True(t, ok, "LDAP must provide atomic consumption") {
		return
	}

	data.AuthState.ReplaceAllAttributes(maps.Clone(f.stored))
	data.AuthState.Attributes.Attributes[backendDataAttrRecoveryCode] = []any{"single-use-code", "other-code"}
	consume := recoveryTestConsumer(ctx, data.AuthState, h.deps.Auth(), consumer, totpStep)

	start := make(chan struct{})
	results := make(chan bool, 2)
	errors := make(chan error, 2)

	for range 2 {
		go func() {
			<-start

			valid, consumeErr := consume()
			results <- valid

			errors <- consumeErr
		}()
	}

	close(start)

	winners := 0

	for range 2 {
		if <-results {
			winners++
		}

		assert.NoError(t, <-errors)
	}

	assert.Equal(t, 1, winners)
	f.mu.Lock()
	defer f.mu.Unlock()

	assert.Equal(t, []any{other}, f.stored[backendDataAttrRecoveryCode])
}

// recoveryTestConsumer selects the public TOTP step or the backend atomic consumer.
func recoveryTestConsumer(ctx *gin.Context, auth *core.AuthState, deps core.AuthDeps, consumer core.TOTPRecoveryCodeConsumer, totpStep bool) func() (bool, error) {
	if totpStep {
		return func() (bool, error) {
			err := core.TotpValidation(ctx, auth, "single-use-code", deps)

			return err == nil, nil
		}
	}

	return func() (bool, error) {
		valid, _, err := consumer.ConsumeTOTPRecoveryCode(auth, "single-use-code")

		return valid, err
	}
}

// encryptedRecoveryFixtureValues encodes backend values separately from decrypted cache snapshots.
func encryptedRecoveryFixtureValues(t *testing.T, h *FrontendHandler, codes ...string) []any {
	t.Helper()

	manager := security.NewManager(h.deps.Cfg.GetLDAPConfigEncryptionSecret())

	values := make([]any, 0, len(codes))
	for _, code := range codes {
		value, err := manager.Encrypt(code)
		assert.NoError(t, err)

		values = append(values, value)
	}

	return values
}

// newMFACacheHostServices installs an observable purge service with production host dependencies.
func newMFACacheHostServices(t *testing.T, f *canonicalMFACacheFixture) core.AuthnHostServices {
	t.Helper()

	services, err := core.NewAuthnHostServices(core.AuthnHostServicesInput{
		PasswordVerifier: coreauth.DefaultPasswordVerifier{}, Cache: f,
		BruteForce: coreauth.DefaultBruteForceService{}, Subject: coreauth.DefaultLuaSubject{}, RBL: coreauth.DefaultRBLService{},
	})
	assert.NoError(t, err)

	return services
}
