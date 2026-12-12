// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/definitions"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/croessner/nauthilus/v4/server/sessionstate"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	webAuthnCeremonyTTL      = 5 * time.Minute
	webAuthnCeremonyLogin    = "login"
	webAuthnCeremonyRegister = "register"
)

type canonicalWebAuthnCeremonyStore struct {
	stores    *sessionstate.RedisStores
	generator sessionstate.HandleGenerator
	session   sessionstate.Handle
}

func newCanonicalWebAuthnCeremonyStore(
	stores *sessionstate.RedisStores,
	generator sessionstate.HandleGenerator,
	session sessionstate.Handle,
) *canonicalWebAuthnCeremonyStore {
	return &canonicalWebAuthnCeremonyStore{stores: stores, generator: generator, session: session}
}

// Store persists serialized WebAuthn state bound to its canonical session and flow.
func (s *canonicalWebAuthnCeremonyStore) Store(
	ctx context.Context,
	flow sessionstate.Handle,
	identity string,
	protocol string,
	kind string,
	data *webauthn.SessionData,
) (sessionstate.Handle, error) {
	if s == nil || s.stores == nil || s.generator == nil || data == nil {
		return "", fmt.Errorf("canonical webauthn ceremony: unavailable")
	}

	handle, err := s.generator.NewHandle()
	if err != nil {
		return "", err
	}

	payload, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("canonical webauthn ceremony: encode: %w", err)
	}

	reference := sessionstate.Reference{Session: s.session, Record: handle}

	record := sessionstate.CeremonyRecord{
		Record: sessionstate.Record{Handle: handle}, Session: s.session, Flow: flow,
		IdentityReference: identity, Protocol: protocol, Kind: kind, Attempt: 1, Payload: payload,
	}
	if _, err = s.stores.CommitCeremony(ctx, sessionstate.CommitRequest[sessionstate.CeremonyRecord]{
		Reference: reference, Value: record, TTL: webAuthnCeremonyTTL,
	}); err != nil {
		return "", err
	}

	return handle, nil
}

// Take consumes a ceremony once and returns its state after validating the binding.
func (s *canonicalWebAuthnCeremonyStore) Take(
	ctx context.Context,
	handle sessionstate.Handle,
	flow sessionstate.Handle,
	identity string,
	protocol string,
	kind string,
) (*webauthn.SessionData, error) {
	if s == nil || s.stores == nil {
		return nil, fmt.Errorf("canonical webauthn ceremony: unavailable")
	}

	reference := sessionstate.Reference{Session: s.session, Record: handle}

	loaded, err := s.stores.Ceremony.Load(ctx, reference)
	if err != nil {
		return nil, err
	}

	consumed, err := s.stores.ConsumeCeremony(ctx, sessionstate.DeleteRequest{
		Reference: reference, ExpectedRevision: loaded.Revision,
	})
	if err != nil {
		return nil, err
	}

	record := consumed.Value
	if record.Flow != flow || record.IdentityReference != identity || record.Protocol != protocol || record.Kind != kind {
		return nil, sessionstate.ErrBindingMismatch
	}

	data := &webauthn.SessionData{}
	if err = json.Unmarshal(record.Payload, data); err != nil {
		return nil, errors.Join(sessionstate.ErrBindingMismatch, err)
	}

	return data, nil
}

// BeginCanonicalWebAuthnLogin creates one typed, parent-bound login ceremony. requireUserVerification makes the
// authenticator verify the user (PIN or biometrics) whatever the configured default is.
func BeginCanonicalWebAuthnLogin(
	ctx context.Context,
	session *cookie.CanonicalSession,
	flow sessionstate.Handle,
	identity string,
	protocolName string,
	user *backend.User,
	requireUserVerification bool,
) (*protocol.CredentialAssertion, sessionstate.Handle, error) {
	if session == nil || session.Stores == nil || session.Handle == "" || flow == "" ||
		identity == "" || user == nil {
		return nil, "", sessionstate.ErrBindingMismatch
	}

	options, data, err := beginWebAuthnLoginOptions(ctx, user, webAuthnLoginOptions(requireUserVerification)...)
	if err != nil {
		return nil, "", err
	}

	store := newCanonicalWebAuthnCeremonyStore(
		session.Stores,
		sessionstate.NewRandomHandleGenerator(nil),
		session.Handle,
	)

	handle, err := store.Store(ctx, flow, identity, protocolName, webAuthnCeremonyLogin, data)
	if err != nil {
		return nil, "", err
	}

	return options, handle, nil
}

// Typed canonical WebAuthn login failures. They classify step events, and callers derive their HTTP answer from them:
// the completion functions below never answer the request themselves.
var (
	// ErrWebAuthnCeremonyUnavailable reports a missing, consumed, expired, or foreign login ceremony.
	ErrWebAuthnCeremonyUnavailable = errors.New("canonical WebAuthn ceremony unavailable")
	// ErrWebAuthnAssertionRejected reports an assertion that did not verify, including sign-count rollback.
	ErrWebAuthnAssertionRejected = errors.New("canonical WebAuthn assertion rejected")
	// ErrWebAuthnStateUnavailable reports a technical failure of ceremony or credential state.
	ErrWebAuthnStateUnavailable = errors.New("canonical WebAuthn state unavailable")
)

// CanonicalWebAuthnLoginBinding names one stored login ceremony, the flow, identity and protocol it is bound to, and
// the WebAuthn user whose credentials verify its assertion.
type CanonicalWebAuthnLoginBinding struct {
	Session         *cookie.CanonicalSession
	User            *backend.User
	ProtocolContext IDPMFAProtocolContext
	Ceremony        sessionstate.Handle
	Flow            sessionstate.Handle
	Identity        string
	Protocol        string
}

// usable reports whether the binding names a ceremony of a session with typed state and a user to verify it.
func (b CanonicalWebAuthnLoginBinding) usable() bool {
	return b.Session != nil && b.Session.Stores != nil && b.Ceremony != "" && b.Flow != "" && b.Identity != "" &&
		b.User != nil
}

// take consumes the bound login ceremony and logs a missing one.
func (b CanonicalWebAuthnLoginBinding) take(ctx *gin.Context, deps AuthDeps) (*webauthn.SessionData, error) {
	data, err := newCanonicalWebAuthnCeremonyStore(b.Session.Stores, nil, b.Session.Handle).Take(
		ctx.Request.Context(), b.Ceremony, b.Flow, b.Identity, b.Protocol, webAuthnCeremonyLogin,
	)
	if err != nil {
		LogIDPMFAuthResult(
			ctx, deps, b.ProtocolContext, b.User.Name, definitions.MFAMethodWebAuthn, "WebAuthn session data is missing",
			false,
		)

		return nil, canonicalWebAuthnCeremonyError(err)
	}

	return data, nil
}

// CompleteCanonicalWebAuthnLogin consumes and verifies one typed login ceremony. With requireUserVerification the
// ceremony must have asked for user verification and the assertion must report it.
func CompleteCanonicalWebAuthnLogin(
	ctx *gin.Context,
	deps AuthDeps,
	binding CanonicalWebAuthnLoginBinding,
	authState *AuthState,
	requireUserVerification bool,
) (*backend.User, error) {
	if ctx == nil || !binding.usable() || authState == nil {
		return nil, ErrWebAuthnStateUnavailable
	}

	data, err := binding.take(ctx, deps)
	if err != nil {
		return nil, err
	}

	user := binding.User
	protocolContext := binding.ProtocolContext

	_, span := monittrace.New("nauthilus/core/webauthn").Start(
		ctx.Request.Context(),
		"webauthn.canonical_login_finish",
	)
	defer span.End()

	assertion, ok := finishWebAuthnLoginAssertion(
		ctx, deps, protocolContext, authState, user, data, span,
	)
	if !ok {
		return nil, ErrWebAuthnAssertionRejected
	}

	if !webAuthnUserVerificationSatisfied(data, requireUserVerification) {
		rejectWebAuthnLoginAssertion(ctx, deps, protocolContext, user.Name, "WebAuthn user verification missing")

		return nil, ErrWebAuthnAssertionRejected
	}

	if !persistWebAuthnLoginCredentialUpdate(ctx, deps, protocolContext, authState, user, assertion) {
		return nil, ErrWebAuthnStateUnavailable
	}

	return user, nil
}

// CompleteCanonicalWebAuthnDecoyLogin consumes one login ceremony of a decoy step-up and rejects its assertion. The
// decoy user holds only filler credentials, so the assertion runs the same verification as a real one and always
// fails it; a decoy never completes, even if verification passed.
func CompleteCanonicalWebAuthnDecoyLogin(ctx *gin.Context, deps AuthDeps, binding CanonicalWebAuthnLoginBinding) error {
	if ctx == nil || !binding.usable() {
		return ErrWebAuthnStateUnavailable
	}

	data, err := binding.take(ctx, deps)
	if err != nil {
		return err
	}

	reason := "WebAuthn decoy login rejected"
	if _, verifyErr := verifyWebAuthnLoginResponse(
		ctx.Request.Context(), binding.User, data, ctx.Request.Body,
	); verifyErr != nil {
		reason = webAuthnErrorDetail(verifyErr)
	}

	rejectWebAuthnLoginAssertion(ctx, deps, binding.ProtocolContext, binding.User.Name, reason)

	return ErrWebAuthnAssertionRejected
}

// canonicalWebAuthnCeremonyError separates an unusable ceremony from a technical store failure.
func canonicalWebAuthnCeremonyError(err error) error {
	if errors.Is(err, sessionstate.ErrNotFound) || errors.Is(err, sessionstate.ErrExpired) ||
		errors.Is(err, sessionstate.ErrBindingMismatch) || errors.Is(err, sessionstate.ErrRevisionConflict) {
		return ErrWebAuthnCeremonyUnavailable
	}

	return fmt.Errorf("%w: %w", ErrWebAuthnStateUnavailable, err)
}

// BeginCanonicalWebAuthnRegistration creates one typed, enrollment-bound registration ceremony.
func BeginCanonicalWebAuthnRegistration(
	ctx context.Context,
	session *cookie.CanonicalSession,
	flow sessionstate.Handle,
	identity string,
	protocolName string,
	user *backend.User,
) (*protocol.CredentialCreation, sessionstate.Handle, error) {
	if session == nil || session.Stores == nil || session.Handle == "" || flow == "" ||
		identity == "" || user == nil {
		return nil, "", sessionstate.ErrBindingMismatch
	}

	options, data, err := beginRegistrationOptions(ctx, user)
	if err != nil {
		return nil, "", err
	}

	store := newCanonicalWebAuthnCeremonyStore(
		session.Stores, sessionstate.NewRandomHandleGenerator(nil), session.Handle,
	)

	handle, err := store.Store(ctx, flow, identity, protocolName, webAuthnCeremonyRegister, data)
	if err != nil {
		return nil, "", err
	}

	return options, handle, nil
}

// CompleteCanonicalWebAuthnRegistration consumes and persists one typed registration ceremony.
//
//nolint:gocyclo // Registration completion is one revision-bound verification and publication boundary.
func CompleteCanonicalWebAuthnRegistration(
	ctx *gin.Context,
	deps AuthDeps,
	session *cookie.CanonicalSession,
	ceremony sessionstate.Handle,
	flow sessionstate.Handle,
	identity string,
	protocolName string,
	user *backend.User,
	authState *AuthState,
) error {
	if ctx == nil || session == nil || session.Stores == nil || ceremony == "" || flow == "" ||
		identity == "" || user == nil || authState == nil {
		return sessionstate.ErrBindingMismatch
	}

	store := newCanonicalWebAuthnCeremonyStore(session.Stores, nil, session.Handle)

	data, err := store.Take(
		ctx.Request.Context(), ceremony, flow, identity, protocolName, webAuthnCeremonyRegister,
	)
	if err != nil {
		return err
	}

	deviceName, response, ok := parseRegistrationFinishResponse(ctx, data.Extensions)
	if !ok {
		return fmt.Errorf("canonical webauthn registration: invalid response")
	}

	party, err := webAuthnPartyForUser(ctx.Request.Context(), user)
	if err != nil {
		return err
	}

	credential, err := party.CreateCredential(user, *data, response)
	if err != nil {
		ctx.JSON(http.StatusBadRequest, fmt.Sprintf("%+v", util.ProtoErrToFields(err)))

		return err
	}

	registered := newRegisteredCredential(party, credential, deviceName)
	user.AddCredential(*registered)

	if !persistRegistrationCredential(ctx, deps, authState, registered) {
		return fmt.Errorf("canonical webauthn registration: persist credential")
	}

	authState.PurgeCacheFor(user.Name)
	updateRegistrationUserCache(ctx, deps, authState, user)

	return nil
}
