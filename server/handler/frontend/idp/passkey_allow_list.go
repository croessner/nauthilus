// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"bytes"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/nauthilus/v4/server/backend"
	"github.com/croessner/nauthilus/v4/server/core/cookie"
	"github.com/croessner/nauthilus/v4/server/model/mfa"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	// passkeyAllowListMinimum is the shortest allow list a passwordless login sends, so that its length does not tell
	// accounts with one passkey from decoys.
	passkeyAllowListMinimum = 3

	// passkeyFillerPurpose keys the filler credentials of passwordless allow lists.
	passkeyFillerPurpose = "passkey-filler"
)

var (
	// passkeyFillerIDLengths are the credential ID lengths fillers mimic: platform keys use 16 or 20 byte IDs,
	// resident and security keys longer ones.
	passkeyFillerIDLengths = []int{16, 20, 32, 64}

	// passkeyFillerTransports are the transport combinations fillers announce, each in the lexical order in which
	// stored credentials report theirs.
	passkeyFillerTransports = [][]protocol.AuthenticatorTransport{
		{protocol.NFC, protocol.USB},
		{protocol.USB},
		{protocol.Hybrid, protocol.Internal},
	}
)

// passkeyFillers derives the filler credentials of one account on one relying party. Fillers pad the allow list of a
// passwordless login and make up the credentials of a decoy, so that real accounts and decoys send lists of the same
// shape. They are stable across attempts and invisible without the server key; no authenticator holds them.
type passkeyFillers struct {
	session *cookie.CanonicalSession
	scope   string
}

// newPasskeyFillers binds fillers to the relying party and the case-insensitive account name.
func newPasskeyFillers(
	session *cookie.CanonicalSession,
	relyingParty mfa.RelyingPartyScope,
	account string,
) passkeyFillers {
	return passkeyFillers{session: session, scope: string(relyingParty) + "\x00" + strings.ToLower(account)}
}

// choose picks one of count options with a stable keyed byte of label.
func (f passkeyFillers) choose(label string, count int) int {
	seed := f.session.PseudonymBytes(passkeyFillerPurpose, f.scope+"\x00"+label, 1)
	if len(seed) == 0 {
		return 0
	}

	return int(seed[0]) % count
}

// descriptors returns the first count filler credentials; all of them announce the account's filler transports.
func (f passkeyFillers) descriptors(count int) []protocol.CredentialDescriptor {
	return f.descriptorsWith(count, passkeyFillerTransports[f.choose("transports", len(passkeyFillerTransports))])
}

// descriptorsWith returns the first count filler credentials, each announcing transports.
func (f passkeyFillers) descriptorsWith(count int, transports []protocol.AuthenticatorTransport) []protocol.CredentialDescriptor {
	result := make([]protocol.CredentialDescriptor, 0, count)

	for index := range count {
		label := strconv.Itoa(index)
		length := passkeyFillerIDLengths[f.choose(label+"\x00length", len(passkeyFillerIDLengths))]

		result = append(result, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: f.session.PseudonymBytes(passkeyFillerPurpose, f.scope+"\x00"+label, length),
			Transport:    slices.Clone(transports),
		})
	}

	return result
}

// pad extends allowed with fillers to the minimum length and orders the list by credential ID, so neither the length
// nor the position of an entry tells real credentials from fillers. The fillers announce the transports of the first
// real credential, so that a list holds one transport combination like a decoy's. Longer lists keep their entries.
func (f passkeyFillers) pad(allowed []protocol.CredentialDescriptor) []protocol.CredentialDescriptor {
	padded := slices.Clone(allowed)
	if missing := passkeyAllowListMinimum - len(padded); missing > 0 {
		fillers := f.descriptors(missing)
		if len(allowed) > 0 {
			fillers = f.descriptorsWith(missing, allowed[0].Transport)
		}

		padded = append(padded, fillers...)
	}

	slices.SortFunc(padded, func(left, right protocol.CredentialDescriptor) int {
		return bytes.Compare(left.CredentialID, right.CredentialID)
	})

	return padded
}

// decoyUser returns the WebAuthn user of a decoy step-up: it holds only fillers, so every assertion fails
// verification like an assertion with a foreign key.
func (f passkeyFillers) decoyUser(identity cookie.SessionIdentity) *backend.User {
	user := backend.NewUser(identity.Account, identity.DisplayName, identity.Reference)

	for _, descriptor := range f.descriptors(passkeyAllowListMinimum) {
		user.Credentials = append(user.Credentials, mfa.PersistentCredential{Credential: webauthn.Credential{
			ID: descriptor.CredentialID, Transport: descriptor.Transport,
		}})
	}

	return user
}
