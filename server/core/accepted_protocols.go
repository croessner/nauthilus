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

package core

import (
	"context"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/apppassword"

	"golang.org/x/sync/errgroup"
)

// maxFurtherProtocols bounds the identity lookups that one password check may cause.
const maxFurtherProtocols = 8

const (
	authInputFieldFurtherProtocols = "further_protocols"
	authInputReasonInvalid         = "invalid"
)

// singleProtocolLogin checks a password, or finds an account, for one protocol.
type singleProtocolLogin interface {
	authenticate(ctx context.Context, input AuthInput) (*AuthOutcome, error)
	LookupIdentity(ctx context.Context, input AuthInput) (*AuthOutcome, error)
}

// authenticateForProtocols checks a password once for a caller that serves several protocols, and finds out which of
// them it is good for.
//
// Which protocols come into question is found out first, without the password: their searches must find the account,
// and an app password must be limited to an area that contains them. The first of them decides the login, so a person
// without a mailbox can log in although the mail protocol finds nobody. The password itself is checked once, by the
// ordinary pipeline, and counts as one attempt. A search that fails for the moment is not an absence and ends the
// whole check as a temporary failure.
func authenticateForProtocols(ctx context.Context, login singleProtocolLogin, input AuthInput) (*AuthOutcome, error) {
	protocols, err := namedProtocols(input)
	if err != nil {
		return nil, err
	}

	input.FurtherProtocols = nil

	if len(protocols) == 1 {
		outcome, checkErr := login.authenticate(ctx, input)

		return withAcceptedProtocols(outcome, protocols), checkErr
	}

	identities, err := lookupForProtocols(ctx, login, input, protocols)
	if err != nil {
		return nil, err
	}

	if index := slices.IndexFunc(identities, isUndecided); index >= 0 {
		return identities[index], nil
	}

	// Without any candidate the first protocol answers, so that the failure is an ordinary, counted one.
	chosen := max(slices.IndexFunc(identities, isFound), 0)
	input.Context.Protocol = protocols[chosen]

	outcome, err := login.authenticate(ctx, input)
	if err != nil || outcome == nil {
		return outcome, err
	}

	accepted := protocols[chosen : chosen+1 : chosen+1]

	for index := chosen + 1; index < len(protocols); index++ {
		if isFound(identities[index]) && sameIdentity(outcome, identities[index]) {
			accepted = append(accepted, protocols[index])
		}
	}

	return withAcceptedProtocols(outcome, accepted), nil
}

// namedProtocols returns the protocol of the request and the further ones in their order, each once.
func namedProtocols(input AuthInput) ([]string, error) {
	if len(input.FurtherProtocols) > maxFurtherProtocols {
		return nil, &AuthInputError{Field: authInputFieldFurtherProtocols, Reason: "too many"}
	}

	protocols := []string{input.Context.Protocol}

	for _, protocol := range input.FurtherProtocols {
		if protocol = strings.TrimSpace(protocol); protocol == "" {
			return nil, &AuthInputError{Field: authInputFieldFurtherProtocols, Reason: authInputReasonInvalid}
		}

		if !slices.Contains(protocols, protocol) {
			protocols = append(protocols, protocol)
		}
	}

	return protocols, nil
}

// lookupForProtocols asks for the account of the login with the search of every protocol at once.
func lookupForProtocols(
	ctx context.Context,
	login singleProtocolLogin,
	input AuthInput,
	protocols []string,
) ([]*AuthOutcome, error) {
	lookup := input
	lookup.AuthLoginAttempt = 0
	lookup.ownSearch = true
	lookup.Credentials = Credentials{Username: input.Credentials.Username}

	if apppassword.HasForm(input.Credentials.Password) {
		lookup.appPasswordProbe = input.Credentials.Password
	}

	identities := make([]*AuthOutcome, len(protocols))
	group, groupCtx := errgroup.WithContext(ctx)

	for index, protocol := range protocols {
		group.Go(func() (err error) {
			each := lookup
			each.Context.Protocol = protocol
			identities[index], err = login.LookupIdentity(groupCtx, each)

			return err
		})
	}

	return identities, group.Wait()
}

// isFound reports a lookup that found an account.
func isFound(identity *AuthOutcome) bool {
	return identity != nil && identity.Decision == AuthDecisionOK
}

// isUndecided reports a lookup that says neither that the account exists nor that it does not.
func isUndecided(identity *AuthOutcome) bool {
	return !isFound(identity) && (identity == nil || identity.Decision != AuthDecisionFail)
}

// sameIdentity reports whether two searches found the same person. Without a stable identifier nobody can tell.
func sameIdentity(left *AuthOutcome, right *AuthOutcome) bool {
	return left.Account == right.Account && left.UniqueUserID != "" && left.UniqueUserID == right.UniqueUserID
}

// withAcceptedProtocols names the protocols in a successful outcome.
func withAcceptedProtocols(outcome *AuthOutcome, protocols []string) *AuthOutcome {
	if isFound(outcome) {
		outcome.AcceptedProtocols = protocols
	}

	return outcome
}
