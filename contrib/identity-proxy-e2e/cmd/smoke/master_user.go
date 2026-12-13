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

package main

import (
	"context"
	"fmt"
	"slices"

	authv1 "github.com/croessner/nauthilus/v4/api/auth/v1"
)

const (
	// masterUserSmokeSuffix names the master account of the gRPC checks. It has its own password, so a formatted login
	// can prove that the master's password, and not the target's, unlocks the target account.
	masterUserSmokeSuffix = ".grpc-master"

	// masterUserLoginSeparator joins target and master the way the authority's user_format "{user}*{master_user}" does.
	masterUserLoginSeparator = "*"
)

// masterUserSmoke holds the accounts of the master-user checks against the authority Authenticate RPC.
type masterUserSmoke struct {
	runner         *runner
	token          string
	target         string
	targetPassword string
	master         string
	masterPassword string
}

// runMasterUserChecks proves the master-user contract of the backchannel: the master signs in as itself, a formatted
// login with the master's password answers for the target account, and neither the target's password nor a wrong one
// opens the formatted login, while the master's password does not open the target's plain login.
func (r *runner) runMasterUserChecks(parent context.Context, token string) error {
	smoke := masterUserSmoke{
		runner:         r,
		token:          token,
		target:         r.opts.username,
		targetPassword: r.opts.password,
		master:         r.opts.username + masterUserSmokeSuffix,
		masterPassword: r.opts.password + masterUserSmokeSuffix,
	}

	return smoke.run(parent)
}

// run executes the checks in order. The master's own login comes first: the in-memory test backend keeps the first
// password it sees for an account, so the master must be created with its own password before any formatted login.
// A last formatted login proves that the failed attempts left the account of the formatted login unchanged.
func (s masterUserSmoke) run(parent context.Context) error {
	if err := s.expectAccount(parent, "own account", s.master, s.masterPassword, s.master); err != nil {
		return err
	}

	ok("grpc-authenticate-master-user-own-account")

	if err := s.expectAccount(parent, "formatted login", s.login(), s.masterPassword, s.target); err != nil {
		return err
	}

	ok("grpc-authenticate-master-user")

	denials := []struct {
		scenario string
		name     string
		username string
		password string
	}{
		{"grpc-authenticate-master-user-target-password-rejected", "master-user login with the target password", s.login(), s.targetPassword},
		{"grpc-authenticate-master-user-wrong-password-rejected", "master-user login with a wrong password", s.login(), s.masterPassword + "-wrong"},
		{"grpc-authenticate-master-password-on-target-rejected", "plain target login with the master password", s.target, s.masterPassword},
	}

	for _, denial := range denials {
		if err := s.runner.expectAuthenticateDenied(parent, s.token, denial.name, denial.username, denial.password); err != nil {
			return err
		}

		ok(denial.scenario)
	}

	// The failures before must not move the formatted login to another account: it still answers for the target.
	if err := s.expectAccount(parent, "formatted login after failures", s.login(), s.masterPassword, s.target); err != nil {
		return err
	}

	ok("grpc-authenticate-master-user-after-failures")

	return nil
}

// login returns the formatted master-user login for the target account.
func (s masterUserSmoke) login() string {
	return s.target + masterUserLoginSeparator + s.master
}

// expectAccount authenticates username and requires the answer to name exactly the account wantAccount.
func (s masterUserSmoke) expectAccount(parent context.Context, label, username, password, wantAccount string) error {
	response, err := s.runner.authenticate(parent, s.token, username, password)
	if err != nil {
		return fmt.Errorf("master-user %s: %w", label, err)
	}

	if got := responseAccount(response); !slices.Equal(got, []string{wantAccount}) {
		return fmt.Errorf("master-user %s answered for account %q, want %q", label, got, wantAccount)
	}

	return nil
}

// responseAccount returns the values of the account attribute that the response itself names.
func responseAccount(response *authv1.AuthResponse) []string {
	return response.GetAttributes()[response.GetAccountField()].GetValues()
}
