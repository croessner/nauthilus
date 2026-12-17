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
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	management "github.com/croessner/nauthilus/v4/server/openapi/generated/management"
)

const (
	managedClaimScenario = "managed-client-resource-claim"

	// claimedProblemType is the problem type of a resource indicator another owner holds.
	claimedProblemType = "urn:nauthilus:problem:client-claimed"

	// claimedField is the place of the first resource indicator of a client.
	claimedField = "token_introspection.resources[0]"
)

// runClaimChecks proves that a resource indicator has one managed owner on edge-b: a second resource server cannot
// claim it, the claim is given up with the delete of its owner, and the second server then claims it.
func (s *managedGRPCSmoke) runClaimChecks(parent context.Context, run string) error {
	resource := fmt.Sprintf("https://claims-%s.e2e.test/api", run)
	first := "e2e-claim-first-" + run
	second := "e2e-claim-second-" + run

	if err := s.createResourceServer(parent, first, resource, http.StatusCreated); err != nil {
		return err
	}

	if err := s.createResourceServer(parent, second, resource, http.StatusConflict); err != nil {
		return err
	}

	for _, step := range []func() error{
		func() error { return s.deleteClient(parent, first) },
		func() error { return s.createResourceServer(parent, second, resource, http.StatusCreated) },
		func() error { return s.deleteClient(parent, second) },
	} {
		if err := step(); err != nil {
			return err
		}
	}

	ok(managedClaimScenario)

	return nil
}

// createResourceServer creates a managed resource server that owns one resource indicator and checks the answer: 201,
// or 409 with the claimed problem that names the place of the indicator.
func (s *managedGRPCSmoke) createResourceServer(parent context.Context, id, resource string, want int) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	body, err := resourceServerWrite(id, resource)
	if err != nil {
		return err
	}

	response, err := s.api.CreateOIDCClient(ctx, &management.CreateOIDCClientParams{}, body)
	if err != nil {
		return fmt.Errorf("%s: create resource server %s: %w", managedClaimScenario, id, err)
	}

	if response.StatusCode() != want {
		return fmt.Errorf("%s: create resource server %s: status=%d want=%d body=%s",
			managedClaimScenario, id, response.StatusCode(), want, string(response.Body))
	}

	if want == http.StatusConflict && !claimedProblem(response.ApplicationproblemJSON409) {
		return fmt.Errorf("%s: create resource server %s: the conflict is no claim of %s: %s",
			managedClaimScenario, id, claimedField, string(response.Body))
	}

	return nil
}

// claimedProblem reports whether a problem is the claim conflict of the first resource indicator.
func claimedProblem(problem *management.OIDCClientProblem) bool {
	if problem == nil || problem.Type != claimedProblemType || problem.Errors == nil || len(*problem.Errors) != 1 {
		return false
	}

	return (*problem.Errors)[0].Field == claimedField
}

// resourceServerWrite returns the write of a confidential service client that owns a resource indicator and admits
// the user tokens of every managed client. The generated type nests the introspection settings in an anonymous
// struct, so the write is built from its JSON form.
func resourceServerWrite(id, resource string) (management.OIDCClientWrite, error) {
	raw, err := json.Marshal(map[string]any{
		"client_id":           id,
		"grant_types":         []string{"client_credentials"},
		"scopes":              []string{definitions.ScopeAuthenticate},
		"token_introspection": map[string]any{"resources": []string{resource}, "managed_clients": true},
	})
	if err != nil {
		return management.OIDCClientWrite{}, err
	}

	var write management.OIDCClientWrite

	return write, json.Unmarshal(raw, &write)
}

// deleteClient deletes a managed client at any revision.
func (s *managedGRPCSmoke) deleteClient(parent context.Context, id string) error {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()

	response, err := s.api.DeleteOIDCClient(ctx, id, &management.DeleteOIDCClientParams{IfMatch: "*"})
	if err != nil {
		return fmt.Errorf("delete managed client %s: %w", id, err)
	}

	if response.StatusCode() != http.StatusOK {
		return fmt.Errorf("delete managed client %s: status=%d body=%s", id, response.StatusCode(), string(response.Body))
	}

	return nil
}
