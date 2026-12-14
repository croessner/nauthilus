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

package router_test

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	jsoniter "github.com/json-iterator/go"
)

// e2eRouteInventoryPath is the route inventory of the identity-proxy browser E2E, relative to this package.
const e2eRouteInventoryPath = "../../contrib/identity-proxy-e2e/route-inventory.json"

// e2eRouteRequirementSAML marks a route the E2E reaches only when its SAML service provider runs.
const e2eRouteRequirementSAML = "saml"

// e2eRouteInventory is the list of IdP routes the identity-proxy browser E2E must reach. browser-e2e.js fails when a
// listed route was not reached; the tests here keep the list equal to the router, so a new route cannot stay outside
// the E2E unnoticed.
type e2eRouteInventory struct {
	Routes []e2eInventoryRoute `json:"routes"`
}

// e2eInventoryRoute is one route of the inventory. Localized says the router also serves the route with a trailing
// language tag; Exempt names why the E2E cannot reach the route; Requires names an optional part of the E2E stack.
type e2eInventoryRoute struct {
	Method    string `json:"method"`
	Path      string `json:"path"`
	Requires  string `json:"requires,omitempty"`
	Exempt    string `json:"exempt,omitempty"`
	Localized bool   `json:"localized,omitempty"`
}

func TestIDPRoutesMatchE2ERouteInventory(t *testing.T) {
	gin.SetMode(gin.TestMode)

	inventory := loadE2ERouteInventory(t)
	gate := routeDriftGate{
		name:         "identity-proxy E2E",
		source:       "contrib/identity-proxy-e2e/route-inventory.json",
		routes:       filterRouteSet(routeSetFromGinRoutes(buildIDPContractRouter(t).Routes()), withoutAPIPrefix),
		documented:   inventory.operationSet(),
		exceptions:   []routeExceptionList{staticAssetRouteExceptions()},
		exactListing: true,
	}

	if err := gate.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestE2ERouteInventoryEntriesAreWellFormed(t *testing.T) {
	if err := loadE2ERouteInventory(t).validate(); err != nil {
		t.Fatal(err)
	}
}

func TestE2ERouteInventoryRejectsMalformedEntries(t *testing.T) {
	cases := map[string]e2eRouteInventory{
		"duplicate route": {Routes: []e2eInventoryRoute{
			{Method: "GET", Path: "/login"}, {Method: "GET", Path: "/login"},
		}},
		"lower-case method":    {Routes: []e2eInventoryRoute{{Method: "get", Path: "/login"}}},
		"unknown requirement":  {Routes: []e2eInventoryRoute{{Method: "GET", Path: "/login", Requires: "ldap"}}},
		"blank exempt reason":  {Routes: []e2eInventoryRoute{{Method: "GET", Path: "/login", Exempt: " "}}},
		"localized alias path": {Routes: []e2eInventoryRoute{{Method: "GET", Path: "/login/{languageTag}"}}},
		"relative path":        {Routes: []e2eInventoryRoute{{Method: "GET", Path: "login"}}},
		"exempt and optional": {Routes: []e2eInventoryRoute{
			{Method: "GET", Path: "/saml/sso", Requires: "saml", Exempt: "unreachable"},
		}},
	}

	for name, inventory := range cases {
		t.Run(name, func(t *testing.T) {
			if inventory.validate() == nil {
				t.Fatal("route inventory accepted a malformed entry")
			}
		})
	}
}

func TestE2ERouteInventoryGateRejectsWrongLocalization(t *testing.T) {
	routes := routeOperationSet(
		routeOperation{method: contractMethodGet, path: "/login"},
		routeOperation{method: contractMethodGet, path: "/login/{languageTag}"},
	)
	inventory := e2eRouteInventory{Routes: []e2eInventoryRoute{{Method: "GET", Path: "/login"}}}
	gate := routeDriftGate{
		name: contractGateSyntheticName, routes: routes, documented: inventory.operationSet(), exactListing: true,
	}

	err := gate.validate()
	if err == nil || !strings.Contains(err.Error(), "GET /login/{languageTag}") {
		t.Fatalf("error = %v, want the unlisted localized alias", err)
	}
}

// loadE2ERouteInventory reads the route inventory of the identity-proxy browser E2E.
func loadE2ERouteInventory(t *testing.T) e2eRouteInventory {
	t.Helper()

	data, err := os.ReadFile(e2eRouteInventoryPath)
	if err != nil {
		t.Fatalf("read E2E route inventory: %v", err)
	}

	var inventory e2eRouteInventory
	if err = jsoniter.ConfigCompatibleWithStandardLibrary.Unmarshal(data, &inventory); err != nil {
		t.Fatalf("parse E2E route inventory: %v", err)
	}

	return inventory
}

// operationSet expands the inventory into the route operations it lists, localized aliases included. Unlike the
// OpenAPI gate, the inventory names a localized alias explicitly, so the E2E knows which paths carry a language tag.
func (inventory e2eRouteInventory) operationSet() map[routeOperation]struct{} {
	operations := make(map[routeOperation]struct{}, len(inventory.Routes))

	for _, route := range inventory.Routes {
		operation := route.operation()
		operations[operation] = struct{}{}

		if route.Localized {
			operations[operation.withLanguageAlias()] = struct{}{}
		}
	}

	return operations
}

// validate reports the first malformed entry: a duplicate, a method that is not upper case, an unknown requirement,
// an untrimmed exempt reason, an exempt route with a requirement, a relative path or a localized alias listed as a
// route of its own.
func (inventory e2eRouteInventory) validate() error {
	seen := make(map[routeOperation]struct{}, len(inventory.Routes))

	for _, route := range inventory.Routes {
		operation := route.operation()
		if _, duplicate := seen[operation]; duplicate {
			return fmt.Errorf("route %s is listed twice", operation.label())
		}

		seen[operation] = struct{}{}

		if err := route.validate(); err != nil {
			return fmt.Errorf("route %s: %w", operation.label(), err)
		}
	}

	return nil
}

// validate checks the fields of one inventory entry.
func (route e2eInventoryRoute) validate() error {
	if route.Method != strings.ToUpper(route.Method) {
		return fmt.Errorf("method %q must be upper case", route.Method)
	}

	if route.Requires != "" && route.Requires != e2eRouteRequirementSAML {
		return fmt.Errorf("unknown requirement %q", route.Requires)
	}

	if route.Exempt != strings.TrimSpace(route.Exempt) {
		return fmt.Errorf("exempt reason %q must be a trimmed sentence", route.Exempt)
	}

	if !strings.HasPrefix(route.Path, "/") {
		return fmt.Errorf("path %q must start with a slash", route.Path)
	}

	if route.Exempt != "" && route.Requires != "" {
		return errors.New("an exempt route needs no requirement")
	}

	if _, alias := route.operation().withoutLanguageAlias(); alias {
		return errors.New("list the base route with localized=true instead of its alias")
	}

	return nil
}

// operation returns the route operation of the entry in the form the route gates compare.
func (route e2eInventoryRoute) operation() routeOperation {
	return routeOperation{method: strings.ToLower(route.Method), path: route.Path}
}
