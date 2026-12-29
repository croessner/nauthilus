// Copyright (C) 2026 Christian Roessner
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

package luatest

import (
	"fmt"
	"testing"
)

// proxyBackendWrapper supplies the semantic-convention helper that the telemetry mock lacks, then loads the
// bundled proxy backend.
const proxyBackendWrapper = `
local telemetry = require("nauthilus_opentelemetry")
telemetry.semconv = telemetry.semconv or { http_client_attrs = function(attrs) return attrs end }
dofile(%q)
`

func TestBundledLuaProxyBackendForwardsUniqueUserIDField(t *testing.T) {
	tests := []struct {
		name       string
		upstream   string
		wantUnique string
	}{
		{
			name:       "named by upstream",
			upstream:   `{"ok":true,"account_field":"mail","unique_user_id_field":"uid","attributes":{"mail":["alice@example.test"],"uid":["u-1"]}}`,
			wantUnique: "uid",
		},
		{
			name:     "not named by upstream",
			upstream: `{"ok":true,"account_field":"mail","attributes":{"mail":["alice@example.test"]}}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			script := fmt.Sprintf(proxyBackendWrapper, bundledLuaBackendPath(t, "proxy_backend.lua"))
			mock := fmt.Sprintf(`{
  "context": {
    "username": "alice@example.test",
    "password": "synthetic",
    "service": "json",
    "protocol": "imap",
    "session": "proxy-unique-user-id"
  },
  "http_client": {"responses": [{"status_code": 200, "body": %q}]},
  "expected_output": {
    "backend_result": true,
    "backend_return_code": 0,
    "backend_authenticated": true,
    "backend_user_found": true,
    "backend_account_field": "mail",
    "backend_unique_user_id": %q,
    "error_expected": false
  }
}`, test.upstream, test.wantUnique)

			_, result := runLuaMockFixture(t, "bundled_proxy_backend.lua", "backend", script, mock)
			requireLuaMockSuccess(t, result)
		})
	}
}

func TestBundledLuaProxyBackendForwardsIdentityLookupMode(t *testing.T) {
	tests := []struct {
		name     string
		setup    string
		wantPath string
	}{
		{name: "default path", wantPath: "/api/v1/auth/json?mode=no-auth"},
		{
			name:     "path with a query",
			setup:    `nauthilus_proxy_backend = { base_url = "http://upstream.test", auth_path = "/auth?in-memory=0" }`,
			wantPath: "http://upstream.test/auth?in-memory=0&mode=no-auth",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			script := test.setup + fmt.Sprintf(proxyBackendWrapper, bundledLuaBackendPath(t, "proxy_backend.lua"))
			mock := fmt.Sprintf(`{
  "context": {
    "username": "alice@example.test",
    "service": "json",
    "protocol": "imap",
    "session": "proxy-identity-lookup",
    "no_auth": true
  },
  "http_client": {
    "responses": [{"status_code": 200, "body": "{\"ok\":true,\"account_field\":\"mail\",\"attributes\":{\"mail\":[\"alice@example.test\"]}}"}],
    "expected_calls": [{"method": "post", "arg_contains": %q}]
  },
  "expected_output": {
    "backend_result": true,
    "backend_return_code": 0,
    "backend_authenticated": true,
    "backend_user_found": true,
    "backend_account_field": "mail",
    "error_expected": false
  }
}`, test.wantPath)

			_, result := runLuaMockFixture(t, "bundled_proxy_backend_lookup.lua", "backend", script, mock)
			requireLuaMockSuccess(t, result)
		})
	}
}
