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

package config

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestBruteForceRule_MatchesContext_FilterByTenant covers the tenant filter of a bucket rule. An empty request
// tenant is the default tenant, so unlike an absent OIDC client ID it is always filtered.
func TestBruteForceRule_MatchesContext_FilterByTenant(t *testing.T) {
	ip := net.ParseIP("192.0.2.10")

	tests := []struct {
		name   string
		filter []string
		tenant string
		want   bool
	}{
		{name: "no filter matches every tenant", tenant: "acme", want: true},
		{name: "listed named tenant", filter: []string{"acme"}, tenant: "acme", want: true},
		{name: "unlisted named tenant", filter: []string{"acme"}, tenant: "globex", want: false},
		{name: "default tenant is not listed", filter: []string{"acme"}, tenant: "", want: false},
		{name: "empty request tenant is the default tenant", filter: []string{DefaultTenantName}, tenant: "", want: true},
		{name: "explicit default tenant", filter: []string{DefaultTenantName}, tenant: DefaultTenantName, want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rule := &BruteForceRule{IPv4: true, FilterByTenant: test.filter}

			assert.Equal(t, test.want, rule.MatchesFilters("imap", "", test.tenant))
			assert.Equal(t, test.want, rule.MatchesContext("imap", "", test.tenant, ip))
		})
	}
}

// TestValidateBruteForce_FilterByTenant requires every tenant filter entry to name the default tenant or a
// configured tenant.
func TestValidateBruteForce_FilterByTenant(t *testing.T) {
	tests := []struct {
		name    string
		filter  []string
		wantErr string
	}{
		{name: "default and configured tenant", filter: []string{DefaultTenantName, "acme"}},
		{name: "unknown tenant", filter: []string{"acme", "globex"}, wantErr: `references unknown tenant "globex"`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings := &FileSettings{
				Tenants: map[string]*TenantSection{"acme": {}},
				BruteForce: &BruteForceSection{Buckets: []BruteForceRule{{
					Name:           "tenant-rule",
					Period:         time.Hour,
					CIDR:           24,
					IPv4:           true,
					FailedRequests: 5,
					FilterByTenant: test.filter,
				}}},
			}

			err := settings.validateBruteForce()
			if test.wantErr == "" {
				assert.NoError(t, err)

				return
			}

			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), test.wantErr)
				assert.Contains(t, err.Error(), "auth.controls.brute_force.buckets[0].filter_by_tenant[1]")
			}
		})
	}
}
