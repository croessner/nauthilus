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

package accountcache

import (
	"errors"
	"slices"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
)

// tenantSelectionConfig returns a configuration with the default tenant and tenant acme.
func tenantSelectionConfig() config.File {
	return (&config.FileSettings{}).WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{
		"acme": {"login.acme.test"},
	}))
}

func TestTenantSelectionAccounts(t *testing.T) {
	cfg := tenantSelectionConfig()
	cases := []struct {
		name      string
		selection TenantSelection
		want      []string
	}{
		{name: "zero value selects every tenant", selection: TenantSelection{}, want: []string{"bob", "acme\x1fbob"}},
		{name: "named tenant", selection: mustSelectTenant(t, cfg, "acme"), want: []string{"acme\x1fbob"}},
		{name: "default tenant", selection: mustSelectTenant(t, cfg, config.DefaultTenantName), want: []string{"bob"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.selection.Accounts(cfg, []string{"bob"}); !slices.Equal(got, tc.want) {
				t.Fatalf("Accounts() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSelectTenantRejectsUnknownTenant(t *testing.T) {
	if _, err := SelectTenant(tenantSelectionConfig(), "other"); !errors.Is(err, ErrUnknownTenant) {
		t.Fatalf("SelectTenant(other) error = %v, want ErrUnknownTenant", err)
	}
}

func TestTenantSelectionIncludesMappingField(t *testing.T) {
	cfg := tenantSelectionConfig()
	acme := mustSelectTenant(t, cfg, "acme")
	defaultTenant := mustSelectTenant(t, cfg, config.DefaultTenantName)
	cases := []struct {
		field       string
		wantAcme    bool
		wantDefault bool
	}{
		{field: "bob|imap|", wantDefault: true},
		{field: "bob|oidc|client-a", wantDefault: true},
		{field: "bob|oidc|acme\x1fclient-a", wantAcme: true},
		{field: "bob|imap|acme\x1f", wantAcme: true},
		{field: "bob", wantDefault: true},
	}

	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			if got := acme.IncludesMappingField(tc.field); got != tc.wantAcme {
				t.Fatalf("acme includes %q = %t, want %t", tc.field, got, tc.wantAcme)
			}

			if got := defaultTenant.IncludesMappingField(tc.field); got != tc.wantDefault {
				t.Fatalf("default includes %q = %t, want %t", tc.field, got, tc.wantDefault)
			}

			if !(TenantSelection{}).IncludesMappingField(tc.field) {
				t.Fatalf("all tenants must include %q", tc.field)
			}
		})
	}
}

// mustSelectTenant selects tenant or fails the test.
func mustSelectTenant(t *testing.T, cfg config.File, tenant string) TenantSelection {
	t.Helper()

	selection, err := SelectTenant(cfg, tenant)
	if err != nil {
		t.Fatalf("SelectTenant(%q) error = %v", tenant, err)
	}

	return selection
}
