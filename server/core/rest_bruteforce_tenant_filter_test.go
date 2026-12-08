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
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/config"
	bf "github.com/croessner/nauthilus/v4/server/model/bruteforce"
)

// TestCollectBruteForceRuleTargets_TenantFilter covers the flush of tenant-filtered buckets: the flush reaches the
// buckets of every filtered tenant in the selection, and the network ban stays global.
func TestCollectBruteForceRuleTargets_TenantFilter(t *testing.T) {
	tests := []struct {
		name      string
		filter    []string
		selection string
		flushed   []string
		kept      []string
	}{
		{name: "every tenant", filter: []string{config.DefaultTenantName, adminTenantName}, flushed: []string{config.DefaultTenantName, adminTenantName}},
		{name: "default tenant only", filter: []string{config.DefaultTenantName, adminTenantName}, selection: config.DefaultTenantName, flushed: []string{config.DefaultTenantName}, kept: []string{adminTenantName}},
		{name: "rule of another tenant", filter: []string{adminTenantName}, selection: config.DefaultTenantName, kept: []string{adminTenantName}},
		{name: "named tenant only", filter: []string{config.DefaultTenantName, adminTenantName}, selection: adminTenantName, flushed: []string{adminTenantName}, kept: []string{config.DefaultTenantName}},
		{name: "rule of the default tenant", filter: []string{config.DefaultTenantName}, selection: adminTenantName, kept: []string{config.DefaultTenantName}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			setupMinimalTestConfig(t)

			rule := config.BruteForceRule{
				Name:           "tenant-rule",
				Period:         time.Hour,
				CIDR:           24,
				IPv4:           true,
				FailedRequests: 5,
				FilterByTenant: test.filter,
			}
			configureBruteForceFlushTestConfig(t, nil, rule)
			config.GetFile().(*config.FileSettings).WithTestTenantSet(config.NewTestTenantSet(false, map[string][]string{
				adminTenantName: {"login.acme.test"},
			}))

			deps, _ := setupRestAdminDepsWithMock(t)

			selection, err := accountcache.SelectTenant(deps.effectiveCfg(), test.selection)
			if err != nil {
				t.Fatalf("SelectTenant(%q) failed: %v", test.selection, err)
			}

			deps.tenants = selection
			ctx := newTestGinContext()
			plan := newBruteForceFlushPlan()

			if err = collectBruteForceRuleTargets(plan, ctx, deps, "guid", &bf.FlushRuleCmd{IPAddress: "192.0.2.10", RuleName: "*"}, &rule); err != nil {
				t.Fatalf("collectBruteForceRuleTargets failed: %v", err)
			}

			if len(plan.banTargets) != 1 {
				t.Fatalf("expected the global ban of the rule network, got %d ban targets", len(plan.banTargets))
			}

			assertTenantBucketKeys(t, plan, test.flushed, true)
			assertTenantBucketKeys(t, plan, test.kept, false)
		})
	}
}

// assertTenantBucketKeys checks whether the flush plan unlinks the bucket keys of each tenant.
func assertTenantBucketKeys(t *testing.T, plan *bruteForceFlushPlan, tenants []string, want bool) {
	t.Helper()

	for _, tenant := range tenants {
		hashTag := "|tenant=" + tenant + "}"
		found := false

		for key := range plan.bucketKeys {
			if strings.Contains(key, hashTag) {
				found = true

				break
			}
		}

		if found != want {
			t.Fatalf("bucket keys of tenant %q flushed = %t, want %t; keys: %v", tenant, found, want, plan.bucketKeys.GetStringSlice())
		}
	}
}
