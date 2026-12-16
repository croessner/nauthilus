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

package policyfx

import (
	"reflect"
	"testing"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/managedlist/managedlisttest"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// TestSecretSourceStatusFollowsTheActiveGeneration verifies that the status source answers only once a
// generation is active, and then from that generation's configuration.
func TestSecretSourceStatusFollowsTheActiveGeneration(t *testing.T) {
	if SecretSourceStatus(nil) != nil {
		t.Fatal("SecretSourceStatus(nil) is a source, want nil")
	}

	policyStore := policyruntime.NewGenerationStore()
	source := SecretSourceStatus(policyStore)

	if _, ok := source(); ok {
		t.Fatal("source() reports a status before a generation is active")
	}

	configured := managedListReferenceConfig(t, true)
	if configured.Runtime == nil {
		configured.Runtime = &config.RuntimeSection{}
	}

	configured.Runtime.Secrets.Strict = true
	lists, _ := managedlisttest.Start(t, configured)

	coordinator := newProductionPolicyCoordinator(t, configured, policyStore, unusedTokenFactory, WithManagedLists(lists))
	if err := coordinator.Apply(t.Context(), configfx.Snapshot{File: configured, Version: 1}); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}

	status, ok := source()
	if !ok || !reflect.DeepEqual(status, configured.SecretSources()) || !status.Strict {
		t.Fatalf("source() = %+v (%t), want the status of the active configuration", status, ok)
	}
}
