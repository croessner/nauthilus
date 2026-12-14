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
	"errors"
	"slices"
	"testing"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/pluginruntime"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// candidateCheckFixture is a coordinator with one committed generation built from the restart baseline fixtures.
type candidateCheckFixture struct {
	coordinator *Coordinator
	store       *policyruntime.GenerationStore
	artifacts   restartBaselineArtifacts
}

// newCandidateCheckFixture commits the boot configuration as generation one.
func newCandidateCheckFixture(t *testing.T) candidateCheckFixture {
	t.Helper()

	artifacts := newRestartBaselineArtifacts(t)
	boot := restartBaselineCandidate(t, artifacts)

	validator, err := NewRestartBaseline(boot)
	if err != nil {
		t.Fatalf("NewRestartBaseline() error = %v", err)
	}

	t.Cleanup(validator.Close)

	store := policyruntime.NewGenerationStore()

	coordinator := newRestartBaselineCoordinator(t, store, boot, validator)
	if err = coordinator.Apply(t.Context(), configfx.Snapshot{File: boot, Version: 1}); err != nil {
		t.Fatalf("Apply(G1) error = %v", err)
	}

	return candidateCheckFixture{coordinator: coordinator, store: store, artifacts: artifacts}
}

// candidate returns a fresh candidate of the boot configuration.
func (f candidateCheckFixture) candidate(t *testing.T) *config.FileSettings {
	t.Helper()

	return restartBaselineCandidate(t, f.artifacts)
}

func TestRestartBaselineNamesEveryDifferingClass(t *testing.T) {
	fixture := newCandidateCheckFixture(t)

	candidate := fixture.candidate(t)
	candidate.Server.Redis.Prefix = "changed"
	candidate.Server.Backends[0], candidate.Server.Backends[1] = candidate.Server.Backends[1], candidate.Server.Backends[0]
	candidate.LDAP.Config.LookupPoolSize++

	err := fixture.coordinator.restart.Validate(candidate)

	var restart *RestartRequiredError
	if !errors.As(err, &restart) || !errors.Is(err, pluginruntime.ErrRestartRequired) {
		t.Fatalf("Validate() error = %v, want a RestartRequiredError wrapping ErrRestartRequired", err)
	}

	want := []string{restartClassStorage, restartClassBackendOrder, restartClassLDAP}
	if got := restart.RestartClasses(); !slices.Equal(got, want) {
		t.Fatalf("RestartClasses() = %q, want %q", got, want)
	}

	restart.RestartClasses()[0] = "mutated"

	if got := restart.RestartClasses(); !slices.Equal(got, want) {
		t.Fatalf("RestartClasses() after caller mutation = %q, want %q", got, want)
	}
}

func TestCoordinatorCheckPublishesNothing(t *testing.T) {
	fixture := newCandidateCheckFixture(t)
	active := fixture.store.Active()

	reloadable := fixture.candidate(t)
	reloadable.Server.Log.JSON = true

	if err := fixture.coordinator.Check(t.Context(), configfx.Snapshot{File: reloadable, Version: 2}); err != nil {
		t.Fatalf("Check(logging-only candidate) error = %v", err)
	}

	if fixture.store.Active() != active {
		t.Fatal("Check() replaced the active generation")
	}

	if snapshot := reloadable.ArtifactSnapshot(); snapshot == nil || !snapshot.IsReleased() {
		t.Fatal("Check() retained the artifact bytes of an accepted candidate")
	}

	drifted := fixture.candidate(t)
	drifted.Server.Redis.Prefix = "changed"

	err := fixture.coordinator.Check(t.Context(), configfx.Snapshot{File: drifted, Version: 2})
	if !errors.Is(err, pluginruntime.ErrRestartRequired) {
		t.Fatalf("Check(drift) error = %v, want ErrRestartRequired", err)
	}

	if snapshot := drifted.ArtifactSnapshot(); snapshot == nil || !snapshot.IsReleased() {
		t.Fatal("Check() retained the artifact bytes of a rejected candidate")
	}

	// A check consumes neither the generation number nor the candidate slot of a later reload.
	applied := fixture.candidate(t)
	applied.Server.Log.JSON = true

	if err = fixture.coordinator.Apply(t.Context(), configfx.Snapshot{File: applied, Version: 2}); err != nil {
		t.Fatalf("Apply() after Check() error = %v", err)
	}

	if generation := fixture.store.Active(); generation == nil || generation.ID() != 2 {
		t.Fatalf("active generation after Apply() = %v, want generation 2", generation)
	}
}

func TestCoordinatorCheckRejectsIncompleteInput(t *testing.T) {
	fixture := newCandidateCheckFixture(t)

	if err := fixture.coordinator.Check(t.Context(), configfx.Snapshot{}); !errors.Is(err, policyruntime.ErrInvalidGeneration) {
		t.Fatalf("Check(empty snapshot) error = %v, want ErrInvalidGeneration", err)
	}
}

func TestCoordinatorCheckValidatesPluginConfigWithoutApplyingIt(t *testing.T) {
	harness := newPluginReloadHarness(t)
	candidate := harness.candidate(t, changedReloadable)

	if err := harness.coordinator.Check(t.Context(), configfx.Snapshot{File: candidate, Version: 2}); err != nil {
		t.Fatalf("Check() error = %v", err)
	}

	harness.assertActiveGeneration(t, 1)
	harness.assertRunnerValue(t, reloadTestOld)

	if len(harness.probe.validatedAt) != 1 || len(harness.probe.reconfiguredAt) != 0 {
		t.Fatalf("validated at %v, reconfigured at %v; want one validation and no reconfigure",
			harness.probe.validatedAt, harness.probe.reconfiguredAt)
	}

	harness.probe.validateErr = errReloadTestRejected

	err := harness.coordinator.Check(t.Context(), configfx.Snapshot{File: harness.candidate(t, changedReloadable), Version: 2})
	if !errors.Is(err, errReloadTestRejected) {
		t.Fatalf("Check() error = %v, want the plugin rejection", err)
	}

	harness.probe.validateErr = nil

	// The checked change is still pending: a reload applies it.
	if err = harness.apply(t, harness.candidate(t, changedReloadable)); err != nil {
		t.Fatalf("Apply() after Check() error = %v", err)
	}

	harness.assertRunnerValue(t, reloadTestNew)
}
