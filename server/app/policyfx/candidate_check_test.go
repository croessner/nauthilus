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
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/pluginruntime"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
	"github.com/croessner/nauthilus/v4/server/secret"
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

// TestRestartBaselineNamesTheManagedStore verifies that a changed connection to the managed resource store is
// reported under its own class, so that an operator reads what has to be restarted for.
func TestRestartBaselineNamesTheManagedStore(t *testing.T) {
	mutations := map[string]func(*config.FileSettings){
		"endpoints": func(candidate *config.FileSettings) {
			candidate.Storage.Etcd.Endpoints = []string{"https://other:2379"}
		},
		"root":          func(candidate *config.FileSettings) { candidate.Storage.Etcd.Root = "/changed" },
		"password":      func(candidate *config.FileSettings) { candidate.Storage.Etcd.Password = secret.New("changed") },
		"start timeout": func(candidate *config.FileSettings) { candidate.Storage.Etcd.StartTimeout = time.Minute },
		"disabled":      func(candidate *config.FileSettings) { candidate.Storage.Etcd = config.EtcdSection{} },
	}

	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			fixture := newCandidateCheckFixture(t)
			candidate := fixture.candidate(t)
			mutate(candidate)

			var restart *RestartRequiredError
			if err := fixture.coordinator.restart.Validate(candidate); !errors.As(err, &restart) {
				t.Fatalf("Validate() error = %v, want a RestartRequiredError", err)
			}

			if got := restart.RestartClasses(); !slices.Contains(got, restartClassManagedStore) {
				t.Fatalf("RestartClasses() = %q, want %q among them", got, restartClassManagedStore)
			}
		})
	}
}

// TestRestartBaselineTakesWrittenOutEtcdDefaultsAsNoChange verifies that a managed store section with its
// defaults written out compares equal to one that leaves them out: no restart is asked for nothing.
func TestRestartBaselineTakesWrittenOutEtcdDefaultsAsNoChange(t *testing.T) {
	short := &config.FileSettings{Storage: &config.StorageSection{Etcd: config.EtcdSection{
		Endpoints: []string{"etcd-0:2379"},
	}}}
	written := &config.FileSettings{Storage: &config.StorageSection{Etcd: config.EtcdSection{
		Endpoints: []string{"etcd-0:2379"}, Root: "/nauthilus", DialTimeout: 5 * time.Second,
		RequestTimeout: 5 * time.Second, StartTimeout: 2 * time.Minute,
	}}}

	if !reflect.DeepEqual(restartManagedStore(short), restartManagedStore(written)) {
		t.Fatalf("restartManagedStore() = %+v and %+v, want the same projection", restartManagedStore(short), restartManagedStore(written))
	}

	written.Storage.Etcd.Root = "/other"

	if reflect.DeepEqual(restartManagedStore(short), restartManagedStore(written)) {
		t.Fatal("restartManagedStore() ignores a changed root")
	}

	if off := restartManagedStore(&config.FileSettings{}); !reflect.DeepEqual(off, config.EtcdSection{}) {
		t.Fatalf("restartManagedStore() without the section = %+v, want the empty section", off)
	}
}

// TestRestartBaselineNamesManagedLists verifies that switching managed lists or changing their bounds asks for
// a restart: the kind and its rules are built once at start.
func TestRestartBaselineNamesManagedLists(t *testing.T) {
	mutations := map[string]func(*config.ManagedListsConfig){
		"switched on":  func(lists *config.ManagedListsConfig) { lists.Enabled = true },
		"bound":        func(lists *config.ManagedListsConfig) { lists.Enabled, lists.MaxElements = true, 5 },
		"grace period": func(lists *config.ManagedListsConfig) { lists.Enabled, lists.DeletionGracePeriod = true, time.Hour },
	}

	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			fixture := newCandidateCheckFixture(t)
			candidate := fixture.candidate(t)
			lists := &config.ManagedListsConfig{}
			mutate(lists)

			if candidate.Auth == nil {
				candidate.Auth = &config.AuthSection{}
			}

			candidate.Auth.Controls.ManagedLists = lists

			var restart *RestartRequiredError
			if err := fixture.coordinator.restart.Validate(candidate); !errors.As(err, &restart) {
				t.Fatalf("Validate() error = %v, want a RestartRequiredError", err)
			}

			if got := restart.RestartClasses(); !slices.Contains(got, restartClassManagedLists) {
				t.Fatalf("RestartClasses() = %q, want %q among them", got, restartClassManagedLists)
			}
		})
	}

	short := &config.FileSettings{Auth: &config.AuthSection{Controls: config.AuthControlsSection{
		ManagedLists: &config.ManagedListsConfig{Enabled: true},
	}}}
	written := &config.FileSettings{Auth: &config.AuthSection{Controls: config.AuthControlsSection{
		ManagedLists: &config.ManagedListsConfig{Enabled: true, MaxElements: 10000, DeletionGracePeriod: 15 * time.Minute},
	}}}

	if !reflect.DeepEqual(restartManagedLists(short), restartManagedLists(written)) {
		t.Fatalf("restartManagedLists() = %+v and %+v, want the same projection", restartManagedLists(short), restartManagedLists(written))
	}

	if off := restartManagedLists(&config.FileSettings{Auth: &config.AuthSection{Controls: config.AuthControlsSection{
		ManagedLists: &config.ManagedListsConfig{MaxElements: 3},
	}}}); !reflect.DeepEqual(off, config.ManagedListsConfig{}) {
		t.Fatalf("restartManagedLists() of switched-off lists = %+v, want the empty projection", off)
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

// TestRestartBaselineNamesOperationsDiagnostics verifies that the operations diagnostics service, which is built
// once at start, asks for a restart when it is switched or when a credential of a source rotates.
func TestRestartBaselineNamesOperationsDiagnostics(t *testing.T) {
	enabledLoki := func(token string) config.OperationsDiagnosticsSection {
		return config.OperationsDiagnosticsSection{Enabled: true, Sources: config.OperationsDiagnosticsSources{
			Loki: config.HistoricalDiagnosticsSource{Enabled: true, URL: "https://loki.example.test", BearerToken: secret.New(token)},
		}}
	}

	mutations := map[string]config.OperationsDiagnosticsSection{
		"switched on":    {Enabled: true},
		"bearer rotated": enabledLoki("rotated-token"),
	}

	for name, section := range mutations {
		t.Run(name, func(t *testing.T) {
			fixture := newCandidateCheckFixture(t)
			candidate := fixture.candidate(t)

			if candidate.Observability == nil {
				candidate.Observability = &config.ObservabilitySection{}
			}

			candidate.Observability.Diagnostics.Operations = section

			var restart *RestartRequiredError
			if err := fixture.coordinator.restart.Validate(candidate); !errors.As(err, &restart) {
				t.Fatalf("Validate() error = %v, want a RestartRequiredError", err)
			}

			if got := restart.RestartClasses(); !slices.Contains(got, restartClassDiagnostics) {
				t.Fatalf("RestartClasses() = %q, want %q among them", got, restartClassDiagnostics)
			}
		})
	}

	withDiagnostics := func(section config.OperationsDiagnosticsSection) *config.FileSettings {
		return &config.FileSettings{Observability: &config.ObservabilitySection{Diagnostics: config.DiagnosticsSection{Operations: section}}}
	}

	short := enabledLoki("token")
	written := enabledLoki("token")
	written.Sources.Loki.Timeout = written.Sources.Loki.GetTimeout()
	written.Sources.Loki.MaxSeries = written.Sources.Loki.GetMaxSeries()

	if !reflect.DeepEqual(restartOperationsDiagnostics(withDiagnostics(short)), restartOperationsDiagnostics(withDiagnostics(written))) {
		t.Fatal("restartOperationsDiagnostics() takes written-out defaults as a change")
	}

	if reflect.DeepEqual(restartOperationsDiagnostics(withDiagnostics(short)), restartOperationsDiagnostics(withDiagnostics(enabledLoki("other")))) {
		t.Fatal("restartOperationsDiagnostics() ignores a rotated bearer token")
	}

	disabled := enabledLoki("token")
	disabled.Enabled = false

	if off := restartOperationsDiagnostics(withDiagnostics(disabled)); !reflect.DeepEqual(off, config.OperationsDiagnosticsSection{}) {
		t.Fatalf("restartOperationsDiagnostics() of a disabled service = %+v, want the empty section", off)
	}
}
