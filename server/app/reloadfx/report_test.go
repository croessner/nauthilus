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

package reloadfx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/app/opsfx"
	"github.com/croessner/nauthilus/v4/server/pluginruntime"
	"github.com/croessner/nauthilus/v4/server/reloadclass"
)

// restartClassesTestError is a rejection that names restart-bound classes, like the production restart baseline.
type restartClassesTestError struct {
	classes []string
}

// Error names the injected classes.
func (e restartClassesTestError) Error() string {
	return fmt.Sprintf("restart required: %v", e.classes)
}

// Unwrap exposes the shared restart-required cause.
func (restartClassesTestError) Unwrap() error {
	return reloadclass.ErrRestartRequired
}

// RestartClasses returns the injected classes.
func (e restartClassesTestError) RestartClasses() []string {
	return e.classes
}

// fakeCandidateChecker records commit-free checks and returns an injected verdict.
type fakeCandidateChecker struct {
	err   error
	calls int
}

// Check records one check of a candidate.
func (c *fakeCandidateChecker) Check(context.Context, configfx.Snapshot) error {
	c.calls++

	return c.err
}

// reportTestManager wires a manager from fakes; a nil checker leaves validation unavailable.
func reportTestManager(
	reloader *fakeReloader,
	coordinator *fakeGenerationCoordinator,
	checker CandidateChecker,
	reloadables ...Reloadable,
) *Manager {
	return NewManager(managerIn{
		Gate:        opsfx.NewGate(),
		Reloader:    reloader,
		Coordinator: coordinator,
		Checker:     checker,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Reloadables: reloadables,
	})
}

// reloadOutcomeCase is one reload with injected failures and the report it must produce.
type reloadOutcomeCase struct {
	prepareErr    error
	generationErr error
	componentErr  error
	name          string
	want          Outcome
	wantClasses   []string
	wantMessages  int
	wantPublished bool
}

// assertReport fails unless report carries the outcome, classes, and messages the case expects for a measured
// attempt on generation 7.
func (c reloadOutcomeCase) assertReport(t *testing.T, report Report) {
	t.Helper()

	if report.Outcome != c.want || report.Published() != c.wantPublished {
		t.Fatalf("outcome = %q published = %v, want %q and %v",
			report.Outcome, report.Published(), c.want, c.wantPublished)
	}

	if !slices.Equal(report.RestartClasses, c.wantClasses) {
		t.Fatalf("restart classes = %v, want %v", report.RestartClasses, c.wantClasses)
	}

	if got := len(report.Messages()); got != c.wantMessages {
		t.Fatalf("messages = %v, want %d", report.Messages(), c.wantMessages)
	}

	if report.Generation != 7 || report.StartedAt.IsZero() || report.Duration < 0 {
		t.Fatalf("report = %+v, want generation 7 and a measured attempt", report)
	}
}

func TestReloadWithReportClassifiesEveryOutcome(t *testing.T) {
	errComponent := errors.New("component failed")
	errInvalid := errors.New("candidate is invalid")
	errPluginRestart := fmt.Errorf("%w: plugin module %q: %w", pluginruntime.ErrRestartRequired, "sample", errInvalid)
	classes := []string{"backend order", "LDAP workers"}

	tests := []reloadOutcomeCase{
		{name: "applied", want: OutcomeApplied, wantPublished: true},
		{name: "invalid document", prepareErr: errInvalid, want: OutcomeRejected, wantMessages: 1},
		{name: "rejected generation", generationErr: errInvalid, want: OutcomeRejected, wantMessages: 1},
		{
			name:          "restart-bound change",
			generationErr: errors.Join(errPluginRestart, restartClassesTestError{classes: classes}),
			want:          OutcomeRestartRequired, wantClasses: classes, wantMessages: 2,
		},
		{
			// Server-owned classes, such as the live OIDC token authority, are restart-bound without any plugin.
			name:          "server-class restart-bound change",
			generationErr: fmt.Errorf("%w: live OIDC token authority changed", reloadclass.ErrRestartRequired),
			want:          OutcomeRestartRequired, wantMessages: 1,
		},
		{
			// A restart cannot apply an invalid document, so the invalid part decides the outcome.
			name:          "invalid and restart-bound change",
			generationErr: errors.Join(errInvalid, restartClassesTestError{classes: classes}),
			want:          OutcomeRejected, wantClasses: classes, wantMessages: 2,
		},
		{
			name:         "component failure after publication",
			componentErr: errComponent, want: OutcomeAppliedWithErrors, wantMessages: 1, wantPublished: true,
		},
		{
			name:          "retirement failure after publication",
			generationErr: committedGenerationTestError{err: errComponent},
			want:          OutcomeAppliedWithErrors, wantMessages: 1, wantPublished: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reloader := &fakeReloader{snap: configfx.Snapshot{Version: 7}, err: test.prepareErr}
			coordinator := &fakeGenerationCoordinator{err: test.generationErr}
			component := &recordingReloadable{name: "component", rec: &callRecorder{}, err: test.componentErr}
			manager := reportTestManager(reloader, coordinator, nil, component)

			if _, ok := manager.LastReload(); ok {
				t.Fatal("LastReload() reports a reload before the first one")
			}

			report := manager.ReloadWithReport(t.Context())
			test.assertReport(t, report)

			last, ok := manager.LastReload()
			if !ok || last.Outcome != report.Outcome || !last.StartedAt.Equal(report.StartedAt) {
				t.Fatalf("LastReload() = %+v, %v, want the returned report", last, ok)
			}
		})
	}
}

func TestValidatePublishesNothing(t *testing.T) {
	errInvalid := errors.New("candidate is invalid")

	tests := []struct {
		checker    *fakeCandidateChecker
		prepareErr error
		name       string
		want       Outcome
		wantChecks int
	}{
		{name: "valid", checker: &fakeCandidateChecker{}, want: OutcomeValid, wantChecks: 1},
		{name: "invalid document", checker: &fakeCandidateChecker{}, prepareErr: errInvalid, want: OutcomeRejected},
		{name: "rejected check", checker: &fakeCandidateChecker{err: errInvalid}, want: OutcomeRejected, wantChecks: 1},
		{
			name:    "restart-bound change",
			checker: &fakeCandidateChecker{err: restartClassesTestError{classes: []string{"backend order"}}},
			want:    OutcomeRestartRequired, wantChecks: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reloader := &fakeReloader{snap: configfx.Snapshot{Version: 3}, err: test.prepareErr}
			coordinator := &fakeGenerationCoordinator{}
			recorder := &callRecorder{}
			manager := reportTestManager(
				reloader, coordinator, test.checker, &recordingReloadable{name: "component", rec: recorder},
			)

			report := manager.Validate(t.Context())

			if report.Outcome != test.want || report.Published() || report.Generation != 3 {
				t.Fatalf("report = %+v, want outcome %q, nothing published, generation 3", report, test.want)
			}

			if test.checker.calls != test.wantChecks {
				t.Fatalf("checks = %d, want %d", test.checker.calls, test.wantChecks)
			}

			if coordinator.calls.Load() != 0 || len(recorder.snapshot()) != 0 {
				t.Fatal("validation applied the candidate")
			}

			if _, ok := manager.LastReload(); ok {
				t.Fatal("validation was recorded as a reload")
			}
		})
	}
}

func TestValidateWithoutCheckerIsUnavailable(t *testing.T) {
	reloader := &fakeReloader{snap: configfx.Snapshot{Version: 1}, err: errors.New("candidate is invalid")}
	manager := reportTestManager(reloader, &fakeGenerationCoordinator{}, nil)

	report := manager.Validate(t.Context())
	if report.Outcome != OutcomeRejected || !errors.Is(report.Err, ErrValidationUnavailable) {
		t.Fatalf("report = %+v, want a rejection for unavailable validation", report)
	}

	if reloader.calls.Load() != 0 {
		t.Fatal("a process that cannot check a candidate prepared one")
	}
}

func TestValidateForACallerThatGaveUpPreparesNothing(t *testing.T) {
	reloader := &fakeReloader{snap: configfx.Snapshot{Version: 1}}
	checker := &fakeCandidateChecker{}
	manager := reportTestManager(reloader, &fakeGenerationCoordinator{}, checker)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	report := manager.Validate(ctx)
	if !errors.Is(report.Err, context.Canceled) || reloader.calls.Load() != 0 || checker.calls != 0 {
		t.Fatalf("report = %+v after %d preparations and %d checks, want a canceled attempt without either",
			report, reloader.calls.Load(), checker.calls)
	}
}

func TestReportUnavailableMeansNoVerdictOnTheDocument(t *testing.T) {
	tests := map[string]struct {
		err  error
		want bool
	}{
		"no checker":            {err: ErrValidationUnavailable, want: true},
		"plugin runtime":        {err: fmt.Errorf("prepare: %w", pluginruntime.ErrNotReady), want: true},
		"invalid document":      {err: errors.New("candidate is invalid")},
		"restart-bound change":  {err: restartClassesTestError{classes: []string{"backend order"}}},
		"success":               {},
		"joined with a verdict": {err: errors.Join(pluginruntime.ErrNotReady, errors.New("invalid")), want: true},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if got := (Report{Err: test.err}).Unavailable(); got != test.want {
				t.Fatalf("Unavailable() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestReportMessagesFlattenJoinedErrors(t *testing.T) {
	nested := errors.Join(errors.New("first"), errors.Join(errors.New("second"), errors.New("third")))
	wrapped := fmt.Errorf("context: %w", errors.New("fourth"))
	// One sentence with two causes is one reason: splitting it would drop the words between the causes.
	sentence := fmt.Errorf("%w: plugin module %q: %w", pluginruntime.ErrRestartRequired, "sample", errors.New("fifth"))

	got := Report{Err: errors.Join(nested, wrapped, sentence)}.Messages()
	want := []string{"first", "second", "third", "context: fourth", sentence.Error()}

	if !slices.Equal(got, want) {
		t.Fatalf("Messages() = %v, want %v", got, want)
	}

	if messages := (Report{}).Messages(); messages != nil {
		t.Fatalf("Messages() of a success = %v, want none", messages)
	}
}
