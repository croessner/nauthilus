// Copyright (C) 2025 Christian Rößner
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
	"log/slog"
	"sort"
	"sync/atomic"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/app/opsfx"

	"go.uber.org/fx"
)

// Manager coordinates a configuration reload.
//
// A reload is serialized via opsfx.Gate, prepares config off-side, commits the complete
// policy generation, and then calls non-policy Reloadable components in deterministic order.
type Manager struct {
	gate        *opsfx.Gate
	reloader    configfx.Reloader
	coordinator GenerationCoordinator
	checker     CandidateChecker
	logger      *slog.Logger
	reloadables []Reloadable
	last        atomic.Pointer[Report]
}

type managerIn struct {
	fx.In

	Gate        *opsfx.Gate
	Reloader    configfx.Reloader
	Coordinator GenerationCoordinator
	Checker     CandidateChecker `optional:"true"`
	Logger      *slog.Logger

	Reloadables []Reloadable `group:"reloadables"`
}

// NewManager constructs a reload Manager.
func NewManager(in managerIn) *Manager {
	rls := append([]Reloadable(nil), in.Reloadables...)
	sort.SliceStable(rls, func(i, j int) bool {
		if rls[i].Order() == rls[j].Order() {
			return rls[i].Name() < rls[j].Name()
		}

		return rls[i].Order() < rls[j].Order()
	})

	return &Manager{
		gate:        in.Gate,
		reloader:    in.Reloader,
		coordinator: in.Coordinator,
		checker:     in.Checker,
		logger:      in.Logger,
		reloadables: rls,
	}
}

// Reload performs one reload operation.
//
// Behavior:
//   - serialized (no overlap with other ops sharing the same gate)
//   - fail-closed before the atomic policy generation commit
//   - best-effort for non-policy components after the commit
//   - returns an aggregated error (via errors.Join) if one or more components fail
func (m *Manager) Reload(ctx context.Context) error {
	return m.ReloadWithReport(ctx).Err
}

// ReloadWithReport performs one reload operation like Reload and describes how it ended. The report is kept as
// the last reload result.
func (m *Manager) ReloadWithReport(ctx context.Context) Report {
	var report Report

	_ = m.gate.WithLock(func() error {
		measured := beginAttempt()
		published, err := m.reload(ctx)
		report = measured.report(OutcomeApplied, published, m.reloader.Current().Version, err)

		m.last.Store(&report)
		m.logger.Info(
			"configuration reload finished",
			slog.String("outcome", string(report.Outcome)),
			slog.Uint64("runtime_generation", report.Generation),
			slog.Duration("duration", report.Duration),
		)

		return nil
	})

	return report
}

// Validate prepares the on-disk candidate and runs every check of a reload up to the commit. It publishes
// nothing and leaves the last reload result untouched.
func (m *Manager) Validate(ctx context.Context) Report {
	var report Report

	_ = m.gate.WithLock(func() error {
		measured := beginAttempt()
		prev := m.reloader.Current()
		report = measured.report(OutcomeValid, false, prev.Version, m.check(WithPreviousSnapshot(ctx, prev)))

		return nil
	})

	return report
}

// LastReload returns the report of the most recent reload of this process, if there was one.
func (m *Manager) LastReload() (Report, bool) {
	report := m.last.Load()
	if report == nil {
		return Report{}, false
	}

	return *report, true
}

// Generation returns the active configuration generation.
func (m *Manager) Generation() uint64 {
	return m.reloader.Current().Version
}

// check prepares the on-disk candidate and asks the checker whether a reload would publish it. It runs while
// the caller holds the operations gate, so a caller that gave up while waiting for the gate costs no preparation.
func (m *Manager) check(ctx context.Context) error {
	if m.checker == nil {
		return ErrValidationUnavailable
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	snap, err := m.reloader.Prepare()
	if err != nil {
		return err
	}

	return m.checker.Check(ctx, snap)
}

// reload runs one reload while the caller holds the operations gate. It reports whether the candidate became
// the active configuration, and joins every failure.
func (m *Manager) reload(ctx context.Context) (bool, error) {
	prev := m.reloader.Current()
	errs := make([]error, 0)

	snap, err := m.reloader.Prepare()
	if err != nil {
		m.logger.Error("configuration candidate preparation failed", slog.Any("error", err))

		return false, err
	}

	ctx = WithPreviousSnapshot(ctx, prev)
	if err = m.applyGeneration(ctx, snap); err != nil && !generationCommitted(err) {
		return false, err
	} else if err != nil {
		errs = append(errs, err)
	}

	for _, r := range m.reloadables {
		if r == nil {
			continue
		}

		if err := r.ApplyConfig(ctx, snap); err != nil {
			wrapped := fmt.Errorf("reloadable %s apply config failed: %w", r.Name(), err)
			errs = append(errs, wrapped)

			m.logger.Error("apply config failed", slog.String("component", r.Name()), slog.Any("error", err))
		}
	}

	return true, errors.Join(errs...)
}

// applyGeneration publishes one complete candidate and records whether failure occurred before or after commit.
func (m *Manager) applyGeneration(ctx context.Context, snap configfx.Snapshot) error {
	err := m.coordinator.Apply(ctx, snap)
	if err == nil {
		return nil
	}

	message := "policy runtime generation commit failed"
	if generationCommitted(err) {
		message = "policy runtime generation committed with retirement failure"
	}

	m.logger.Error(
		message,
		slog.Uint64("runtime_generation", snap.Version),
		slog.Any("error", err),
	)

	return err
}

// generationCommitted distinguishes post-publication failures from rejected candidates.
func generationCommitted(err error) bool {
	var committed interface {
		GenerationCommitted() bool
	}

	return errors.As(err, &committed) && committed.GenerationCommitted()
}
