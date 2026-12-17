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
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/pluginruntime"
	"github.com/croessner/nauthilus/v4/server/reloadclass"
)

// Outcome classifies how one reload or validation attempt ended.
type Outcome string

const (
	// OutcomeApplied means the candidate is the active configuration and every component applied it.
	OutcomeApplied Outcome = "applied"

	// OutcomeAppliedWithErrors means the candidate is the active configuration, but a component failed to apply it.
	OutcomeAppliedWithErrors Outcome = "applied_with_errors"

	// OutcomeValid means a validation found that a reload would publish the candidate.
	OutcomeValid Outcome = "valid"

	// OutcomeRestartRequired means the candidate was not published, and every reason found is a change of
	// configuration that is bound to the process start. The checks that follow the restart baseline did not run,
	// so the outcome does not promise that a restart accepts the candidate.
	OutcomeRestartRequired Outcome = "restart_required"

	// OutcomeRejected means the candidate was not published because it is invalid or could not be prepared. It
	// may change restart-bound configuration as well.
	OutcomeRejected Outcome = "rejected"
)

// ErrValidationUnavailable reports that the process has no component that can check a candidate without
// publishing it.
var ErrValidationUnavailable = errors.New("configuration validation is not available")

// Report describes one reload or validation attempt.
type Report struct {
	// Err joins every reason for a failure; it is nil for the applied and valid outcomes.
	Err error

	// RestartClasses names the process-owned configuration classes of the restart baseline in which the
	// candidate differs from the configuration the process started with. Other restart-bound changes, such as
	// the ones a plugin declares, appear in Err only.
	RestartClasses []string

	Outcome Outcome

	// StartedAt is the time the attempt took the operations gate.
	StartedAt time.Time

	// Duration is the time the attempt held the operations gate.
	Duration time.Duration

	// Generation is the active configuration generation after the attempt.
	Generation uint64
}

// Unavailable reports whether the attempt failed because the process could not judge the candidate at all: it
// has no checker, or its plugin runtime is starting or stopping. Such a failure says nothing about the document.
func (r Report) Unavailable() bool {
	return errors.Is(r.Err, ErrValidationUnavailable) || errors.Is(r.Err, pluginruntime.ErrNotReady)
}

// Published reports whether the attempt changed the active configuration.
func (r Report) Published() bool {
	return r.Outcome == OutcomeApplied || r.Outcome == OutcomeAppliedWithErrors
}

// Messages returns one message per failure reason, in the order the reasons occurred.
func (r Report) Messages() []string {
	reasons := failureReasons(r.Err)
	if len(reasons) == 0 {
		return nil
	}

	messages := make([]string, 0, len(reasons))

	for _, reason := range reasons {
		messages = append(messages, reason.Error())
	}

	return messages
}

// failureReasons splits an error into the independent reasons that were joined into it.
func failureReasons(err error) []error {
	if err == nil {
		return nil
	}

	members := joinedMembers(err)
	if members == nil {
		return []error{err}
	}

	reasons := make([]error, 0, len(members))
	for _, member := range members {
		reasons = append(reasons, failureReasons(member)...)
	}

	return reasons
}

// joinedMembers returns the members of a plain join of independent errors, as errors.Join builds it: its text
// is the text of its members, one per line. An error that wraps several causes into one sentence is a single
// reason and has no members.
func joinedMembers(err error) []error {
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return nil
	}

	members := joined.Unwrap()
	lines := make([]string, 0, len(members))

	for _, member := range members {
		lines = append(lines, member.Error())
	}

	if len(members) == 0 || err.Error() != strings.Join(lines, "\n") {
		return nil
	}

	return members
}

// attempt measures one reload or validation while it holds the operations gate.
type attempt struct {
	startedAt time.Time
}

// beginAttempt starts the measurement of one attempt.
func beginAttempt() attempt {
	return attempt{startedAt: time.Now()}
}

// report closes the measurement. The success outcome applies when err is nil; published says whether a failed
// reload still changed the active configuration.
func (a attempt) report(success Outcome, published bool, generation uint64, err error) Report {
	return Report{
		Err:            err,
		RestartClasses: restartClassesOf(err),
		Outcome:        outcomeOf(success, published, err),
		StartedAt:      a.startedAt,
		Duration:       time.Since(a.startedAt),
		Generation:     generation,
	}
}

// outcomeOf maps the result of an attempt to its outcome.
func outcomeOf(success Outcome, published bool, err error) Outcome {
	switch {
	case err == nil:
		return success
	case published:
		return OutcomeAppliedWithErrors
	case !slices.ContainsFunc(failureReasons(err), notRestartBound):
		return OutcomeRestartRequired
	default:
		return OutcomeRejected
	}
}

// notRestartBound reports whether a failure reason is anything but a restart-bound configuration change.
func notRestartBound(reason error) bool {
	return !errors.Is(reason, reloadclass.ErrRestartRequired)
}

// restartClassesOf returns the restart-bound classes an error names, or nil.
func restartClassesOf(err error) []string {
	var classes interface {
		RestartClasses() []string
	}

	if !errors.As(err, &classes) {
		return nil
	}

	return classes.RestartClasses()
}
