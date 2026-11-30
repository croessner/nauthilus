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

package lokisource

import (
	"context"

	"github.com/croessner/nauthilus/v4/server/supportops"
	"github.com/croessner/nauthilus/v4/server/supportops/windowsource"
)

// fillFromOlderParts tops up a page that ended at a part boundary below its applied limit with the lines of the
// older parts, newest first, until the limit is reached or the window ends. Every older read uses the position the
// page would hand out as its cursor, so a filled page equals the pages a caller would have followed. A part that
// cannot be read (unavailable or timed out) is never passed over: the page ends with the lines so far and a cursor
// at that part, so the next request retries it. A window has at most MaxWindowParts parts, which bounds the reads.
func (s *Source) fillFromOlderParts(
	ctx context.Context,
	query supportops.LogEventsQuery,
	page supportops.LogEventsSourceResult,
) supportops.LogEventsSourceResult {
	for reads := 1; reads < windowsource.MaxWindowParts && fillable(page); reads++ {
		if ctx.Err() != nil {
			break
		}

		older := query
		older.Position, older.Limit = *page.Next, page.LimitApplied-len(page.Lines)

		next := s.partEvents(ctx, older)
		if !joinable(next) || samePosition(next.Next, page.Next) {
			break
		}

		page = joinPages(page, next)
	}

	page.Report.Coverage.Instances = lineInstances(page.Lines)

	return page
}

// fillable reports whether a page ended at an exclusive position (a part boundary or the end of a completed run)
// with room left below its applied limit.
func fillable(page supportops.LogEventsSourceResult) bool {
	return page.More && page.Next != nil && page.Next.Exclusive && page.Next.StreamDigest == "" &&
		len(page.Lines) < page.LimitApplied
}

// joinable reports whether an older part was read well enough to extend a page: completely, or with one failed log
// format stated as partial. A degraded answer without a line, a gap, or a cursor is a read that failed within the
// source bounds; joining it would drop the cursor the caller needs to retry that part.
func joinable(older supportops.LogEventsSourceResult) bool {
	switch older.Report.Status {
	case supportops.SourceStatusOK:
		return true
	case supportops.SourceStatusPartial:
		return older.Next != nil || len(older.Lines) > 0 || len(older.Gaps) > 0
	default:
		return false
	}
}

// samePosition reports whether an older read handed back the position it started at, which would never advance.
func samePosition(next *supportops.LogPosition, current *supportops.LogPosition) bool {
	return next != nil && current != nil && *next == *current
}

// joinPages appends the page of an older part: its lines, gaps, and cursor; the coverage reaches back to the older
// part, and a degraded older part degrades the joined report. An older read that a source bound reduced below the
// room it was given reduces the applied limit of the joined page as well, so the caller learns of the reduction.
func joinPages(newer supportops.LogEventsSourceResult, older supportops.LogEventsSourceResult) supportops.LogEventsSourceResult {
	if room := newer.LimitApplied - len(newer.Lines); older.LimitApplied > 0 && older.LimitApplied < room {
		newer.LimitApplied = len(newer.Lines) + older.LimitApplied
	}

	newer.Lines = append(newer.Lines, older.Lines...)
	newer.Gaps = append(newer.Gaps, older.Gaps...)
	newer.More, newer.Next = older.More, older.Next
	newer.Report.Truncated = newer.Report.Truncated || older.Report.Truncated
	newer.Report.Coverage.From = older.Report.Coverage.From

	if newer.Report.Status == supportops.SourceStatusOK && older.Report.Status != supportops.SourceStatusOK {
		newer.Report.Status, newer.Report.Code = older.Report.Status, older.Report.Code
	}

	return newer
}
