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
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/supportops"
)

// sparseHourlyEntries stores one warning per hour of window, the shape of a quiet production day.
func sparseHourlyEntries(window supportops.Window) []storeEntry {
	var entries []storeEntry

	for index, hour := range hourly(window) {
		entries = append(entries, windowLine([]string{"mx-1", "mx-2"}[index%2], "WARN", "RBL check failed", hour.From.Add(17*time.Minute)))
	}

	return entries
}

// TestLogEventsFillAPageAcrossSparseParts reproduces the production paging gap: with max_time_window 1h a quiet
// 12-hour window answered one line per page, because every page ended after the first part that held a line, so
// 27 lines took 27 calls. A page must collect older parts until its limit is reached or the window ends.
func TestLogEventsFillAPageAcrossSparseParts(t *testing.T) {
	entries := sparseHourlyEntries(longWindow)
	fake := (&storeLoki{entries: entries}).fake()
	source := newTestSource(t, fake, nil)
	query := supportops.LogEventsQuery{Window: longWindow, Now: longWindow.Until, Levels: warnAndError, Limit: 100}

	result := source.LogEvents(context.Background(), query)
	if len(result.Lines) != len(entries) || result.More || result.Next != nil {
		t.Fatalf("page lines = %d, more = %v, next = %+v, want all %d lines on one page", len(result.Lines), result.More,
			result.Next, len(entries))
	}

	if result.Report.Status != supportops.SourceStatusOK || result.Report.Coverage.From == nil ||
		!result.Report.Coverage.From.Equal(longWindow.From) || !result.Report.Coverage.Until.Equal(longWindow.Until) {
		t.Fatalf("report = %+v, want the whole window covered", result.Report)
	}

	if len(result.Report.Coverage.Instances) != 2 {
		t.Fatalf("coverage instances = %v, want both pods", result.Report.Coverage.Instances)
	}

	assertBoundedRequests(t, fake, time.Hour)
}

// TestLogEventsSparsePartsKeepTheLimitAndOrder pins that a page filled from several parts stops at its limit and
// that following its cursor still delivers every line exactly once.
func TestLogEventsSparsePartsKeepTheLimitAndOrder(t *testing.T) {
	entries := sparseHourlyEntries(longWindow)
	source := newTestSource(t, (&storeLoki{entries: entries}).fake(), nil)
	query := supportops.LogEventsQuery{Window: longWindow, Now: longWindow.Until, Levels: warnAndError, Limit: 5}

	first := source.LogEvents(context.Background(), query)
	if len(first.Lines) != 5 || !first.More || first.Next == nil {
		t.Fatalf("first page lines = %d, more = %v, want 5 and a cursor", len(first.Lines), first.More)
	}

	for index := 1; index < len(first.Lines); index++ {
		if first.Lines[index].At.After(first.Lines[index-1].At) {
			t.Fatalf("page is not newest first at %d", index)
		}
	}

	seen, gaps := pageStore(t, source, query)
	if len(gaps) > 0 {
		t.Fatalf("gaps = %+v", gaps)
	}

	assertEachOnce(t, seen, entries)
}

// TestLogEventsStopFillingAtAFailedPart pins that a part that cannot be read is never passed over while a page is
// filled: the lines of the readable newer parts are returned with a cursor at the failed part, so the next request
// retries it.
func TestLogEventsStopFillingAtAFailedPart(t *testing.T) {
	entries := sparseHourlyEntries(longWindow)
	store := &storeLoki{entries: entries, rejectUntil: longWindow.Until.Add(-3 * time.Hour).UnixNano()}
	source := newTestSource(t, store.fake(), nil)
	query := supportops.LogEventsQuery{Window: longWindow, Now: longWindow.Until, Levels: warnAndError, Limit: 100}

	result := source.LogEvents(context.Background(), query)
	if len(result.Lines) != 3 || !result.More || result.Next == nil {
		t.Fatalf("page lines = %d, more = %v, next = %+v, want the 3 readable lines and a cursor", len(result.Lines),
			result.More, result.Next)
	}

	if !result.Next.Before.Equal(longWindow.Until.Add(-3*time.Hour)) || !result.Next.Exclusive {
		t.Fatalf("next = %+v, want the start of the readable parts", result.Next)
	}

	store.rejectUntil = 0
	query.Position = *result.Next

	if rest := source.LogEvents(context.Background(), query); len(rest.Lines) != len(entries)-3 || rest.Next != nil {
		t.Fatalf("retried page lines = %d, next = %+v, want the remaining %d", len(rest.Lines), rest.Next, len(entries)-3)
	}
}

// TestLogEventsKeepTheCursorWhenAnOlderPageFails reproduces the review finding: an older part whose read exceeds the
// byte bound and whose probe fails answers partial without a line and without a cursor. Joining that answer dropped
// the cursor of the filled page, so the caller could not retry the part. The page must keep its own cursor.
func TestLogEventsKeepTheCursorWhenAnOlderPageFails(t *testing.T) {
	newest := longWindow.Until.Add(-10 * time.Minute)
	entries := []storeEntry{
		windowLine("mx-1", "WARN", "small", newest),
		windowLine("mx-1", "WARN", strings.Repeat("x", 80<<10), longWindow.Until.Add(-90*time.Minute)),
	}
	source := newTestSource(t, (&storeLoki{entries: entries, reject: probeLine}).fake(), nil)
	query := supportops.LogEventsQuery{Window: longWindow, Now: longWindow.Until, Levels: warnAndError, Limit: 100}

	result := source.LogEvents(context.Background(), query)
	if len(result.Lines) != 1 || !result.More || result.Next == nil {
		t.Fatalf("page lines = %d, more = %v, next = %+v, want the newest line and a cursor to retry", len(result.Lines),
			result.More, result.Next)
	}

	if !result.Next.Before.Equal(longWindow.Until.Add(-time.Hour)) || !result.Next.Exclusive {
		t.Fatalf("next = %+v, want the start of the newest part", result.Next)
	}
}
