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

package managedstore

import (
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// TestCollectorExportsTheStatus pins the names and values of the exported metrics, which dashboards and alerts
// depend on.
func TestCollectorExportsTheStatus(t *testing.T) {
	contact := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	collector := NewCollector(func() Status {
		return Status{
			LastContact: contact, SkippedRecords: 2, AppliedRevision: 42, Records: 7,
			FullReads: 3, Divergences: 1, Failures: 2, Synchronized: true,
		}
	})
	collector.now = func() time.Time { return contact.Add(90 * time.Second) }

	want := `
# HELP managed_store_age_seconds Seconds since the managed resource store last answered this instance.
# TYPE managed_store_age_seconds gauge
managed_store_age_seconds 90
# HELP managed_store_applied_revision Store revision up to which the index of managed resources is complete.
# TYPE managed_store_applied_revision gauge
managed_store_applied_revision 42
# HELP managed_store_connected Whether the latest attempt to reach the managed resource store succeeded (1) or not (0).
# TYPE managed_store_connected gauge
managed_store_connected 0
# HELP managed_store_divergences_total Full reads that found the index to lack or differ in a record it should have held.
# TYPE managed_store_divergences_total counter
managed_store_divergences_total 1
# HELP managed_store_failures_total Attempts that ended because the managed resource store could not be read or followed.
# TYPE managed_store_failures_total counter
managed_store_failures_total 2
# HELP managed_store_full_reads_total Completed full reads of the managed resource store.
# TYPE managed_store_full_reads_total counter
managed_store_full_reads_total 3
# HELP managed_store_records Number of valid managed resources in the index.
# TYPE managed_store_records gauge
managed_store_records 7
# HELP managed_store_skipped_records Number of records in the store that are invalid and not in the index.
# TYPE managed_store_skipped_records gauge
managed_store_skipped_records 2
# HELP managed_store_synchronized Whether the first complete read of the managed resource store has completed (1) or not (0).
# TYPE managed_store_synchronized gauge
managed_store_synchronized 1
`

	if err := testutil.CollectAndCompare(collector, strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}

// TestCollectorHasNoAgeBeforeTheFirstContact verifies that an instance that never reached the store exports no
// age instead of a misleading zero.
func TestCollectorHasNoAgeBeforeTheFirstContact(t *testing.T) {
	collector := NewCollector(func() Status { return Status{} })

	if count := testutil.CollectAndCount(collector, "managed_store_age_seconds"); count != 0 {
		t.Fatalf("age metrics before the first contact = %d, want none", count)
	}

	if count := testutil.CollectAndCount(collector); count != len(statusMetrics())-1 {
		t.Fatalf("metrics before the first contact = %d, want all but the age", count)
	}
}
