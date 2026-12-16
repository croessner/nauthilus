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
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// metric is one exported number of the status.
type metric struct {
	description *prometheus.Desc
	value       func(status Status, now time.Time) (float64, bool)
	kind        prometheus.ValueType
}

// Collector exports the status of an instance's copy of the store as Prometheus metrics. The age is what an
// alert watches: it rises while the store does not answer, and that is how long the instance may serve a
// state that is no longer true.
type Collector struct {
	status  func() Status
	now     func() time.Time
	metrics []metric
}

var _ prometheus.Collector = (*Collector)(nil)

// NewCollector returns a collector over a status source, such as Synchronizer.Status.
func NewCollector(status func() Status) *Collector {
	return &Collector{status: status, now: time.Now, metrics: statusMetrics()}
}

// statusMetrics lists the exported numbers and how each is read from the status.
func statusMetrics() []metric {
	gauge := func(name, help string, value func(Status, time.Time) (float64, bool)) metric {
		return metric{description: prometheus.NewDesc(name, help, nil, nil), value: value, kind: prometheus.GaugeValue}
	}
	counter := func(name, help string, value func(Status) uint64) metric {
		return metric{
			description: prometheus.NewDesc(name, help, nil, nil), kind: prometheus.CounterValue,
			value: func(status Status, _ time.Time) (float64, bool) { return float64(value(status)), true },
		}
	}
	flag := func(set bool) (float64, bool) {
		if set {
			return 1, true
		}

		return 0, true
	}

	return []metric{
		gauge("managed_store_synchronized", "Whether the first complete read of the managed resource store has completed (1) or not (0).",
			func(status Status, _ time.Time) (float64, bool) { return flag(status.Synchronized) }),
		gauge("managed_store_connected", "Whether the latest attempt to reach the managed resource store succeeded (1) or not (0).",
			func(status Status, _ time.Time) (float64, bool) { return flag(status.Connected) }),
		gauge("managed_store_applied_revision", "Store revision up to which the index of managed resources is complete.",
			func(status Status, _ time.Time) (float64, bool) { return float64(status.AppliedRevision), true }),
		gauge("managed_store_age_seconds", "Seconds since the managed resource store last answered this instance.",
			func(status Status, now time.Time) (float64, bool) {
				if status.LastContact.IsZero() {
					return 0, false
				}

				return max(now.Sub(status.LastContact).Seconds(), 0), true
			}),
		gauge("managed_store_records", "Number of valid managed resources in the index.",
			func(status Status, _ time.Time) (float64, bool) { return float64(status.Records), true }),
		gauge("managed_store_skipped_records", "Number of records in the store that are invalid and not in the index.",
			func(status Status, _ time.Time) (float64, bool) { return float64(status.SkippedRecords), true }),
		counter("managed_store_full_reads_total", "Completed full reads of the managed resource store.",
			func(status Status) uint64 { return status.FullReads }),
		counter("managed_store_divergences_total", "Full reads that found the index to lack or differ in a record it should have held.",
			func(status Status) uint64 { return status.Divergences }),
		counter("managed_store_failures_total", "Attempts that ended because the managed resource store could not be read or followed.",
			func(status Status) uint64 { return status.Failures }),
	}
}

// Describe sends the descriptions of all metrics.
func (c *Collector) Describe(descriptions chan<- *prometheus.Desc) {
	for _, exported := range c.metrics {
		descriptions <- exported.description
	}
}

// Collect reads the status once and sends every metric that has a value.
func (c *Collector) Collect(metrics chan<- prometheus.Metric) {
	status := c.status()
	now := c.now()

	for _, exported := range c.metrics {
		value, present := exported.value(status, now)
		if !present {
			continue
		}

		metrics <- prometheus.MustNewConstMetric(exported.description, exported.kind, value)
	}
}
