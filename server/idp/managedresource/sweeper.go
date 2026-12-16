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

package managedresource

import (
	"context"
	"log/slog"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"

	"github.com/prometheus/client_golang/prometheus"
)

// sweepInterval is the pause between two looks for tombstones whose grace period is over.
const sweepInterval = time.Minute

// RunSweeper removes tombstones whose grace period is over until the context ends. Every instance does: the
// removal is conditional on the revision of the tombstone, so it does not matter which instance gets there
// first, and the work survives the instance that handled the delete.
func (s *Service[R, T]) RunSweeper(ctx context.Context) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Sweep(ctx)
		}
	}
}

// Sweep removes every tombstone whose grace period is over and returns how many it removed. A tombstone that
// cannot be removed now stays for the next sweep.
func (s *Service[R, T]) Sweep(ctx context.Context) int {
	repository := s.store.Repository()
	if repository == nil {
		return 0
	}

	now := s.now()
	removed := 0

	for tenant, source := range s.sources {
		grace := s.rules[tenant].GracePeriod()

		source.Each(func(id string, revision int64, entry *Entry[R, T]) {
			if !entry.IsTombstone() || now.Before(s.spec.Lifecycle(&entry.Resource).DeletedAt.Add(grace)) {
				return
			}

			if _, err := repository.Delete(ctx, s.Key(tenant, id), revision); err != nil {
				s.logger.Debug("A tombstone of a managed "+s.names.Noun+" stays for the next sweep",
					slog.String(definitions.LogKeyTenant, tenant), slog.String(s.names.AuditField, id),
					slog.String("reason", err.Error()))

				return
			}

			removed++
		})
	}

	return removed
}

// count returns the number of managed resources and of tombstones in the copy of this instance.
func (s *Service[R, T]) count() (live, tombstones int) {
	for _, source := range s.sources {
		source.Each(func(_ string, _ int64, entry *Entry[R, T]) {
			if entry.IsTombstone() {
				tombstones++
			} else {
				live++
			}
		})
	}

	return live, tombstones
}

// collector exports the numbers of a service as Prometheus metrics.
type collector[R, T any] struct {
	service    *Service[R, T]
	live       *prometheus.Desc
	tombstones *prometheus.Desc
}

// Collector returns the metrics of the service: the managed resources and tombstones this instance holds, and
// the writes it handled.
func (s *Service[R, T]) Collector() prometheus.Collector {
	return &collector[R, T]{
		service: s,
		live: prometheus.NewDesc(s.names.Metric+"s",
			"Number of managed "+s.names.Noun+"s in the copy of the managed resource store.", nil, nil),
		tombstones: prometheus.NewDesc(s.names.Metric+"_tombstones",
			"Number of deleted managed "+s.names.Noun+"s whose identifier is not free yet.", nil, nil),
	}
}

// Describe sends the descriptions of all metrics.
func (c *collector[R, T]) Describe(descriptions chan<- *prometheus.Desc) {
	descriptions <- c.live

	descriptions <- c.tombstones

	c.service.writes.Describe(descriptions)
}

// Collect sends the current numbers.
func (c *collector[R, T]) Collect(metrics chan<- prometheus.Metric) {
	live, tombstones := c.service.count()

	metrics <- prometheus.MustNewConstMetric(c.live, prometheus.GaugeValue, float64(live))

	metrics <- prometheus.MustNewConstMetric(c.tombstones, prometheus.GaugeValue, float64(tombstones))

	c.service.writes.Collect(metrics)
}
