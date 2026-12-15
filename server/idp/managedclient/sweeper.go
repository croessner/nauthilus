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

package managedclient

import (
	"context"
	"log/slog"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"

	"github.com/prometheus/client_golang/prometheus"
)

// sweepInterval is the pause between two looks for tombstones whose grace period is over.
const sweepInterval = time.Minute

// Run removes tombstones whose grace period is over until the context ends. Every instance does: the removal
// is conditional on the revision of the tombstone, so it does not matter which instance gets there first, and
// the work survives the instance that handled the delete.
func (s *Service) Run(ctx context.Context) {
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
func (s *Service) Sweep(ctx context.Context) int {
	repository := s.store.Repository()
	if repository == nil {
		return 0
	}

	now := s.now()
	removed := 0

	for tenant, source := range s.sources {
		grace := s.rules[tenant].GracePeriod()

		source.each(func(clientID string, revision int64, entry *Entry) {
			if !entry.IsTombstone() || now.Before(entry.Resource.DeletedAt.Add(grace)) {
				return
			}

			if _, err := repository.Delete(ctx, Key(tenant, clientID), revision); err != nil {
				s.logger.Debug("A tombstone of a managed OIDC client stays for the next sweep",
					slog.String(definitions.LogKeyTenant, tenant), slog.String("client_id", clientID),
					slog.String("reason", err.Error()))

				return
			}

			removed++
		})
	}

	return removed
}

// count returns the number of managed clients and of tombstones in the copy of this instance.
func (s *Service) count() (clients, tombstones int) {
	for _, source := range s.sources {
		source.each(func(_ string, _ int64, entry *Entry) {
			if entry.IsTombstone() {
				tombstones++
			} else {
				clients++
			}
		})
	}

	return clients, tombstones
}

// collector exports the numbers of the service as Prometheus metrics.
type collector struct {
	service    *Service
	clients    *prometheus.Desc
	tombstones *prometheus.Desc
}

// Collector returns the metrics of the service: the managed clients and tombstones this instance holds, and
// the writes it handled.
func (s *Service) Collector() prometheus.Collector {
	return &collector{
		service: s,
		clients: prometheus.NewDesc("managed_oidc_clients",
			"Number of managed OIDC clients in the copy of the managed resource store.", nil, nil),
		tombstones: prometheus.NewDesc("managed_oidc_client_tombstones",
			"Number of deleted managed OIDC clients whose identifier is not free yet.", nil, nil),
	}
}

// Describe sends the descriptions of all metrics.
func (c *collector) Describe(descriptions chan<- *prometheus.Desc) {
	descriptions <- c.clients

	descriptions <- c.tombstones

	c.service.writes.Describe(descriptions)
}

// Collect sends the current numbers.
func (c *collector) Collect(metrics chan<- prometheus.Metric) {
	clients, tombstones := c.service.count()

	metrics <- prometheus.MustNewConstMetric(c.clients, prometheus.GaugeValue, float64(clients))

	metrics <- prometheus.MustNewConstMetric(c.tombstones, prometheus.GaugeValue, float64(tombstones))

	c.service.writes.Collect(metrics)
}
