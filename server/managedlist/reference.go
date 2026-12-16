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

package managedlist

import (
	"cmp"
	"slices"

	"github.com/prometheus/client_golang/prometheus"
)

// Consumer names a reader of list references in the metric of the references that read nothing.
type Consumer string

const (
	// ConsumerPolicy reads the @list references of policy conditions.
	ConsumerPolicy Consumer = "policy"

	// ConsumerBruteForce reads the lists of the brute-force allowlists.
	ConsumerBruteForce Consumer = "brute_force"

	// ConsumerRelayDomains reads the lists of the static relay domains.
	ConsumerRelayDomains Consumer = "relay_domains"
)

const (
	// unresolvedMissing counts a reference to a name no live list has.
	unresolvedMissing = "missing"

	// unresolvedWrongType counts a reference to a list of another type.
	unresolvedWrongType = "wrong_type"
)

// Resolver is what a consumer reads of the managed lists: the live list of a name and type.
type Resolver interface {
	Resolve(consumer Consumer, name string, kind Type) (*List, bool)
}

// Resolver returns the service as a Resolver, or nil for a nil service, so that a consumer without managed
// lists holds a nil interface rather than a nil service.
func (s *Service) Resolver() Resolver {
	if s == nil {
		return nil
	}

	return s
}

// newUnresolvedCounter returns the counter of the list references that read nothing.
func newUnresolvedCounter() *prometheus.CounterVec {
	return prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: names.Metric + "_unresolved_references_total",
		Help: "Reads of a managed list reference that found no live list or a list of another type, by consumer and reason.",
	}, []string{"consumer", "reason"})
}

// MissingReference is a reference of the active configuration to a list that does not exist: the place that
// holds it and the name of the list. A list name is no secret.
type MissingReference struct {
	Reference string
	List      string
}

// Status is what the configuration status reports of the managed lists. A reference to a list of another type
// is not judged here, because a place may read lists of several types; the metric of unresolved references
// counts it when a consumer reads it.
type Status struct {
	Missing []MissingReference
}

// StatusSource returns the status of the managed lists, or false when the process has them off.
type StatusSource func() (Status, bool)

// Status checks references against the copy of the store without counting them: references holds the names of
// the lists each place of the configuration references. The references to lists that do not exist come ordered
// by place and name.
func (s *Service) Status(references map[string][]string) Status {
	status := Status{Missing: make([]MissingReference, 0)}

	for reference, lists := range references {
		for _, name := range lists {
			if _, found := s.Lookup(name); !found {
				status.Missing = append(status.Missing, MissingReference{Reference: reference, List: name})
			}
		}
	}

	slices.SortFunc(status.Missing, func(left, right MissingReference) int {
		return cmp.Or(cmp.Compare(left.Reference, right.Reference), cmp.Compare(left.List, right.List))
	})

	return status
}

// Resolve returns the live list of a name when it has the type a consumer reads. A list that is missing or of
// another type is counted by consumer and reason: the consumer then stays on its safe side, and the metric shows
// the operator a reference that reads nothing.
func (s *Service) Resolve(consumer Consumer, name string, kind Type) (*List, bool) {
	list, found := s.Lookup(name)

	switch {
	case !found:
		s.countUnresolved(consumer, unresolvedMissing)

		return nil, false
	case list.Type() != kind:
		s.countUnresolved(consumer, unresolvedWrongType)

		return nil, false
	default:
		return list, true
	}
}

// countUnresolved counts one reference that read nothing.
func (s *Service) countUnresolved(consumer Consumer, reason string) {
	if s == nil || s.unresolved == nil {
		return
	}

	s.unresolved.WithLabelValues(string(consumer), reason).Inc()
}

// Collector returns the metrics of the service: those of every managed resource kind and the references that
// read nothing.
func (s *Service) Collector() prometheus.Collector {
	return collectors{s.Service.Collector(), s.unresolved}
}

// collectors joins collectors into one, so that the application registers the metrics of a kind together.
type collectors []prometheus.Collector

// Describe sends the descriptions of all joined collectors.
func (c collectors) Describe(descriptions chan<- *prometheus.Desc) {
	for _, collector := range c {
		collector.Describe(descriptions)
	}
}

// Collect sends the metrics of all joined collectors.
func (c collectors) Collect(metrics chan<- prometheus.Metric) {
	for _, collector := range c {
		collector.Collect(metrics)
	}
}
