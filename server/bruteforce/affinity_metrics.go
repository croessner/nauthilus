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

package bruteforce

import (
	"net"

	"github.com/croessner/nauthilus/v4/server/stats"
)

// Kinds of the bruteforce_affinity_budget_total metric.
const (
	AffinityBudgetLogin   = "login"
	AffinityBudgetNetwork = "network"
	AffinityBudgetFact    = "fact"
)

// Outcomes of the bruteforce_affinity_budget_total metric. Refunded returns the unit of a finished request without a
// verified failure; released rolls back the unit of an admission that another budget refused.
const (
	AffinityBudgetReserved  = "reserved"
	AffinityBudgetExhausted = "exhausted"
	AffinityBudgetCommitted = "committed"
	AffinityBudgetRefunded  = "refunded"
	AffinityBudgetReleased  = "released"
)

// AffinityKeyNetwork is the key label of known-network matches and records; fact keys use the configured fact name.
const AffinityKeyNetwork = "network"

// Outcomes of the bruteforce_affinity_records_total metric.
const (
	AffinityRecordRecorded  = "recorded"
	AffinityRecordThrottled = "throttled"
	AffinityRecordSkipped   = "skipped"
	AffinityRecordError     = "error"
)

// Outcomes of the bruteforce_verification_lease_total metric.
const (
	VerificationLeaseAcquired      = "acquired"
	VerificationLeaseBusy          = "busy"
	VerificationLeaseError         = "error"
	VerificationLeaseReleased      = "released"
	VerificationLeaseReleaseFailed = "release_failed"
)

// Kinds of the bruteforce_ban_activations_total metric.
const (
	BanActivationCounted              = "counted"
	BanActivationVerifiedReactivation = "verified_reactivation"
)

// affinityFamilyNone is the family label of a match that is not keyed by the client address.
const affinityFamilyNone = "none"

// observeAffinityBudget counts one budget lifecycle step.
func observeAffinityBudget(kind string, outcome string) {
	stats.GetMetrics().GetAffinityBudgetTotal().WithLabelValues(kind, outcome).Inc()
}

// observeAffinityMatch counts one pass-through match of key; family is the IP family of a network match.
func observeAffinityMatch(key string, family string) {
	stats.GetMetrics().GetAffinityMatchesTotal().WithLabelValues(key, family).Inc()
}

// observeAffinityRecord counts one learning step of key on a verified success.
func observeAffinityRecord(outcome string, key string) {
	stats.GetMetrics().GetAffinityRecordsTotal().WithLabelValues(outcome, key).Inc()
}

// observeVerificationLease counts one verification lease step.
func observeVerificationLease(outcome string) {
	stats.GetMetrics().GetVerificationLeaseTotal().WithLabelValues(outcome).Inc()
}

// observeBanActivation counts one written ban of bucket.
func observeBanActivation(bucket string, kind string) {
	stats.GetMetrics().GetBanActivationsTotal().WithLabelValues(bucket, kind).Inc()
}

// ipFamily returns the family label of clientIP: ipv4 (also for an IPv4-mapped address), ipv6, or none.
func ipFamily(clientIP string) string {
	ip := net.ParseIP(clientIP)

	switch {
	case ip == nil:
		return affinityFamilyNone
	case ip.To4() != nil:
		return "ipv4"
	default:
		return "ipv6"
	}
}
