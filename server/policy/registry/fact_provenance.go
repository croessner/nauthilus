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

package registry

import "errors"

// ErrInvalidFactProvenance identifies a fact declaration outside the closed provenance vocabulary.
var ErrInvalidFactProvenance = errors.New("invalid policy fact provenance")

// FactProvenance declares whether a requesting client can influence the value of a declared fact.
//
// It is declaration metadata of a fact definition and is independent of decision.Provenance, which records the
// runtime authority that emitted one fact value. Host features that turn a fact value into a security boundary, for
// example the brute-force account affinity, accept only facts declared FactProvenanceServerObserved.
type FactProvenance string

const (
	// FactProvenanceUnspecified is the default for declarations that make no provenance claim.
	FactProvenanceUnspecified FactProvenance = ""

	// FactProvenanceServerObserved declares a value derived only from data the server or its trusted callers
	// observed, such as the connection address and server-side lookups keyed by it.
	FactProvenanceServerObserved FactProvenance = "server_observed"

	// FactProvenanceRequestDerived declares a value the requesting client can choose or influence, such as a user
	// agent, a client identifier, or a request header.
	FactProvenanceRequestDerived FactProvenance = "request_derived"
)

// IsValid reports whether the provenance belongs to the closed declaration vocabulary, including unspecified.
func (p FactProvenance) IsValid() bool {
	return p == FactProvenanceUnspecified || p == FactProvenanceServerObserved || p == FactProvenanceRequestDerived
}

// validateFactProvenance rejects one fact declaration whose provenance is outside the closed vocabulary.
func validateFactProvenance(path string, id string, provenance FactProvenance) error {
	if provenance.IsValid() {
		return nil
	}

	return newValidationError(
		ErrInvalidFactProvenance,
		path,
		id,
		"provenance must be server_observed, request_derived, or unset",
	)
}
