// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package definitions

// EffectiveBackendName returns the name of the backend instance that name denotes. An empty name denotes the default
// backend, so both spellings yield one value for keys, lookups and comparisons. Callers trim input themselves where
// whitespace is not significant.
func EffectiveBackendName(name string) string {
	if name == "" {
		return DefaultBackendName
	}

	return name
}

// IsDefaultBackendName reports whether name denotes the default backend, either by its empty or its internal name.
func IsDefaultBackendName(name string) bool {
	return EffectiveBackendName(name) == DefaultBackendName
}
