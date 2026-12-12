// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import "strconv"

// CloneOptionalBool copies an optional flag so the copy never shares storage with its source. Nil stays nil, so an
// unset flag keeps inheriting its default.
func CloneOptionalBool(value *bool) *bool {
	if value == nil {
		return nil
	}

	clone := *value

	return &clone
}

// resolveOptionalBool returns an explicitly configured flag or the inherited default when the flag is unset.
func resolveOptionalBool(value *bool, defaultValue bool) bool {
	if value != nil {
		return *value
	}

	return defaultValue
}

// formatOptionalBool renders an optional flag for configuration output; an unset flag reads "inherit".
func formatOptionalBool(value *bool) string {
	if value == nil {
		return "inherit"
	}

	return strconv.FormatBool(*value)
}
