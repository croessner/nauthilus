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

package pluginruntime

import "errors"

// pluginCallError is a host-owned plugin call failure with a bounded diagnostic class for the call log. It never
// wraps a plugin-controlled error, so neither its text nor errors.Is/errors.As can reach plugin values: a narrowed
// error wraps only its host sentinel.
type pluginCallError struct {
	cause   error
	class   string
	message string
}

// newPluginCallError returns one host sentinel with its bounded class.
func newPluginCallError(class string, message string) *pluginCallError {
	return &pluginCallError{class: class, message: message}
}

// Error returns the host-owned message of the sentinel.
func (e *pluginCallError) Error() string {
	return e.message
}

// Unwrap returns the host sentinel a narrowed error was derived from, so errors.Is keeps matching the sentinel.
func (e *pluginCallError) Unwrap() error {
	return e.cause
}

// narrowed returns the sentinel with a more specific bounded class; the class must come from a closed host or
// validated plugin API vocabulary, never from free plugin text.
func (e *pluginCallError) narrowed(class string) error {
	return &pluginCallError{cause: e, class: class, message: e.message}
}

// pluginCallErrorClass returns the most specific bounded class of err, or fallback for an error without one.
func pluginCallErrorClass(err error, fallback string) string {
	var classified *pluginCallError
	if errors.As(err, &classified) {
		return classified.class
	}

	return fallback
}
