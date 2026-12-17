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

// Package reloadclass names the classes of configuration reload outcomes that every server component shares,
// independent of the component that detects them.
package reloadclass

import "errors"

// ErrRestartRequired marks a candidate configuration change that is valid but only takes effect after a process
// restart. Components wrap it with the changed setting; the reload report classifies every failure that wraps it
// as restart-bound instead of rejected.
var ErrRestartRequired = errors.New("restart required")
