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

package reloadclass

import (
	"strings"
	"testing"
)

func TestErrRestartRequiredNamesNoComponent(t *testing.T) {
	// Server classes such as the OIDC token authority wrap the sentinel, so its text must not blame plugins.
	if text := ErrRestartRequired.Error(); strings.Contains(text, "plugin") {
		t.Fatalf("ErrRestartRequired = %q, want a component-neutral message", text)
	}
}
