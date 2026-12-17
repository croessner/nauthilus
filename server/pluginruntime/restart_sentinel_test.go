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

package pluginruntime

import (
	"errors"
	"fmt"
	"testing"

	"github.com/croessner/nauthilus/v4/server/reloadclass"
)

func TestErrRestartRequiredIsTheNeutralRestartClass(t *testing.T) {
	// The reload report classifies plugin causes through the neutral sentinel.
	if !errors.Is(ErrRestartRequired, reloadclass.ErrRestartRequired) {
		t.Fatalf("ErrRestartRequired = %q does not wrap the neutral restart sentinel", ErrRestartRequired)
	}

	// Plugin causes keep their established wording; only server classes lose the plugin prefix.
	if got, want := ErrRestartRequired.Error(), "plugin restart required"; got != want {
		t.Fatalf("ErrRestartRequired = %q, want %q", got, want)
	}

	serverErr := fmt.Errorf("%w: live OIDC token authority changed", reloadclass.ErrRestartRequired)
	if errors.Is(serverErr, ErrRestartRequired) {
		t.Fatalf("server-class restart error %q must not match the plugin sentinel", serverErr)
	}
}
