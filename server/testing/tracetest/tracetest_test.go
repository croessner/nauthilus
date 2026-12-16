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

// Package tracetest provides small OpenTelemetry helpers for focused tracing tests.
package tracetest

import (
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
)

// TestSetupRestoresTheConfigurationItReplaced reproduces an order dependence between tests of one package: a
// trace test unloaded the configuration its package had installed for every test, so a test that ran after it
// and read the global configuration panicked.
func TestSetupRestoresTheConfigurationItReplaced(t *testing.T) {
	installed := &config.FileSettings{Server: &config.ServerSection{}}
	config.SetTestFile(installed)
	t.Cleanup(func() { config.SetTestFile(nil) })

	t.Run("traced", func(t *testing.T) {
		Setup(t)

		if !config.GetFile().GetServer().GetInsights().GetTracing().IsEnabled() {
			t.Fatal("Setup() did not install a configuration with tracing enabled")
		}
	})

	if !config.IsFileLoaded() || config.GetFile() != config.File(installed) {
		t.Fatal("the configuration installed before the trace test is gone after it")
	}
}

// TestSetupLeavesNoConfigurationWhereNoneWas covers a package without its own configuration: the trace test must
// not leave its tracing configuration behind.
func TestSetupLeavesNoConfigurationWhereNoneWas(t *testing.T) {
	config.SetTestFile(nil)

	t.Run("traced", func(t *testing.T) { Setup(t) })

	if config.IsFileLoaded() {
		t.Fatal("the tracing configuration outlived its test")
	}
}
