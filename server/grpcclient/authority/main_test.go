// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"os"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log"
)

// TestMain loads a minimal configuration, because the shared Redis script runner that releases the refresh lock reads
// the process-wide configuration when it uploads a script.
func TestMain(m *testing.M) {
	config.SetTestFile(&config.FileSettings{Server: &config.ServerSection{}})
	log.SetupLogging(definitions.LogLevelNone, false, false, false, "test")

	os.Exit(m.Run())
}
