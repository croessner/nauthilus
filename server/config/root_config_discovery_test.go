// Copyright (C) 2024 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestProductionRootConfigPathSkipsTheRunningBinary pins that the discovery without -config does not take the
// server binary for an extensionless config file. The release image runs /usr/app/nauthilus from /usr/app, so
// "nauthilus --config-check" read the binary as YAML instead of finding /etc/nauthilus/nauthilus.yml.
func TestProductionRootConfigPathSkipsTheRunningBinary(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Skipf("no executable path: %v", err)
	}

	directory := t.TempDir()
	binary := filepath.Join(directory, "nauthilus")

	if err = os.Symlink(executable, binary); err != nil {
		t.Skipf("cannot link the test binary: %v", err)
	}

	t.Chdir(directory)

	previous := ConfigFilePath
	ConfigFilePath = ""

	t.Cleanup(func() { ConfigFilePath = previous })

	path, err := productionRootConfigPath("yaml")
	if err == nil && filepath.Base(path) == "nauthilus" && filepath.Dir(path) == "." {
		t.Fatalf("productionRootConfigPath() = %q, the running binary", path)
	}

	config := filepath.Join(directory, "nauthilus.yml")
	if err = os.WriteFile(config, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if path, err = productionRootConfigPath("yaml"); err != nil || path != "nauthilus.yml" {
		t.Fatalf("productionRootConfigPath() = %q, %v; want nauthilus.yml", path, err)
	}
}
