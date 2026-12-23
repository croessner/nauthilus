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

package bootfx

import "runtime/debug"

const (
	// unstampedVersion is the version of a binary whose build did not set one through the linker.
	unstampedVersion = "dev"

	// unknownModuleVersion is what the Go toolchain records for a main module without version information.
	unknownModuleVersion = "(devel)"
)

// ResolveVersion returns the version the linker set. Without one, as after "go install <module>@<version>", it
// returns the main module version that the Go toolchain recorded in the binary.
func ResolveVersion(linked string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return linked
	}

	return resolveVersion(linked, info.Main.Version)
}

// resolveVersion prefers a linked version and falls back to a usable module version.
func resolveVersion(linked, module string) string {
	if linked != unstampedVersion || module == "" || module == unknownModuleVersion {
		return linked
	}

	return module
}
