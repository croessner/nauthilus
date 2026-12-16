// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package idp

import (
	"github.com/croessner/nauthilus/v4/server/config"
)

// identityArtifactSnapshot returns the already sealed config source without opening live paths.
func identityArtifactSnapshot(configured config.File) *config.ArtifactSnapshot {
	artifacts, _ := config.ArtifactSnapshotFor(configured)

	return artifacts
}
