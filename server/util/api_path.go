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

package util

import (
	"strings"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

// IsAPIV1Path reports whether path is the versioned API root or lies below it. A path that only shares the prefix,
// such as /api/v10, is not an API path.
func IsAPIV1Path(path string) bool {
	return path == definitions.APIV1PathPrefix || strings.HasPrefix(path, definitions.APIV1PathPrefix+"/")
}
