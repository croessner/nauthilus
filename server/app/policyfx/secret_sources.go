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

package policyfx

import (
	"github.com/croessner/nauthilus/v4/server/config"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// SecretSourceStatus returns where the secret values of the active generation come from, for the configuration
// status. It is nil without a generation store.
func SecretSourceStatus(store *policyruntime.GenerationStore) config.SecretSourceStatusSource {
	if store == nil {
		return nil
	}

	return func() (config.SecretSourceStatus, bool) {
		active := store.Active()
		if active == nil {
			return config.SecretSourceStatus{}, false
		}

		reporter, ok := active.Config().(config.SecretSourceReporter)
		if !ok {
			return config.SecretSourceStatus{}, false
		}

		return reporter.SecretSources(), true
	}
}
