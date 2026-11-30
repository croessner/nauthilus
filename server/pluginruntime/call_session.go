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

package pluginruntime

import (
	"context"

	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// withPluginCallSession attaches a request session to ctx so plugin call observations can name the request. It uses
// the one request session key of the policy runtime, so a session bound by the request owner before a policy
// evaluation reaches policy provider calls as well. An empty session leaves ctx unchanged.
func withPluginCallSession(ctx context.Context, session string) context.Context {
	return policyruntime.ContextWithRequestSession(ctx, session)
}

// pluginCallSession returns the request session attached to ctx, or an empty string.
func pluginCallSession(ctx context.Context) string {
	return policyruntime.RequestSessionFromContext(ctx)
}
