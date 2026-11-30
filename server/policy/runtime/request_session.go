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

package runtime

import "context"

// requestSessionContextKey carries the request session from the request owner to every provider call it starts.
type requestSessionContextKey struct{}

// ContextWithRequestSession binds the session of one admitted request, so provider calls made under ctx can name the
// request in their diagnostics. An empty session leaves ctx unchanged.
func ContextWithRequestSession(ctx context.Context, session string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}

	if session == "" {
		return ctx
	}

	return context.WithValue(ctx, requestSessionContextKey{}, session)
}

// RequestSessionFromContext returns the request session bound by ContextWithRequestSession, or an empty string.
func RequestSessionFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}

	session, _ := ctx.Value(requestSessionContextKey{}).(string)

	return session
}
