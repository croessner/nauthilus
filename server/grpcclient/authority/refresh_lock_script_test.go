// Copyright 2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package authority

import (
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/go-redis/redismock/v9"
	"github.com/redis/go-redis/v9"
)

// releaseRefreshLockScript is the script the shared token lock runs to release the refresh lock; redismock tests
// expect its SHA1 hash.
var releaseRefreshLockScript = redis.NewScript(rediscli.LuaScripts[rediscli.ScriptUnlockIfTokenMatches])

// expectRefreshLockRelease expects the release of the refresh lock through rediscli.ExecuteScript. The process-wide
// script cache is cleared first, so the runner uploads the script before it calls EVALSHA in every test order.
func expectRefreshLockRelease(mock redismock.ClientMock, source *bearerTokenSource) {
	rediscli.InvalidateScript(rediscli.ScriptUnlockIfTokenMatches)

	mock.ExpectScriptLoad(rediscli.LuaScripts[rediscli.ScriptUnlockIfTokenMatches]).SetVal(releaseRefreshLockScript.Hash())
	mock.Regexp().ExpectEvalSha(releaseRefreshLockScript.Hash(), []string{source.lockKey()}, ".+").SetVal(int64(1))
}
