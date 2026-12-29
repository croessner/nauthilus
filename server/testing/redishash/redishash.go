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

// Package redishash supplies mock expectations for hashes that Nauthilus stores in Redis.
package redishash

import (
	"time"

	"github.com/go-redis/redismock/v9"
)

// ExpectReplace expects one transaction that replaces the complete hash at key with fields and sets its lifetime.
func ExpectReplace(mock redismock.ClientMock, key string, fields map[string]any, ttl time.Duration) {
	mock.ExpectTxPipeline()
	mock.ExpectDel(key).SetVal(0)
	mock.ExpectHSet(key, fields).SetVal(int64(len(fields)))
	mock.ExpectExpire(key, ttl).SetVal(true)
	mock.ExpectTxPipelineExec()
}
