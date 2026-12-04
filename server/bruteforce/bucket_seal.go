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

package bruteforce

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/croessner/nauthilus/v4/server/util"
)

// A bucket seal couples the lifetime of the bucket that triggered a ban to that ban. When a counted failure writes a
// new ban, the bucket's window counters are bounded by the ban's end and a seal key, which lives exactly as long as
// the ban, keeps the counter script from refilling the bucket meanwhile. When the ban ends, the old failures of that
// bucket end with it and new failures start a fresh quota. Other buckets keep their own windows.
//
// The ban key and the bucket keys live in different Cluster slots, so the ban and the seal are two steps: the ban is
// written first and returns its end and owner as Redis sees them, then one script in the bucket's slot writes the seal
// and the bounds atomically. A counter write that lands before the seal is bounded by it; every write after it is
// suppressed. The seal is idempotent for one ban end, so a request whose activation reply was lost and retried, or a
// concurrent crossing of the same rule, seals again instead of leaving the bucket open.

const (
	// bucketSealSuffix names the seal key of a bucket: its base key, so its hash tag, plus this suffix.
	bucketSealSuffix = ":seal"

	// bucketSealScriptName is the Lua script that seals a bucket and bounds its window counters.
	bucketSealScriptName = "BruteForceBucketSeal"

	// banActivateScriptName is the Lua script that writes a ban and returns its end.
	banActivateScriptName = "BruteForceBanActivate"

	// bucketSealWindowSpan is how many windows on either side of the sealing instant are bounded. It covers a window
	// change between the crossing write and the seal, and instances whose clock is up to one window ahead.
	bucketSealWindowSpan = 1
)

// Outcomes of the bruteforce_bucket_seal_total metric.
const (
	BucketSealSealed     = "sealed"
	BucketSealExpired    = "expired"
	BucketSealError      = "error"
	BucketSealSuppressed = "suppressed"
)

// banWrite is the outcome of one ban write: the bucket name stored in the ban, its end in Unix milliseconds as Redis
// reported it (zero when unknown), whether a ban is active, and whether this request created it.
type banWrite struct {
	owner     string
	endMillis int64
	active    bool
	created   bool
}

// sealableBy reports whether the active ban belongs to bucketName and has a known end, so that bucket may be sealed
// by it. A ban of another bucket name is never used to bound this bucket.
func (b banWrite) sealableBy(bucketName string) bool {
	return b.active && b.endMillis > 0 && bucketName != "" && b.owner == bucketName
}

// bucketSealKey returns the seal key of the bucket with baseKey.
func bucketSealKey(baseKey string) string {
	if baseKey == "" {
		return ""
	}

	return baseKey + bucketSealSuffix
}

// bucketWindowKey returns the counter key of window index of the bucket with baseKey.
func bucketWindowKey(baseKey string, index int64) string {
	return fmt.Sprintf("%s%s%d", baseKey, windowSuffix, index)
}

// sealKeys returns the keys the seal script touches: the seal key first, then the window counters around index.
func (w slidingWindow) sealKeys() []string {
	keys := make([]string, 0, 2*bucketSealWindowSpan+2)
	keys = append(keys, bucketSealKey(w.baseKey))

	for index := w.index - bucketSealWindowSpan; index <= w.index+bucketSealWindowSpan; index++ {
		keys = append(keys, bucketWindowKey(w.baseKey, index))
	}

	return keys
}

// counterKeys returns the keys of one counter write: both windows and the seal that may suppress it.
func (w slidingWindow) counterKeys() []string {
	return []string{w.currentKey, w.prevKey, bucketSealKey(w.baseKey)}
}

// countsIncrement reports whether a counter write applied a counted increment; a sealed bucket applied none.
func (w *bucketCounterWrite) countsIncrement(result slidingWindowResult) bool {
	return w.increment > 0 && !result.sealed
}

// observeBucketSeal counts one seal lifecycle step.
func observeBucketSeal(outcome string) {
	stats.GetMetrics().GetBucketSealTotal().WithLabelValues(outcome).Inc()
}

// GetBucketSealKey returns the seal key of the rule's bucket for the request context, for example for flushing.
func (bm *bucketManagerImpl) GetBucketSealKey(rule *config.BruteForceRule) string {
	network, err := bm.getNetwork(rule)
	if err != nil || network == nil {
		return ""
	}

	return bucketSealKey(bm.getBruteForceBucketBaseKey(rule, network))
}

// sealTriggeringBucket seals the bucket of window, the window of the write that crossed rule's limit, by the ban
// ending at banEndMillis. A window without a bucket has nothing to seal. A failure is logged and counted but does not
// undo the ban: the bucket then keeps its counters until they expire on their own.
func (bm *bucketManagerImpl) sealTriggeringBucket(
	ctx context.Context,
	rule *config.BruteForceRule,
	window slidingWindow,
	banEndMillis int64,
) {
	if window.baseKey == "" {
		return
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(ctx, bm.cfg())
	defer cancel()

	// ExecuteScript counts the Redis write.
	reply, err := rediscli.ExecuteScript(dCtx, bm.redis(), bucketSealScriptName, rediscli.LuaScripts[bucketSealScriptName],
		window.sealKeys(), strconv.FormatInt(banEndMillis, 10))
	if err != nil {
		observeBucketSeal(BucketSealError)

		_ = level.Warn(bm.logger()).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to bound the triggering bucket by its ban; its counters keep their own expiry",
			"rule", rule.Name,
			definitions.LogKeyError, err,
		)

		return
	}

	// The ban already ended on the bucket's Redis node, so the counters keep their own expiry.
	if sealed, _ := reply.(int64); sealed != 1 {
		observeBucketSeal(BucketSealExpired)

		return
	}

	observeBucketSeal(BucketSealSealed)
}

// releaseBucketSeal deletes the seal of rule's bucket after its ban was deleted outside the flush plan, so the bucket
// counts again instead of staying frozen until the deleted ban would have ended.
func (bm *bucketManagerImpl) releaseBucketSeal(logger *slog.Logger, rule *config.BruteForceRule) {
	sealKey := bm.GetBucketSealKey(rule)
	if sealKey == "" {
		return
	}

	dCtx, cancel := util.GetCtxWithDeadlineRedisWrite(bm.ctx, bm.cfg())
	defer cancel()

	stats.GetMetrics().GetRedisWriteCounter().Inc()

	if err := bm.redis().GetWriteHandle().Unlink(dCtx, sealKey).Err(); err != nil {
		_ = level.Error(logger).Log(
			definitions.LogKeyGUID, bm.guid,
			definitions.LogKeyMsg, "Failed to delete the bucket seal of a deleted brute force ban",
			definitions.LogKeyError, err,
		)
	}
}

// writeBan writes the ban of banKey for banTTL unless one is active and returns the ban's state, end and owner.
func (bm *bucketManagerImpl) writeBan(ctx context.Context, banKey string, banTTLMillis int64) (banWrite, error) {
	reply, err := rediscli.ExecuteScript(ctx, bm.redis(), banActivateScriptName, rediscli.LuaScripts[banActivateScriptName],
		[]string{banKey}, bm.bruteForceName, max(1, banTTLMillis))
	if err != nil {
		return banWrite{}, err
	}

	parts, ok := reply.([]any)
	if !ok || len(parts) < 3 {
		return banWrite{}, fmt.Errorf("unexpected ban activation reply %T", reply)
	}

	created, _ := parts[0].(int64)
	endMillis, _ := parts[1].(int64)
	owner, _ := parts[2].(string)

	return banWrite{owner: owner, endMillis: endMillis, active: true, created: created == 1}, nil
}
