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
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/croessner/nauthilus/v4/server/bruteforce/l1"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/rediscli"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/redis/go-redis/v9"
)

const (
	sealClientIP  = "198.51.100.23"
	sealBanTime   = 8 * time.Hour
	sealLongRule  = "long-window"
	sealLongCount = 3
)

// sealLongPeriod is the 28-day observation window of the long-term bucket whose ban lasts only eight hours.
const sealLongPeriod = 28 * 24 * time.Hour

// sealFixture drives bucket managers against miniredis with one shared, explicitly advanced clock, so ban expiry,
// counter expiry and window changes are deterministic.
type sealFixture struct {
	clock   time.Time
	storage *miniredis.Miniredis
	redis   rediscli.Client
	cfg     *config.FileSettings
	mu      sync.Mutex
}

// newSealFixture configures rules and starts miniredis at start; TTLs follow the fixture clock.
func newSealFixture(t *testing.T, start time.Time, rules ...config.BruteForceRule) *sealFixture {
	t.Helper()

	cfg := passwordHistoryCommandConfig(0).(*config.FileSettings)
	cfg.BruteForce.Buckets = rules

	storage := miniredis.RunT(t)
	storage.SetTime(start)
	storage.ClockTTL(true)

	client := redis.NewClient(&redis.Options{Addr: storage.Addr()})

	t.Cleanup(func() { _ = client.Close() })

	redisClient := rediscli.NewTestClient(client)

	rediscli.ClearScriptCache()
	l1.GetEngine().Clear()

	if err := rediscli.UploadAllScripts(t.Context(), log.GetLogger(), redisClient); err != nil {
		t.Fatalf("upload scripts: %v", err)
	}

	return &sealFixture{clock: start, storage: storage, redis: redisClient, cfg: cfg}
}

// now returns the fixture clock.
func (f *sealFixture) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.clock
}

// advance moves the fixture clock and the Redis clock together.
func (f *sealFixture) advance(d time.Duration) {
	f.mu.Lock()
	f.clock = f.clock.Add(d)
	clock := f.clock
	f.mu.Unlock()

	f.storage.SetTime(clock)
	l1.GetEngine().Clear()
}

// manager returns a fresh request bucket manager on the fixture clock, as every request builds its own.
func (f *sealFixture) manager(guid string) *bucketManagerImpl {
	bm := NewBucketManagerWithDeps(context.Background(), guid, sealClientIP, BucketManagerDeps{
		Cfg: f.cfg, Logger: log.GetLogger(), Redis: f.redis,
	}).WithProtocol("imap").WithUsername("someone@example.test").WithPassword(secret.New("wrong")).(*bucketManagerImpl)

	bm.now = f.now

	return bm
}

// fail counts one verified failure into every configured bucket, as the backend-failure update does.
func (f *sealFixture) fail(guid string) {
	f.manager(guid).SaveBruteForceBucketCountersToRedis(f.cfg.GetBruteForceRules())
}

// rule returns the configured rule called name.
func (f *sealFixture) rule(t *testing.T, name string) *config.BruteForceRule {
	t.Helper()

	rules := f.cfg.GetBruteForceRules()
	for index := range rules {
		if rules[index].Name == name {
			return &rules[index]
		}
	}

	t.Fatalf("rule %q is not configured", name)

	return nil
}

// window resolves the bucket window of rule at the current fixture time.
func (f *sealFixture) window(t *testing.T, rule *config.BruteForceRule) slidingWindow {
	t.Helper()

	window, _, ok := f.manager("window").prepareSlidingWindowState(rule)
	if !ok {
		t.Fatalf("no bucket window for rule %q", rule.Name)
	}

	return window
}

// counter returns the stored count of key, or zero when it does not exist.
func (f *sealFixture) counter(t *testing.T, key string) int {
	t.Helper()

	if !f.storage.Exists(key) {
		return 0
	}

	value, err := f.storage.Get(key)
	if err != nil {
		t.Fatalf("read %s: %v", key, err)
	}

	count, err := strconv.Atoi(value)
	if err != nil {
		t.Fatalf("parse %s=%q: %v", key, value, err)
	}

	return count
}

// banKey returns the ban key of rule's network for the fixture client.
func (f *sealFixture) banKey(t *testing.T, rule *config.BruteForceRule) string {
	t.Helper()

	key, _, err := f.manager("ban-key").GetBruteForceBanRedisKey(rule)
	if err != nil || key == "" {
		t.Fatalf("ban key of %q: %q, %v", rule.Name, key, err)
	}

	return key
}

// sealedKeys returns every stored seal key.
func (f *sealFixture) sealedKeys() []string {
	keys := make([]string, 0)

	for _, key := range f.storage.Keys() {
		if strings.HasSuffix(key, bucketSealSuffix) {
			keys = append(keys, key)
		}
	}

	return keys
}

// assertTTL fails unless key exists with exactly want left on the fixture clock.
func (f *sealFixture) assertTTL(t *testing.T, key string, want time.Duration) {
	t.Helper()

	if !f.storage.Exists(key) {
		t.Fatalf("%s does not exist, want TTL %s", key, want)
	}

	if got := f.storage.TTL(key); got != want {
		t.Fatalf("%s TTL = %s, want %s", key, got, want)
	}
}

// windowStart returns a time offset into a window of period, aligned like slidingWindowFor.
func windowStart(period time.Duration, offset time.Duration) time.Time {
	seconds := int64(period / time.Second)

	return time.Unix(seconds*700, 0).Add(offset).UTC()
}

// longRule returns the 28-day bucket with an eight-hour ban.
func longRule() config.BruteForceRule {
	return config.BruteForceRule{
		Name: sealLongRule, Period: sealLongPeriod, CIDR: 24, IPv4: true, FailedRequests: sealLongCount, BanTime: sealBanTime,
	}
}

// banLongBucket counts the failures that make the long bucket trigger its ban and checks that it did.
func (f *sealFixture) banLongBucket(t *testing.T) {
	t.Helper()

	for index := range sealLongCount {
		f.fail(fmt.Sprintf("ban-%d", index))
	}

	if !f.storage.Exists(f.banKey(t, f.rule(t, sealLongRule))) {
		t.Fatal("the failure that crossed the limit did not write the ban")
	}
}

// TestBucketSealExpiresTriggeringCountersWithTheBan reproduces the repeated ban of a long-term bucket with a short ban:
// once the ban ended, the old failures of the bucket that triggered it must no longer count, so a new failure starts
// a fresh quota instead of banning the network again.
func TestBucketSealExpiresTriggeringCountersWithTheBan(t *testing.T) {
	fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule())
	rule := fixture.rule(t, sealLongRule)

	fixture.banLongBucket(t)

	window := fixture.window(t, rule)
	fixture.assertTTL(t, window.currentKey, sealBanTime)
	fixture.assertTTL(t, bucketSealKey(window.baseKey), sealBanTime)

	fixture.advance(sealBanTime + time.Second)

	if fixture.storage.Exists(fixture.banKey(t, rule)) {
		t.Fatal("ban outlived its ban_time")
	}

	if got := fixture.counter(t, window.currentKey); got != 0 {
		t.Fatalf("old failures of the triggering bucket = %d after the ban ended, want 0", got)
	}

	fixture.fail("after-ban")

	if fixture.storage.Exists(fixture.banKey(t, rule)) {
		t.Fatal("the first failure after the ban re-banned the network with old failures")
	}

	if got := fixture.counter(t, fixture.window(t, rule).currentKey); got != 1 {
		t.Fatalf("fresh quota count = %d, want 1", got)
	}

	if got := fixture.storage.TTL(fixture.window(t, rule).currentKey); got != 2*sealLongPeriod {
		t.Fatalf("fresh counter TTL = %s, want the regular retention %s", got, 2*sealLongPeriod)
	}
}

// TestBucketSealBoundsCurrentAndPreviousWindow pins that both counters a decision reads, the current and the
// previous window, end with the ban.
func TestBucketSealBoundsCurrentAndPreviousWindow(t *testing.T) {
	fixture := newSealFixture(t, windowStart(sealLongPeriod, sealLongPeriod-time.Hour), longRule())
	rule := fixture.rule(t, sealLongRule)

	fixture.fail("previous-1")
	fixture.fail("previous-2")

	previous := fixture.window(t, rule)

	fixture.advance(2 * time.Hour)
	fixture.fail("current-1")

	current := fixture.window(t, rule)
	if current.prevKey != previous.currentKey {
		t.Fatalf("window did not advance: previous %s, current prev %s", previous.currentKey, current.prevKey)
	}

	if !fixture.storage.Exists(fixture.banKey(t, rule)) {
		t.Fatal("weighted previous window and current failure did not trigger the ban")
	}

	fixture.assertTTL(t, current.currentKey, sealBanTime)
	fixture.assertTTL(t, current.prevKey, sealBanTime)

	fixture.advance(sealBanTime)

	if fixture.counter(t, current.currentKey) != 0 || fixture.counter(t, current.prevKey) != 0 {
		t.Fatal("a window counter of the triggering bucket outlived the ban")
	}
}

// TestBucketSealKeepsShorterCounterLifetimes pins that a counter which already expires before the ban ends keeps its
// own, shorter lifetime: the seal only ever shortens.
func TestBucketSealKeepsShorterCounterLifetimes(t *testing.T) {
	fixture := newSealFixture(t, windowStart(time.Hour, 10*time.Minute), config.BruteForceRule{
		Name: "short-window", Period: time.Hour, CIDR: 24, IPv4: true, FailedRequests: 3, BanTime: sealBanTime,
	})
	rule := fixture.rule(t, "short-window")

	for index := range 3 {
		fixture.fail(fmt.Sprintf("short-%d", index))
	}

	if !fixture.storage.Exists(fixture.banKey(t, rule)) {
		t.Fatal("short bucket did not trigger its ban")
	}

	window := fixture.window(t, rule)
	fixture.assertTTL(t, window.currentKey, 2*time.Hour)
	fixture.assertTTL(t, bucketSealKey(window.baseKey), sealBanTime)
}

// TestBucketSealFreezesTheTriggeringBucketDuringItsBan pins that requests during the ban, including failures that
// reach the counters through an affinity pass-through and repeated ban activations, neither increment the bucket nor
// extend the ban or the fixed counter expiry.
func TestBucketSealFreezesTheTriggeringBucketDuringItsBan(t *testing.T) {
	fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule())
	rule := fixture.rule(t, sealLongRule)

	fixture.banLongBucket(t)

	window := fixture.window(t, rule)
	before := fixture.counter(t, window.currentKey)

	fixture.advance(time.Hour)

	for index := range 5 {
		fixture.fail(fmt.Sprintf("during-%d", index))
	}

	activator := fixture.manager("re-activate")
	activator.bruteForceName = rule.Name

	if ban, err := activator.setPreResultBruteForceRedis(rule, slidingWindow{}); err != nil || !ban.active || ban.created {
		t.Fatalf("activation during the ban = %+v, %v; want a hit on the existing ban", ban, err)
	}

	if got := fixture.counter(t, window.currentKey); got != before {
		t.Fatalf("triggering bucket = %d during its ban, want the frozen %d", got, before)
	}

	remaining := sealBanTime - time.Hour
	fixture.assertTTL(t, fixture.banKey(t, rule), remaining)
	fixture.assertTTL(t, window.currentKey, remaining)
	fixture.assertTTL(t, bucketSealKey(window.baseKey), remaining)
}

// TestBucketSealSuppressesNewWindowsDuringItsBan pins that a window change during the ban creates no new effective
// counter of the triggering bucket: time keeps running, but the bucket cannot refill.
func TestBucketSealSuppressesNewWindowsDuringItsBan(t *testing.T) {
	fixture := newSealFixture(t, windowStart(time.Hour, 50*time.Minute), config.BruteForceRule{
		Name: "hourly", Period: time.Hour, CIDR: 24, IPv4: true, FailedRequests: 3, BanTime: sealBanTime,
	})
	rule := fixture.rule(t, "hourly")

	for index := range 3 {
		fixture.fail(fmt.Sprintf("hourly-%d", index))
	}

	sealed := fixture.window(t, rule)

	fixture.advance(30 * time.Minute)
	fixture.fail("next-window")

	next := fixture.window(t, rule)
	if next.index == sealed.index {
		t.Fatal("fixture clock did not change the window")
	}

	if fixture.storage.Exists(next.currentKey) {
		t.Fatalf("a failure during the ban created the new window counter %s", next.currentKey)
	}

	if !fixture.storage.Exists(bucketSealKey(next.baseKey)) {
		t.Fatal("seal ended with the window instead of the ban")
	}
}

// TestBucketSealLeavesOtherBucketsAlone pins that only the triggering bucket is bounded: another long-term bucket of
// the same network keeps its counts, its expiry and its ability to count.
func TestBucketSealLeavesOtherBucketsAlone(t *testing.T) {
	weekly := config.BruteForceRule{
		Name: "weekly", Period: 7 * 24 * time.Hour, CIDR: 24, IPv4: true, FailedRequests: 10, BanTime: sealBanTime,
	}
	fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule(), weekly)

	fixture.banLongBucket(t)

	other := fixture.window(t, fixture.rule(t, "weekly"))
	if got := fixture.counter(t, other.currentKey); got != sealLongCount {
		t.Fatalf("other bucket = %d, want its %d failures", got, sealLongCount)
	}

	fixture.assertTTL(t, other.currentKey, 2*weekly.Period)

	if fixture.storage.Exists(bucketSealKey(other.baseKey)) {
		t.Fatal("the bucket that did not trigger was sealed")
	}

	if sealed := fixture.sealedKeys(); len(sealed) != 1 {
		t.Fatalf("seal keys = %v, want only the triggering bucket", sealed)
	}

	fixture.advance(time.Hour)
	fixture.fail("during-ban")

	if got := fixture.counter(t, other.currentKey); got != sealLongCount+1 {
		t.Fatalf("other bucket = %d during the ban, want %d", got, sealLongCount+1)
	}
}

// TestBucketSealCoversRulesSharingTheBucket documents shared state: rules with identical bucket parameters write one
// counter key, so they are one bucket and share its seal. A rule with other parameters keeps its own counters.
func TestBucketSealCoversRulesSharingTheBucket(t *testing.T) {
	twin := longRule()
	twin.Name = "long-window-twin"
	twin.BanTime = 2 * sealBanTime

	fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule(), twin)
	long := fixture.window(t, fixture.rule(t, sealLongRule))
	shared := fixture.window(t, fixture.rule(t, twin.Name))

	if long.baseKey != shared.baseKey {
		t.Fatalf("rules with identical bucket parameters use %s and %s, want one shared bucket", long.baseKey, shared.baseKey)
	}

	fixture.banLongBucket(t)

	ban, err := fixture.storage.Get(fixture.banKey(t, fixture.rule(t, sealLongRule)))
	if err != nil || ban != sealLongRule {
		t.Fatalf("ban value = %q, %v; want the first rule in config order", ban, err)
	}

	fixture.assertTTL(t, bucketSealKey(shared.baseKey), sealBanTime)
}

// TestBucketSealSurvivesParallelActivationAndWrites runs the crossing failure and the failures behind it concurrently:
// whatever their order, one ban is written and no counter of the triggering bucket may outlive it.
func TestBucketSealSurvivesParallelActivationAndWrites(t *testing.T) {
	for round := range 20 {
		t.Run(strconv.Itoa(round), func(t *testing.T) {
			fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule())
			rule := fixture.rule(t, sealLongRule)

			fixture.fail("seed-1")
			fixture.fail("seed-2")

			var wg sync.WaitGroup

			for index := range 8 {
				wg.Go(func() {
					fixture.fail(fmt.Sprintf("parallel-%d", index))
				})
			}

			wg.Wait()

			window := fixture.window(t, rule)
			fixture.assertTTL(t, fixture.banKey(t, rule), sealBanTime)
			fixture.assertTTL(t, bucketSealKey(window.baseKey), sealBanTime)

			if got := fixture.storage.TTL(window.currentKey); got <= 0 || got > sealBanTime {
				t.Fatalf("triggering counter TTL = %s, want at most the ban end %s", got, sealBanTime)
			}

			fixture.advance(sealBanTime)

			for _, key := range fixture.storage.Keys() {
				if strings.Contains(key, windowSuffix) || strings.HasSuffix(key, bucketSealSuffix) {
					t.Fatalf("bucket key %s outlived the ban", key)
				}
			}
		})
	}
}

// TestBucketSealBoundsWindowsOfSkewedInstances pins the seal against instances whose clock is ahead: a counter they
// wrote for the next window before the ban began must end with the ban as well.
func TestBucketSealBoundsWindowsOfSkewedInstances(t *testing.T) {
	fixture := newSealFixture(t, windowStart(time.Hour, 59*time.Minute), config.BruteForceRule{
		Name: "hourly", Period: time.Hour, CIDR: 24, IPv4: true, FailedRequests: 4, BanTime: 30 * time.Minute,
	})
	rule := fixture.rule(t, "hourly")

	fixture.fail("local-1")
	fixture.fail("local-2")

	skewed := fixture.manager("skewed")
	skewed.now = func() time.Time { return fixture.now().Add(2 * time.Minute) }
	skewed.SaveBruteForceBucketCountersToRedis(fixture.cfg.GetBruteForceRules())

	ahead := skewed.slidingWindowFor(rule, fixture.mustNetwork(t, rule))
	if fixture.counter(t, ahead.currentKey) != 1 || fixture.storage.Exists(fixture.banKey(t, rule)) {
		t.Fatal("skewed instance did not write a next-window counter without banning")
	}

	fixture.fail("local-3")
	fixture.fail("local-4")

	if !fixture.storage.Exists(fixture.banKey(t, rule)) {
		t.Fatal("local failures did not trigger the ban")
	}

	// The skewed counter would keep its two-hour retention without the seal.
	if got := fixture.storage.TTL(ahead.currentKey); got <= 0 || got > 30*time.Minute {
		t.Fatalf("skewed next-window counter TTL = %s, want at most the ban end", got)
	}
}

// mustNetwork resolves the network of rule for the fixture client.
func (f *sealFixture) mustNetwork(t *testing.T, rule *config.BruteForceRule) *net.IPNet {
	t.Helper()

	network, err := f.manager("network").getNetwork(rule)
	if err != nil || network == nil {
		t.Fatalf("network of %q: %v", rule.Name, err)
	}

	return network
}

// TestOtherFullBucketStillTriggersItsOwnBan pins the accepted consequence: once the triggering bucket starts over,
// another full bucket keeps its history and bans its own network on the next counted failure.
func TestOtherFullBucketStillTriggersItsOwnBan(t *testing.T) {
	wide := config.BruteForceRule{
		Name: "wide", Period: sealLongPeriod, CIDR: 16, IPv4: true, FailedRequests: sealLongCount + 1, BanTime: sealBanTime,
	}
	fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule(), wide)

	fixture.banLongBucket(t)

	wideRule := fixture.rule(t, "wide")
	if fixture.storage.Exists(fixture.banKey(t, wideRule)) {
		t.Fatal("wide bucket banned before it was full")
	}

	fixture.advance(sealBanTime + time.Second)
	fixture.fail("after-ban")

	if fixture.storage.Exists(fixture.banKey(t, fixture.rule(t, sealLongRule))) {
		t.Fatal("triggering bucket re-banned with its old failures")
	}

	ban, err := fixture.storage.Get(fixture.banKey(t, wideRule))
	if err != nil || ban != "wide" {
		t.Fatalf("wide ban = %q, %v; want the full wide bucket to ban its own network", ban, err)
	}

	fixture.assertTTL(t, bucketSealKey(fixture.window(t, wideRule).baseKey), sealBanTime)
}

// TestBucketSealBoundsWritesBetweenBanAndSeal pins the two-step activation deterministically: a counter write that
// lands after the ban but before the seal is applied, then bounded by the seal; writes after the seal are suppressed.
func TestBucketSealBoundsWritesBetweenBanAndSeal(t *testing.T) {
	fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule())
	rule := fixture.rule(t, sealLongRule)
	window := fixture.window(t, rule)

	activator := fixture.manager("activator")
	activator.bruteForceName = rule.Name

	ban, err := activator.setPreResultBruteForceRedis(rule, slidingWindow{})
	if err != nil || !ban.created {
		t.Fatalf("ban write = %+v, %v; want a created ban", ban, err)
	}

	fixture.fail("between")

	if got := fixture.counter(t, window.currentKey); got != 1 {
		t.Fatalf("write between ban and seal = %d, want it applied", got)
	}

	activator.sealTriggeringBucket(t.Context(), rule, window, ban.endMillis)
	fixture.assertTTL(t, window.currentKey, sealBanTime)

	fixture.fail("after-seal")

	if got := fixture.counter(t, window.currentKey); got != 1 {
		t.Fatalf("write after the seal = %d, want it suppressed", got)
	}
}

// TestBucketSealFollowsTheBanOwner pins that a crossing write whose activation finds an existing ban seals its bucket
// only when that ban carries its own bucket name, as after a lost and retried activation reply; a ban of another
// bucket never bounds it.
func TestBucketSealFollowsTheBanOwner(t *testing.T) {
	tests := []struct {
		name       string
		owner      string
		wantSealed bool
	}{
		{name: "own ban after a lost reply", owner: sealLongRule, wantSealed: true},
		{name: "ban of another bucket", owner: "other-bucket", wantSealed: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule())
			rule := fixture.rule(t, sealLongRule)

			fixture.fail("seed-1")
			fixture.fail("seed-2")

			banKey := fixture.banKey(t, rule)
			if err := fixture.storage.Set(banKey, tt.owner); err != nil {
				t.Fatalf("seed ban: %v", err)
			}

			fixture.storage.SetTTL(banKey, sealBanTime)
			fixture.fail("crossing")

			if sealed := fixture.storage.Exists(bucketSealKey(fixture.window(t, rule).baseKey)); sealed != tt.wantSealed {
				t.Fatalf("sealed = %t, want %t", sealed, tt.wantSealed)
			}

			fixture.assertTTL(t, banKey, sealBanTime)
		})
	}
}

// TestBucketSealSkipsAnEndedBan pins that a seal for a ban end that already passed writes nothing.
func TestBucketSealSkipsAnEndedBan(t *testing.T) {
	fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule())
	rule := fixture.rule(t, sealLongRule)

	fixture.fail("seed")

	window := fixture.window(t, rule)
	fixture.manager("late").sealTriggeringBucket(t.Context(), rule, window, fixture.now().Add(-time.Second).UnixMilli())

	if fixture.storage.Exists(bucketSealKey(window.baseKey)) {
		t.Fatal("a seal was written for a ban that already ended")
	}

	fixture.assertTTL(t, window.currentKey, 2*sealLongPeriod)
}

// TestDeletedBanReleasesItsBucketSeal pins that deleting a ban outside the flush plan also lets its bucket count again.
func TestDeletedBanReleasesItsBucketSeal(t *testing.T) {
	fixture := newSealFixture(t, windowStart(sealLongPeriod, 24*time.Hour), longRule())
	rule := fixture.rule(t, sealLongRule)

	fixture.banLongBucket(t)

	if removed, err := fixture.manager("delete").DeleteIPBruteForceRedis(rule, "*"); err != nil || removed == "" {
		t.Fatalf("delete ban = %q, %v; want the ban key", removed, err)
	}

	window := fixture.window(t, rule)
	if fixture.storage.Exists(bucketSealKey(window.baseKey)) {
		t.Fatal("the seal outlived its deleted ban")
	}

	before := fixture.counter(t, window.currentKey)
	fixture.fail("after-delete")

	if got := fixture.counter(t, window.currentKey); got != before+1 {
		t.Fatalf("bucket after the ban was deleted = %d, want %d", got, before+1)
	}
}
