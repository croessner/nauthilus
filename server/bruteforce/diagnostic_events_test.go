// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package bruteforce

import (
	"context"
	"slices"
	"sync"
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
)

// recordingEvents captures emitted brute-force events.
type recordingEvents struct {
	events []pluginapi.BruteForceEvent
	mu     sync.Mutex
}

// EmitBruteForceEvent records one event.
func (r *recordingEvents) EmitBruteForceEvent(_ context.Context, event pluginapi.BruteForceEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.events = append(r.events, event)
}

// TestConcurrentThresholdRequestsCreateOneBanInstance pins that two counted failures that both leave the bucket over
// its limit create exactly one ban instance: the SETNX winner reports the activation, the loser reports an activation
// race hit. Requests that only meet the full bucket before their verification never write a ban, and only the holder
// of the verification lease is verified.
func TestConcurrentThresholdRequestsCreateOneBanInstance(t *testing.T) {
	fixture := newPreAuthFixture(t, "192.0.2.50")
	fixture.seedFailures(t, 6)

	recorder := &recordingEvents{}
	first, second := fixture.manager(""), fixture.manager("")
	first.deps.Events, second.deps.Events = recorder, recorder

	rules := fixture.rules()

	network, err := first.getNetwork(&rules[0])
	if err != nil {
		t.Fatalf("getNetwork() error = %v", err)
	}

	for index, manager := range []*bucketManagerImpl{first, second} {
		if outcome := fixture.check(manager, true); !outcome.ruleTriggered || outcome.alreadyTriggered {
			t.Fatalf("pre-check outcome = %+v, want an over-limit bucket without an existing ban", outcome)
		}

		// The first request takes the verification lease; the parallel one is rejected without a ban write.
		if rejected := manager.ProcessBruteForce(true, false, &rules[0], network, "", func() {}); rejected != (index == 1) {
			t.Fatalf("request %d rejected = %t, want only the request without the lease rejected", index, rejected)
		}
	}

	if len(recorder.events) != 0 {
		t.Fatalf("pre-checks emitted %+v, want no ban before a verified failure", recorder.events)
	}

	// Two verified failures of the network are counted concurrently, for example while the bucket crosses its limit.
	countedFirst, countedSecond := fixture.manager(""), fixture.manager("")
	countedFirst.deps.Events, countedSecond.deps.Events = recorder, recorder

	for _, manager := range []*bucketManagerImpl{countedFirst, countedSecond} {
		manager.SaveBruteForceBucketCountersToRedis(rules)
	}

	// The first activation sealed the bucket, so the second increment was suppressed. A writer that crossed the limit
	// before that seal meets the existing ban instead and reports an activation race.
	racer := fixture.manager("")
	racer.deps.Events = recorder
	racer.bruteForceName = rules[0].Name

	if ban, err := racer.setPreResultBruteForceRedis(&rules[0], slidingWindow{}); err != nil || !ban.active || ban.created {
		t.Fatalf("racing activation = %+v, %v; want a hit on the existing ban", ban, err)
	}

	banEvents := make([]pluginapi.BruteForceEvent, 0, 2)

	for _, event := range recorder.events {
		if event.Kind != pluginapi.BruteForceCounted {
			banEvents = append(banEvents, event)
		}
	}

	if len(banEvents) == 0 {
		t.Fatal("counted failures did not activate a ban")
	}

	want := []raceEventShape{
		{kind: pluginapi.BruteForceBanActivated, bucketID: banEvents[0].BucketID},
		{kind: pluginapi.BruteForceBanHit, hitSource: pluginapi.BruteForceHitActivationRace, bucketID: banEvents[0].BucketID},
	}

	if got := raceShapesOf(banEvents); banEvents[0].BucketID == "" || !slices.Equal(got, want) {
		t.Fatalf("events = %+v, want one activation and one activation-race hit on one bucket", banEvents)
	}
}

// raceEventShape is the comparable projection of one event of the concurrent activation scenario.
type raceEventShape struct {
	kind      pluginapi.BruteForceEventKind
	hitSource string
	bucketID  string
}

// raceShapesOf projects the recorded events of the concurrent activation scenario.
func raceShapesOf(events []pluginapi.BruteForceEvent) []raceEventShape {
	shapes := make([]raceEventShape, 0, len(events))
	for _, event := range events {
		shapes = append(shapes, raceEventShape{kind: event.Kind, hitSource: event.HitSource, bucketID: event.BucketID})
	}

	return shapes
}

// TestSlidingWindowReplyCarriesWindowCounts pins the extended counter reply used for loss detection.
func TestSlidingWindowReplyCarriesWindowCounts(t *testing.T) {
	result, ok := parseSlidingWindowResult([]any{"3.5", int64(1), "2", int64(3), int64(1)}, 0)
	if !ok || result.current == nil || *result.current != 3 || result.previous == nil || *result.previous != 1 ||
		!result.exceeded || result.limit != 2 || result.total != 3.5 {
		t.Fatalf("parsed reply = %+v, want total 3.5, limit 2, current 3, previous 1", result)
	}

	legacy, ok := parseSlidingWindowResult([]any{"1", int64(0), "4"}, 0)
	if !ok || legacy.current != nil || legacy.previous != nil {
		t.Fatalf("legacy reply = %+v, want no window counts", legacy)
	}
}

// TestBucketIdentityMatchesWindowKeys pins that flushed window keys resolve to the bucket identity of counted events.
func TestBucketIdentityMatchesWindowKeys(t *testing.T) {
	base := "nt_bf:{198.51.100.0/24}:3600:24:3:4:198.51.100.0/24"

	if got := BucketIdentityFromKey(base + ":win:493112"); got == "" || got != bucketIdentity(base) {
		t.Fatalf("BucketIdentityFromKey() = %q, want %q", got, bucketIdentity(base))
	}

	if BucketIdentityFromKey(base) != "" {
		t.Fatal("a key without window suffix must not resolve to a bucket")
	}
}
