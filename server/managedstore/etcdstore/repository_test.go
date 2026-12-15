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

package etcdstore

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/managedstore"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
)

const testRoot = "/nauthilus/"

// TestOpenNeedsAnEndpoint verifies that a configuration without endpoints is refused before any connection.
func TestOpenNeedsAnEndpoint(t *testing.T) {
	if _, err := Open(Config{}); err == nil {
		t.Fatal("Open() accepted a configuration without endpoints")
	}

	if _, err := Open(Config{Endpoints: []string{"127.0.0.1:1"}, Root: "relative"}); err == nil {
		t.Fatal("Open() accepted a relative root")
	}
}

// pair builds an etcd key-value pair below the test root.
func pair(location, value string, revision int64) *mvccpb.KeyValue {
	return &mvccpb.KeyValue{Key: []byte(testRoot + location), Value: []byte(value), ModRevision: revision}
}

// wantedEvent is what a test expects of one mapped event.
type wantedEvent struct {
	location string
	value    string
	revision int64
	deleted  bool
	foreign  bool
}

// TestWatchResponsesBecomeBatches pins how the answers of an etcd watch are mapped: events keep their order and
// revisions, changes the caller has seen are dropped, progress carries the revision of the store, and
// compaction and other failures end the watch with the error the synchronizer acts on.
func TestWatchResponsesBecomeBatches(t *testing.T) {
	repository := &Repository{root: testRoot}
	key := managedstore.Key{Tenant: "default", Kind: "test/items", ID: "one"}

	const stray = "tenants/default/stray"

	events := clientv3.WatchResponse{
		Header: &etcdserverpb.ResponseHeader{Revision: 12},
		Events: []*clientv3.Event{
			{Type: clientv3.EventTypePut, Kv: pair(key.Location(), "first", 10)},
			{Type: clientv3.EventTypeDelete, Kv: pair(key.Location(), "", 11)},
			{Type: clientv3.EventTypePut, Kv: pair(stray, "x", 11)},
		},
	}
	put := wantedEvent{location: key.Location(), value: "first", revision: 10}
	removal := wantedEvent{location: key.Location(), revision: 11, deleted: true}
	foreign := wantedEvent{location: stray, value: "x", revision: 11, foreign: true}

	tests := []struct {
		name         string
		response     clientv3.WatchResponse
		wantErr      error
		wantEvents   []wantedEvent
		after        int64
		wantRevision int64
		withheld     bool
	}{
		{name: "events in their order", response: events, after: 9, wantEvents: []wantedEvent{put, removal, foreign}, wantRevision: 11},
		{name: "seen changes are dropped", response: events, after: 10, wantEvents: []wantedEvent{removal, foreign}, wantRevision: 11},
		{name: "only seen changes", response: events, after: 11, withheld: true},
		{name: "progress", response: clientv3.WatchResponse{Header: &etcdserverpb.ResponseHeader{Revision: 20}}, after: 20, wantRevision: 20},
		{name: "created", response: clientv3.WatchResponse{Created: true}, withheld: true},
		{name: "compacted", response: clientv3.WatchResponse{CompactRevision: 5, Canceled: true}, after: 3, wantErr: managedstore.ErrCompacted},
		{name: "canceled", response: clientv3.WatchResponse{Canceled: true}, after: 3, wantErr: managedstore.ErrUnavailable},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			batch, deliver := repository.batch(test.response, test.after)
			if deliver == test.withheld || !errors.Is(batch.Err, test.wantErr) || (test.wantErr == nil && batch.Err != nil) {
				t.Fatalf("batch() = %+v, delivered %v, want error %v, withheld %v", batch, deliver, test.wantErr, test.withheld)
			}

			if batch.Revision != test.wantRevision || len(batch.Events) != len(test.wantEvents) {
				t.Fatalf("batch() = %+v, want revision %d and %d events", batch, test.wantRevision, len(test.wantEvents))
			}

			for position, want := range test.wantEvents {
				assertEvent(t, batch.Events[position], want)
			}
		})
	}
}

// assertEvent compares one mapped event with what a test expects.
func assertEvent(t *testing.T, event managedstore.Event, want wantedEvent) {
	t.Helper()

	if event.Location != want.location || string(event.Value) != want.value || event.Revision != want.revision ||
		event.Deleted != want.deleted || (event.KeyError != "") != want.foreign {
		t.Fatalf("event = %+v, want %+v", event, want)
	}

	if !want.foreign && event.Key.Location() != want.location {
		t.Fatalf("event key = %+v, want the key of %q", event.Key, want.location)
	}
}

// TestRefusedTransactionsNameTheirReason verifies that a refused conditional write tells a missing record
// from a changed one.
func TestRefusedTransactionsNameTheirReason(t *testing.T) {
	found := &etcdserverpb.ResponseOp{Response: &etcdserverpb.ResponseOp_ResponseRange{
		ResponseRange: &etcdserverpb.RangeResponse{Kvs: []*mvccpb.KeyValue{pair("tenants/default/test/items/one", "", 3)}},
	}}
	empty := &etcdserverpb.ResponseOp{Response: &etcdserverpb.ResponseOp_ResponseRange{ResponseRange: &etcdserverpb.RangeResponse{}}}

	tests := []struct {
		name     string
		response *clientv3.TxnResponse
		want     error
	}{
		{name: "written", response: &clientv3.TxnResponse{Succeeded: true}},
		{name: "record changed", response: &clientv3.TxnResponse{Responses: []*etcdserverpb.ResponseOp{found}}, want: managedstore.ErrRevisionMismatch},
		{name: "record missing", response: &clientv3.TxnResponse{Responses: []*etcdserverpb.ResponseOp{empty}}, want: managedstore.ErrNotFound},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := refusal(test.response); !errors.Is(err, test.want) || (test.want == nil && err != nil) {
				t.Fatalf("refusal() = %v, want %v", err, test.want)
			}
		})
	}
}

// TestFailedRequestsAreMappedByTheirCause verifies how a failed request is reported: a caller that gave up or
// ran out of time gets its own reason back, a forgotten revision means reading again, and everything else is
// an unavailable store.
func TestFailedRequestsAreMappedByTheirCause(t *testing.T) {
	failure := errors.New("connection refused")

	if err := unavailable(t.Context(), failure); !errors.Is(err, managedstore.ErrUnavailable) || !errors.Is(err, failure) {
		t.Fatalf("unavailable() = %v, want ErrUnavailable with the cause", err)
	}

	if err := unavailable(t.Context(), context.DeadlineExceeded); !errors.Is(err, managedstore.ErrUnavailable) {
		t.Fatalf("unavailable() for a request that ran out of its own time = %v, want ErrUnavailable", err)
	}

	if err := unavailable(t.Context(), rpctypes.ErrCompacted); !errors.Is(err, managedstore.ErrCompacted) || errors.Is(err, managedstore.ErrUnavailable) {
		t.Fatalf("unavailable() for a forgotten revision = %v, want ErrCompacted", err)
	}

	reason := errors.New("request ended")
	gaveUp, cancel := context.WithCancelCause(t.Context())
	cancel(reason)

	if err := unavailable(gaveUp, context.Canceled); !errors.Is(err, reason) || errors.Is(err, managedstore.ErrUnavailable) {
		t.Fatalf("unavailable() for a caller that gave up = %v, want its reason", err)
	}

	late, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()

	if err := unavailable(late, context.DeadlineExceeded); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, managedstore.ErrUnavailable) {
		t.Fatalf("unavailable() for a caller whose deadline passed = %v, want its deadline", err)
	}
}

// TestOnlyAnAbsentClusterMakesOpenWorthATry verifies how a failed creation of the client is classified: a
// cluster that did not answer may answer later, a cluster that refused the user will refuse it again.
func TestOnlyAnAbsentClusterMakesOpenWorthATry(t *testing.T) {
	for name, test := range map[string]struct {
		err         error
		unavailable bool
	}{
		"no answer in time":    {err: context.DeadlineExceeded, unavailable: true},
		"no endpoint in reach": {err: errors.New("connection refused"), unavailable: true},
		"wrong password":       {err: rpctypes.ErrAuthFailed},
		"wrapped refusal":      {err: fmt.Errorf("authenticate: %w", rpctypes.ErrPermissionDenied)},
	} {
		t.Run(name, func(t *testing.T) {
			err := openFailure(test.err)
			if errors.Is(err, managedstore.ErrUnavailable) != test.unavailable || !errors.Is(err, test.err) {
				t.Fatalf("openFailure(%v) = %v, want unavailable %v and the cause kept", test.err, err, test.unavailable)
			}
		})
	}
}

// relayFixture runs a watch relay over responses the test sends.
type relayFixture struct {
	responses chan clientv3.WatchResponse
	batches   chan managedstore.Batch
	done      chan struct{}
	progress  atomic.Int64
}

// relayOptions describes the relay of a test and how the etcd client behind it behaves.
type relayOptions struct {
	progressInterval time.Duration
	stallTimeout     time.Duration

	// requestsBlock makes a request for progress block until its context ends, as it does while the etcd client
	// reconnects; otherwise it fails at once.
	requestsBlock bool

	// openBlocks makes the creation of the watch block until its context ends, as it does while the store does
	// not acknowledge the watch.
	openBlocks bool
}

// startRelay runs a relay until the test ends.
func startRelay(t *testing.T, options relayOptions) *relayFixture {
	t.Helper()

	fixture := &relayFixture{
		responses: make(chan clientv3.WatchResponse), batches: make(chan managedstore.Batch), done: make(chan struct{}),
	}
	relay := watchRelay{
		open: func(ctx context.Context) clientv3.WatchChan {
			if options.openBlocks {
				<-ctx.Done()
			}

			return fixture.responses
		},
		requestProgress: func(ctx context.Context) error {
			fixture.progress.Add(1)

			if options.requestsBlock {
				<-ctx.Done()
			}

			return errors.New("the request for progress failed")
		},
		batch: func(response clientv3.WatchResponse) (managedstore.Batch, bool) {
			return managedstore.Batch{Revision: response.Header.GetRevision()}, response.Header.GetRevision() != 0
		},
		progressInterval: options.progressInterval,
		stallTimeout:     options.stallTimeout,
	}

	ctx, cancel := context.WithCancel(t.Context())

	go func() {
		defer close(fixture.done)

		relay.run(ctx, fixture.batches)
	}()

	t.Cleanup(func() {
		cancel()
		<-fixture.done
	})

	return fixture
}

// TestASilentWatchEndsAsStalled verifies the watchdog of a watch: the etcd client hides a broken connection,
// so a watch that delivers nothing for the stall timeout ends with ErrStalled, after it asked for progress. A
// request for progress that blocks, as it does while the client reconnects, must not hold the watchdog, and
// neither must a watch that the store never acknowledges.
func TestASilentWatchEndsAsStalled(t *testing.T) {
	const stall = 200 * time.Millisecond

	for name, test := range map[string]struct {
		options      relayOptions
		wantRequests int64
	}{
		"requests fail":         {wantRequests: 2},
		"requests block":        {options: relayOptions{requestsBlock: true}, wantRequests: 1},
		"the watch never opens": {options: relayOptions{openBlocks: true}, wantRequests: 2},
	} {
		t.Run(name, func(t *testing.T) {
			test.options.progressInterval, test.options.stallTimeout = 10*time.Millisecond, stall

			began := time.Now()
			fixture := startRelay(t, test.options)

			select {
			case batch := <-fixture.batches:
				if !errors.Is(batch.Err, managedstore.ErrStalled) || time.Since(began) < stall {
					t.Fatalf("batch = %+v after %s, want ErrStalled after the stall timeout", batch, time.Since(began))
				}
			case <-time.After(10 * time.Second):
				t.Fatal("a silent watch did not end")
			}

			select {
			case <-fixture.done:
			case <-time.After(10 * time.Second):
				t.Fatal("the relay kept running after it reported the stall")
			}

			if requests := fixture.progress.Load(); requests < test.wantRequests || (test.options.requestsBlock && requests > 2) {
				t.Fatalf("requests for progress = %d, want at least %d and no pile of blocked ones", requests, test.wantRequests)
			}
		})
	}
}

// respond hands one response to the relay and fails when the relay does not take it.
func (f *relayFixture) respond(t *testing.T, revision int64) {
	t.Helper()

	select {
	case f.responses <- clientv3.WatchResponse{Header: &etcdserverpb.ResponseHeader{Revision: revision}}:
	case batch := <-f.batches:
		t.Fatalf("batch = %+v, want the relay to take the next response", batch)
	case <-time.After(10 * time.Second):
		t.Fatal("the relay did not take a response")
	}
}

// TestAnAnsweringWatchDoesNotStall verifies that every response, also one that is not delivered, keeps a watch
// alive, and that the stall timeout counts from the last of them. The responses span more than the stall
// timeout, and each gap is a tenth of it, so that a slow machine does not turn a gap into a stall.
func TestAnAnsweringWatchDoesNotStall(t *testing.T) {
	const stall = time.Second

	fixture := startRelay(t, relayOptions{progressInterval: time.Hour, stallTimeout: stall})

	for step := range 14 {
		time.Sleep(stall / 10)

		// Every second response is one the relay does not deliver.
		fixture.respond(t, int64(step%2))

		if step%2 == 0 {
			continue
		}

		select {
		case batch := <-fixture.batches:
			if batch.Err != nil {
				t.Fatalf("batch = %+v after %d responses, want no stall while the watch answers", batch, step+1)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the relay did not deliver a response")
		}
	}

	last := time.Now()

	select {
	case batch := <-fixture.batches:
		if !errors.Is(batch.Err, managedstore.ErrStalled) || time.Since(last) < stall*3/4 {
			t.Fatalf("batch = %+v after %s of silence, want ErrStalled after the stall timeout", batch, time.Since(last))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the watch did not stall after its responses ended")
	}
}

// TestAClosedWatchEndsTheRelay verifies that the relay ends, without a batch, when the client closes the watch.
func TestAClosedWatchEndsTheRelay(t *testing.T) {
	fixture := startRelay(t, relayOptions{progressInterval: time.Hour, stallTimeout: time.Hour})
	close(fixture.responses)

	select {
	case <-fixture.done:
	case batch := <-fixture.batches:
		t.Fatalf("batch = %+v, want none for a closed watch", batch)
	case <-time.After(10 * time.Second):
		t.Fatal("the relay kept running after the watch closed")
	}
}

// TestOnlyHistoryChangedReadsTheRecordOfTheRefusal pins how a refused write tells a history that moved from a
// record that moved: a create whose record is still absent, and a replace whose record is still at the revision
// it replaces, start over; any other record state ends the write.
func TestOnlyHistoryChangedReadsTheRecordOfTheRefusal(t *testing.T) {
	refused := func(kvs ...*mvccpb.KeyValue) *clientv3.TxnResponse {
		return &clientv3.TxnResponse{Responses: []*etcdserverpb.ResponseOp{{
			Response: &etcdserverpb.ResponseOp_ResponseRange{ResponseRange: &etcdserverpb.RangeResponse{Kvs: kvs}},
		}}}
	}

	tests := []struct {
		response *clientv3.TxnResponse
		name     string
		write    recordWrite
		want     bool
	}{
		{name: "create of a record still absent", write: recordWrite{fresh: true}, response: refused(), want: true},
		{name: "create of a record that appeared", write: recordWrite{fresh: true}, response: refused(&mvccpb.KeyValue{ModRevision: 7})},
		{name: "replace of a record at its revision", write: recordWrite{replaces: 7}, response: refused(&mvccpb.KeyValue{ModRevision: 7}), want: true},
		{name: "replace of a record that moved", write: recordWrite{replaces: 7}, response: refused(&mvccpb.KeyValue{ModRevision: 8})},
		{name: "replace of a record that went away", write: recordWrite{replaces: 7}, response: refused()},
		{name: "answer without a read", write: recordWrite{fresh: true}, response: &clientv3.TxnResponse{}},
	}

	for _, test := range tests {
		if got := test.write.onlyHistoryChanged(test.response); got != test.want {
			t.Errorf("%s: onlyHistoryChanged() = %v, want %v", test.name, got, test.want)
		}
	}
}
