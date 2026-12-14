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

//go:build managed_store_etcd

package etcdstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/managedstore/storetest"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// endpointsVariable names the etcd these tests use. scripts/check-managed-store-etcd.sh sets it to a private
// etcd that it starts and removes.
const endpointsVariable = "NAUTHILUS_TEST_ETCD_ENDPOINTS"

// openTestRepository returns a repository below a root of its own in the test etcd.
func openTestRepository(t *testing.T, progress time.Duration) *Repository {
	t.Helper()

	endpoints := os.Getenv(endpointsVariable)
	if endpoints == "" {
		t.Fatalf("%s is not set; run scripts/check-managed-store-etcd.sh", endpointsVariable)
	}

	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatalf("random root: %v", err)
	}

	repository, err := Open(Config{
		Endpoints:        strings.Split(endpoints, ","),
		Root:             "/nauthilus-test/" + hex.EncodeToString(suffix),
		ProgressInterval: progress,
	})
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	t.Cleanup(func() { _ = repository.Close() })

	return repository
}

// TestRepositoryKeepsTheContract runs the repository contract against etcd.
func TestRepositoryKeepsTheContract(t *testing.T) {
	storetest.RunContract(t, func(t *testing.T) storetest.Store {
		repository := openTestRepository(t, 0)

		return storetest.Store{
			Repository: repository,
			PutOutOfBand: func(t *testing.T, location string, value []byte) {
				t.Helper()

				if _, err := repository.client.Put(t.Context(), repository.root+location, string(value)); err != nil {
					t.Fatalf("out-of-band put error = %v", err)
				}
			},
			Compact: func(t *testing.T) {
				t.Helper()

				compact(t, repository)
			},
		}
	})
}

// compact makes etcd forget its history up to the current revision.
func compact(t *testing.T, repository *Repository) {
	t.Helper()

	response, err := repository.client.Get(t.Context(), repository.root, clientv3.WithCountOnly())
	if err != nil {
		t.Fatalf("read the current revision: %v", err)
	}

	if _, err = repository.client.Compact(t.Context(), response.Header.GetRevision(), clientv3.WithCompactPhysical()); err != nil {
		t.Fatalf("compact: %v", err)
	}
}

// TestListReadsAllPagesAtOneRevision verifies that a full read over several pages returns every record once,
// none of them newer than the revision the read names.
func TestListReadsAllPagesAtOneRevision(t *testing.T) {
	repository := openTestRepository(t, 0)
	ctx := t.Context()

	const records = 2*listPageSize + 7

	for number := range records {
		if _, err := repository.Create(ctx, storetest.Key(fmt.Sprintf("item-%04d", number)), []byte("x")); err != nil {
			t.Fatalf("Create() error = %v", err)
		}
	}

	listing, err := repository.List(ctx)
	if err != nil || len(listing.Records) != records {
		t.Fatalf("List() = %d records, %v, want %d", len(listing.Records), err, records)
	}

	for _, record := range listing.Records {
		if record.Revision > listing.Revision || record.KeyError != "" {
			t.Fatalf("record %+v is newer than the list revision %d or has no key", record, listing.Revision)
		}
	}
}

// TestRootsAreIsolated verifies that a repository sees nothing below another root, also when one root begins
// like the other.
func TestRootsAreIsolated(t *testing.T) {
	first := openTestRepository(t, 0)

	second, err := Open(Config{Endpoints: first.client.Endpoints(), Root: strings.TrimSuffix(first.root, "/") + "x"})
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	t.Cleanup(func() { _ = second.Close() })

	if _, err = first.Create(t.Context(), storetest.Key("one"), []byte("x")); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	listing, err := second.List(t.Context())
	if err != nil || len(listing.Records) != 0 {
		t.Fatalf("List() below the other root = %+v, %v, want nothing", listing, err)
	}
}

// TestWatchReportsProgress verifies that an idle watch reports the revision of the store at the configured
// interval, which keeps the age of an instance low while nothing changes.
func TestWatchReportsProgress(t *testing.T) {
	repository := openTestRepository(t, 200*time.Millisecond)

	listing, err := repository.List(t.Context())
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	for batch := range repository.Watch(ctx, listing.Revision) {
		if batch.Err != nil {
			t.Fatalf("watch ended: %v", batch.Err)
		}

		if len(batch.Events) == 0 && batch.Revision >= listing.Revision {
			return
		}
	}

	t.Fatal("the watch reported no progress")
}

// TestSynchronizerFollowsEtcd verifies the read path as a whole: a synchronizer over etcd builds its index and
// reaches the revision a write returned.
func TestSynchronizerFollowsEtcd(t *testing.T) {
	repository := openTestRepository(t, 0)

	kinds, err := managedstore.NewKinds(storetest.ItemKind{})
	if err != nil {
		t.Fatalf("NewKinds() error = %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	synchronizer := managedstore.NewSynchronizer(repository, kinds, managedstore.SynchronizerOptions{})

	go synchronizer.Run(ctx)

	if err = synchronizer.WaitSynchronized(ctx); err != nil {
		t.Fatalf("WaitSynchronized() error = %v", err)
	}

	created, err := repository.Create(ctx, storetest.Key("one"), storetest.Item("x"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	for synchronizer.Status().AppliedRevision < created.Revision {
		if ctx.Err() != nil {
			t.Fatalf("the synchronizer did not reach revision %d: %+v", created.Revision, synchronizer.Status())
		}

		time.Sleep(10 * time.Millisecond)
	}

	if entry, found := synchronizer.Index().Lookup(storetest.Key("one")); !found || entry.Revision != created.Revision {
		t.Fatalf("Lookup() = %+v, %v, want the created record", entry, found)
	}
}

// tcpProxy forwards a local port to the test etcd, so that a test can cut the connections of a repository
// without touching the etcd that the other tests use.
type tcpProxy struct {
	listener net.Listener
	target   string
	address  string
	conns    map[net.Conn]struct{}
	mu       sync.Mutex
}

// newTCPProxy starts a proxy to the first endpoint of the test etcd.
func newTCPProxy(t *testing.T) *tcpProxy {
	t.Helper()

	proxy := &tcpProxy{target: strings.Split(os.Getenv(endpointsVariable), ",")[0], conns: map[net.Conn]struct{}{}}
	proxy.listen(t, "127.0.0.1:0")
	t.Cleanup(proxy.stop)

	return proxy
}

// listen accepts connections on an address and forwards each of them.
func (p *tcpProxy) listen(t *testing.T, address string) {
	t.Helper()

	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}

	p.mu.Lock()
	p.listener, p.address = listener, listener.Addr().String()
	p.mu.Unlock()

	go func() {
		for {
			client, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			go p.forward(client)
		}
	}()
}

// forward copies between one client connection and the etcd until either side ends.
func (p *tcpProxy) forward(client net.Conn) {
	server, err := net.Dial("tcp", p.target)
	if err != nil {
		_ = client.Close()

		return
	}

	p.mu.Lock()
	p.conns[client], p.conns[server] = struct{}{}, struct{}{}
	p.mu.Unlock()

	go func() { _, _ = io.Copy(server, client); _ = server.Close() }()

	_, _ = io.Copy(client, server)
	_ = client.Close()
}

// drop closes the connections that pass through the proxy; new ones are accepted.
func (p *tcpProxy) drop() {
	p.mu.Lock()
	defer p.mu.Unlock()

	for conn := range p.conns {
		_ = conn.Close()
	}

	p.conns = map[net.Conn]struct{}{}
}

// stop closes the proxy and its connections, so that the etcd behind it is away.
func (p *tcpProxy) stop() {
	p.mu.Lock()
	_ = p.listener.Close()
	p.mu.Unlock()

	p.drop()
}

// followedStore is a synchronizer over a repository that reaches the test etcd through a proxy.
type followedStore struct {
	ctx          context.Context
	proxy        *tcpProxy
	direct       *Repository
	synchronizer *managedstore.Synchronizer
}

// followThroughProxy starts a synchronizer with short intervals behind a proxy and waits for its first read.
func followThroughProxy(t *testing.T) *followedStore {
	t.Helper()

	followed := &followedStore{proxy: newTCPProxy(t), direct: openTestRepository(t, 0)}

	repository, err := Open(Config{
		Endpoints: []string{followed.proxy.address}, Root: followed.direct.root, DialTimeout: time.Second,
		RequestTimeout: time.Second, ProgressInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}

	t.Cleanup(func() { _ = repository.Close() })

	kinds, err := managedstore.NewKinds(storetest.ItemKind{})
	if err != nil {
		t.Fatalf("NewKinds() error = %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)

	followed.ctx = ctx
	followed.synchronizer = managedstore.NewSynchronizer(repository, kinds, managedstore.SynchronizerOptions{
		RetryFloor: 50 * time.Millisecond, RetryCeiling: 200 * time.Millisecond,
	})

	go followed.synchronizer.Run(ctx)

	if err = followed.synchronizer.WaitSynchronized(ctx); err != nil {
		t.Fatalf("WaitSynchronized() error = %v", err)
	}

	return followed
}

// until waits until the status of the synchronizer meets a condition.
func (f *followedStore) until(t *testing.T, what string, condition func(managedstore.Status) bool) {
	t.Helper()

	for !condition(f.synchronizer.Status()) {
		if f.ctx.Err() != nil {
			t.Fatalf("timed out waiting until %s: %+v", what, f.synchronizer.Status())
		}

		time.Sleep(20 * time.Millisecond)
	}
}

// TestAnOutageIsSeenAndSurvived verifies against etcd what the client hides: after its connection broke in an
// idle store the instance keeps hearing from the store, an etcd that is away is reported within seconds
// instead of at the next periodic read, and the instance follows the store again when it is back.
func TestAnOutageIsSeenAndSurvived(t *testing.T) {
	followed := followThroughProxy(t)

	// A broken connection in an idle store: the client reconnects one revision ahead and hears nothing.
	followed.proxy.drop()

	dropped := time.Now()

	followed.until(t, "the store is heard again well after the connection broke", func(status managedstore.Status) bool {
		return status.Connected && status.LastContact.After(dropped.Add(3*time.Second))
	})

	// The store goes away.
	address := followed.proxy.address
	followed.proxy.stop()

	followed.until(t, "the outage is reported", func(status managedstore.Status) bool {
		return !status.Connected && status.Failures > 0 && status.LastError != ""
	})

	if status := followed.synchronizer.Status(); !status.Synchronized {
		t.Fatalf("Status() = %+v, want the instance to keep its index during the outage", status)
	}

	created, err := followed.direct.Create(followed.ctx, storetest.Key("during-the-outage"), storetest.Item("x"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	// The store is back.
	followed.proxy.listen(t, address)

	followed.until(t, "the instance follows the store again", func(status managedstore.Status) bool {
		return status.Connected && status.AppliedRevision >= created.Revision
	})

	entry, found := followed.synchronizer.Index().Lookup(storetest.Key("during-the-outage"))
	if !found || entry.Revision != created.Revision {
		t.Fatalf("Lookup() = %+v, %v, want the record written during the outage", entry, found)
	}
}
