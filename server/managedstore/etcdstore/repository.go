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

// Package etcdstore keeps managed resources in etcd. It is the only package that knows etcd; everything else
// reads and writes through managedstore.Repository.
package etcdstore

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/managedstore"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"
)

const (
	// historyAttempts bounds how often a write starts over when only the history of its record changed under it.
	historyAttempts = 3

	// DefaultProgressInterval is how often a watch asks the store for its current revision while nothing
	// changes. etcd reports progress on its own only every ten minutes, which is too coarse for the age that
	// an instance reports.
	DefaultProgressInterval = 15 * time.Second

	// stallIntervals is the number of progress intervals a watch may stay silent before it counts as stalled.
	// One lost answer to a request for progress must not end a healthy watch.
	stallIntervals = 3

	// listPageSize is the number of records one page of a full read asks for. A record is at most
	// managedstore.MaxValueBytes, so a page stays far below the size a client accepts.
	listPageSize = 200

	keepAliveTime    = 30 * time.Second
	keepAliveTimeout = 10 * time.Second

	// firstRevision is the revision of an empty etcd; a watch cannot start before it.
	firstRevision = 1
)

// Config is the connection to an etcd cluster. It is bootstrap configuration: the process needs it before it
// can read anything from the store.
type Config struct {
	// TLS is the transport configuration; nil connects without TLS.
	TLS *tls.Config

	// Root is the key prefix of the installation; empty selects managedstore.DefaultRoot.
	Root string

	// Username and Password authenticate against etcd when its authentication is enabled.
	Username string
	Password string

	// Endpoints are the client URLs of the cluster members.
	Endpoints []string

	// DialTimeout, RequestTimeout and ProgressInterval replace the defaults when they are positive.
	DialTimeout      time.Duration
	RequestTimeout   time.Duration
	ProgressInterval time.Duration
}

// Repository reads and writes managed resources in etcd.
type Repository struct {
	client *clientv3.Client

	// beforeCommit runs between the history read of a write and its transaction. Only tests set it, to change
	// the store in between.
	beforeCommit func()

	root             string
	requestTimeout   time.Duration
	progressInterval time.Duration
}

var _ managedstore.Repository = (*Repository)(nil)

// Open returns a repository over an etcd cluster. Without a user it does not wait for the cluster: the first
// operation reports whether it can be reached. With a user the etcd client authenticates while it is created,
// so Open then needs the cluster and answers an error that matches managedstore.ErrUnavailable when it is away;
// a caller that can wait tries again. Any other error, such as a refused user, is a setting that no retry will
// mend. Open takes no context: with a user it can last one dial timeout.
func Open(config Config) (*Repository, error) {
	if len(config.Endpoints) == 0 {
		return nil, errors.New("etcd needs at least one endpoint")
	}

	root, err := managedstore.NormalizeRoot(config.Root)
	if err != nil {
		return nil, err
	}

	client, err := clientv3.New(clientv3.Config{
		Endpoints:            config.Endpoints,
		TLS:                  config.TLS,
		Username:             config.Username,
		Password:             config.Password,
		DialTimeout:          positiveOr(config.DialTimeout, managedstore.DefaultDialTimeout),
		DialKeepAliveTime:    keepAliveTime,
		DialKeepAliveTimeout: keepAliveTimeout,
		Logger:               zap.NewNop(),
	})
	if err != nil {
		return nil, openFailure(err)
	}

	return &Repository{
		client:           client,
		root:             root,
		requestTimeout:   positiveOr(config.RequestTimeout, managedstore.DefaultRequestTimeout),
		progressInterval: positiveOr(config.ProgressInterval, DefaultProgressInterval),
	}, nil
}

// openFailure classifies a failed creation of the etcd client. A cluster that refuses the user or the request
// will refuse it again, so only a cluster that did not answer counts as unavailable.
func openFailure(err error) error {
	const action = "create the etcd client"

	for _, refused := range []error{
		rpctypes.ErrAuthFailed, rpctypes.ErrPermissionDenied, rpctypes.ErrUserEmpty, rpctypes.ErrInvalidAuthToken,
	} {
		if errors.Is(err, refused) {
			return fmt.Errorf("%s: %w", action, err)
		}
	}

	return fmt.Errorf("%w: %s: %w", managedstore.ErrUnavailable, action, err)
}

// Close releases the connections of the repository.
func (r *Repository) Close() error {
	return r.client.Close()
}

// Get returns the record under a key.
func (r *Repository) Get(ctx context.Context, key managedstore.Key) (managedstore.Record, error) {
	if err := key.Validate(); err != nil {
		return managedstore.Record{}, err
	}

	bounded, cancel := r.bounded(ctx)
	defer cancel()

	response, err := r.client.Get(bounded, r.storeKey(key))
	if err != nil {
		return managedstore.Record{}, unavailable(ctx, err)
	}

	if len(response.Kvs) == 0 {
		return managedstore.Record{}, managedstore.ErrNotFound
	}

	return r.record(response.Kvs[0].Key, response.Kvs[0].Value, response.Kvs[0].ModRevision), nil
}

// List returns every record below the tenants prefix. All pages are read at the revision of the first one,
// so the result is one consistent state and a watch can start right after it.
func (r *Repository) List(ctx context.Context) (managedstore.Listing, error) {
	var listing managedstore.Listing

	prefix := r.root + managedstore.TenantsSegment
	end := clientv3.GetPrefixRangeEnd(prefix)
	from := prefix

	for {
		response, err := r.listPage(ctx, from, end, listing.Revision)
		if err != nil {
			return managedstore.Listing{}, err
		}

		if listing.Revision == 0 {
			listing.Revision = response.Header.GetRevision()
		}

		for _, pair := range response.Kvs {
			listing.Records = append(listing.Records, r.record(pair.Key, pair.Value, pair.ModRevision))
		}

		if !response.More || len(response.Kvs) == 0 {
			return listing, nil
		}

		from = string(response.Kvs[len(response.Kvs)-1].Key) + "\x00"
	}
}

// listPage reads one page of a full read, pinned to a revision once the first page has named it.
func (r *Repository) listPage(ctx context.Context, from, end string, revision int64) (*clientv3.GetResponse, error) {
	bounded, cancel := r.bounded(ctx)
	defer cancel()

	options := []clientv3.OpOption{clientv3.WithRange(end), clientv3.WithLimit(listPageSize)}
	if revision != 0 {
		options = append(options, clientv3.WithRev(revision))
	}

	response, err := r.client.Get(bounded, from, options...)
	if err != nil {
		return nil, unavailable(ctx, err)
	}

	return response, nil
}

// Create stores a new record in a transaction that requires the key to be absent. The same transaction drops
// the history entries left under the key and adds the entry of the write.
func (r *Repository) Create(ctx context.Context, key managedstore.Key, value []byte, options ...managedstore.WriteOption) (managedstore.Record, error) {
	resolved := managedstore.ResolveWriteOptions(options)
	resolved.NewHistory = true

	if err := managedstore.CheckWrite(key, value, resolved, true); err != nil {
		return managedstore.Record{}, err
	}

	storeKey := r.storeKey(key)

	response, err := r.writeRecord(ctx, key, value, resolved, recordWrite{fresh: true}, clientv3.Compare(clientv3.CreateRevision(storeKey), "=", 0))
	if err != nil {
		return managedstore.Record{}, err
	}

	if !response.Succeeded {
		return managedstore.Record{}, managedstore.ErrExists
	}

	return managedstore.NewRecord(key.Location(), value, response.Header.GetRevision()), nil
}

// Replace stores a new value in a transaction that requires the record to exist, at the named revision when
// the caller names one. The same transaction adds the history entry of the write and drops the entries it
// replaces.
func (r *Repository) Replace(
	ctx context.Context, key managedstore.Key, value []byte, revision int64, options ...managedstore.WriteOption,
) (managedstore.Record, error) {
	resolved := managedstore.ResolveWriteOptions(options)

	if err := managedstore.CheckWrite(key, value, resolved, revision != managedstore.AnyRevision); err != nil {
		return managedstore.Record{}, err
	}

	response, err := r.writeRecord(ctx, key, value, resolved, recordWrite{replaces: revision}, existing(r.storeKey(key), revision))
	if err != nil {
		return managedstore.Record{}, err
	}

	if err = refusal(response); err != nil {
		return managedstore.Record{}, err
	}

	return managedstore.NewRecord(key.Location(), value, response.Header.GetRevision()), nil
}

// Delete removes a record and its history under the same conditions as Replace.
func (r *Repository) Delete(ctx context.Context, key managedstore.Key, revision int64) (int64, error) {
	if err := key.Validate(); err != nil {
		return 0, err
	}

	storeKey := r.storeKey(key)
	removal := []clientv3.Op{
		clientv3.OpDelete(storeKey), clientv3.OpDelete(r.root+managedstore.HistoryPrefix(key), clientv3.WithPrefix()),
	}

	response, err := r.commit(ctx, []clientv3.Cmp{existing(storeKey, revision)}, removal, storeKey)
	if err != nil {
		return 0, err
	}

	if err = refusal(response); err != nil {
		return 0, err
	}

	return response.Header.GetRevision(), nil
}

// History returns the history entries of a record, oldest first. The revision of an entry is that of the
// write that stored it, which is the revision of the version it describes.
func (r *Repository) History(ctx context.Context, key managedstore.Key) ([]managedstore.Version, error) {
	if err := key.Validate(); err != nil {
		return nil, err
	}

	response, err := r.historyRead(ctx, key)
	if err != nil {
		return nil, err
	}

	versions := make([]managedstore.Version, 0, len(response.Kvs))
	for _, pair := range response.Kvs {
		versions = append(versions, managedstore.Version{Value: pair.Value, Revision: pair.ModRevision})
	}

	return versions, nil
}

// historyRead reads the history entries of a record in the order of their locations, or their keys alone.
func (r *Repository) historyRead(ctx context.Context, key managedstore.Key, options ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	bounded, cancel := r.bounded(ctx)
	defer cancel()

	options = append(options, clientv3.WithPrefix(), clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend))

	response, err := r.client.Get(bounded, r.root+managedstore.HistoryPrefix(key), options...)
	if err != nil {
		return nil, unavailable(ctx, err)
	}

	return response, nil
}

// writeRecord puts a record under a condition, together with the changes of its history, in one transaction.
// The history is read before the transaction, so the transaction also requires that no entry changed since:
// otherwise a write could keep more entries than the bound, or a fresh history an entry of the record before.
// A write whose record condition held while only the history changed starts over a bounded number of times,
// and then fails as unavailable.
//
// The linked records of the write join the transaction with their conditions. When the record was as expected
// and a linked record was not, the write answers managedstore.ErrLinkedChanged: the caller read the linked
// records, so only the caller can decide anew.
func (r *Repository) writeRecord(
	ctx context.Context, key managedstore.Key, value []byte, options managedstore.WriteOptions, write recordWrite, condition clientv3.Cmp,
) (*clientv3.TxnResponse, error) {
	storeKey := r.storeKey(key)
	linkedConditions, linkedWrites, linkedKeys := r.linkedOps(options.Linked)

	for range historyAttempts {
		history, guard, err := r.historyOps(ctx, key, options, write)
		if err != nil {
			return nil, err
		}

		if r.beforeCommit != nil {
			r.beforeCommit()
		}

		conditions := slices.Concat([]clientv3.Cmp{condition}, linkedConditions, guard)
		writes := slices.Concat([]clientv3.Op{clientv3.OpPut(storeKey, string(value))}, linkedWrites, history)

		response, err := r.commit(ctx, conditions, writes, append([]string{storeKey}, linkedKeys...)...)
		if err != nil || response.Succeeded || !write.onlyHistoryChanged(response) {
			return response, err
		}

		if linkedChanged(response, options.Linked) {
			return nil, managedstore.ErrLinkedChanged
		}

		if len(guard) == 0 {
			return response, nil
		}
	}

	// The record is as the write expected; telling the caller it changed would be wrong.
	return nil, fmt.Errorf("%w: the history of the record kept changing", managedstore.ErrUnavailable)
}

// linkedOps returns the conditions and the operations of the linked records of a write, and their store keys.
func (r *Repository) linkedOps(linked []managedstore.Linked) ([]clientv3.Cmp, []clientv3.Op, []string) {
	conditions := make([]clientv3.Cmp, 0, len(linked))
	writes := make([]clientv3.Op, 0, len(linked))
	keys := make([]string, 0, len(linked))

	for _, other := range linked {
		storeKey := r.storeKey(other.Key)
		keys = append(keys, storeKey)

		if other.Revision == 0 {
			conditions = append(conditions, clientv3.Compare(clientv3.CreateRevision(storeKey), "=", 0))
		} else {
			conditions = append(conditions, clientv3.Compare(clientv3.ModRevision(storeKey), "=", other.Revision))
		}

		switch other.Action {
		case managedstore.LinkedPut:
			writes = append(writes, clientv3.OpPut(storeKey, string(other.Value)))
		case managedstore.LinkedRemove:
			writes = append(writes, clientv3.OpDelete(storeKey))
		case managedstore.LinkedHold:
		}
	}

	return conditions, writes, keys
}

// linkedChanged reports whether a failed transaction met a linked record at another revision than the write
// read. The transaction read the record key first and then every linked key in their order.
func linkedChanged(response *clientv3.TxnResponse, linked []managedstore.Linked) bool {
	for position, other := range linked {
		if position+1 >= len(response.Responses) {
			return false
		}

		ranged := response.Responses[position+1].GetResponseRange()
		if ranged == nil {
			continue
		}

		var revision int64
		if len(ranged.Kvs) > 0 {
			revision = ranged.Kvs[0].ModRevision
		}

		if !other.Matches(len(ranged.Kvs) > 0, revision) {
			return true
		}
	}

	return false
}

// recordWrite says what a write of a record expects: a create, which starts a fresh history, or a replace of
// a revision (managedstore.AnyRevision for none).
type recordWrite struct {
	replaces int64
	fresh    bool
}

// onlyHistoryChanged reports whether a transaction failed although its record was still as the write expected:
// absent for a create, present for a replace of any revision, and at the replaced revision otherwise. The
// transaction read the record key when it failed.
func (w recordWrite) onlyHistoryChanged(response *clientv3.TxnResponse) bool {
	for _, answer := range response.Responses {
		if ranged := answer.GetResponseRange(); ranged != nil {
			if len(ranged.Kvs) == 0 {
				return w.fresh
			}

			return !w.fresh && (w.replaces == managedstore.AnyRevision || ranged.Kvs[0].ModRevision == w.replaces)
		}
	}

	return false
}

// historyOps returns the operations a write adds to its transaction for the history of the record, the entry
// of the write and the removal of the entries it drops, and the condition that the history is still as read. A
// create starts a fresh history, which drops every stored entry, also when the write carries none. A write that
// neither carries an entry nor is a create reads nothing and adds nothing.
func (r *Repository) historyOps(
	ctx context.Context, key managedstore.Key, options managedstore.WriteOptions, write recordWrite,
) ([]clientv3.Op, []clientv3.Cmp, error) {
	if options.History == nil && !write.fresh {
		return nil, nil, nil
	}

	response, err := r.historyRead(ctx, key, clientv3.WithKeysOnly())
	if err != nil {
		return nil, nil, err
	}

	// Every entry of the range must be older than the read; an empty range passes.
	guard := clientv3.Compare(clientv3.ModRevision(r.root+managedstore.HistoryPrefix(key)), "<", response.Header.GetRevision()+1).
		WithPrefix()

	stored := make([]string, 0, len(response.Kvs))
	for _, pair := range response.Kvs {
		stored = append(stored, strings.TrimPrefix(string(pair.Key), r.root))
	}

	location, dropped := managedstore.HistoryChanges(key, options, write.replaces, stored)
	if location == "" {
		dropped = stored
	}

	ops := make([]clientv3.Op, 0, len(dropped)+1)
	for _, old := range dropped {
		ops = append(ops, clientv3.OpDelete(r.root+old))
	}

	if location != "" {
		ops = append(ops, clientv3.OpPut(r.root+location, string(options.History)))
	}

	return ops, []clientv3.Cmp{guard}, nil
}

// Watch follows the tenants prefix after a revision. It requires a leader, so that a member that lost its
// quorum ends the watch instead of going silent, and asks for progress while nothing changes.
//
// The etcd watch starts at the revision itself, not after it, and the changes of that revision are dropped
// here. etcd reports no progress to a watch whose start revision the store has not reached yet, so a watch
// that started one revision ahead would stay silent, and the instance would look stale, until the next write
// anywhere in the store.
//
// The etcd client reconnects a broken watch by itself and never reports the outage, and after a reconnect it
// resumes one revision ahead, which is silent again. A watch that stays silent for several progress intervals
// therefore ends with ErrStalled, and the full read that follows tells whether the store still answers. The
// client also blocks while it creates a watch until the store acknowledges it, so the relay creates the watch
// and the same watchdog covers that wait.
func (r *Repository) Watch(ctx context.Context, afterRevision int64) <-chan managedstore.Batch {
	batches := make(chan managedstore.Batch)
	watchContext, cancel := context.WithCancel(clientv3.WithRequireLeader(ctx))

	relay := watchRelay{
		open: func(ctx context.Context) clientv3.WatchChan {
			return r.client.Watch(ctx, r.root+managedstore.TenantsSegment,
				clientv3.WithPrefix(), clientv3.WithRev(max(afterRevision, firstRevision)), clientv3.WithProgressNotify())
		},
		requestProgress: r.client.RequestProgress,
		batch: func(response clientv3.WatchResponse) (managedstore.Batch, bool) {
			return r.batch(response, afterRevision)
		},
		progressInterval: r.progressInterval,
		stallTimeout:     stallIntervals * r.progressInterval,
	}

	go func() {
		defer close(batches)
		defer cancel()

		relay.run(watchContext, batches)
	}()

	return batches
}

// askForProgress asks the store for its revision without waiting for the request to be sent: while the client
// reconnects, the request blocks, and the relay must stay free to notice that the watch went silent. At most
// one request waits at a time. A failed request needs no handling: a watch that stays silent ends as stalled.
func (w watchRelay) askForProgress(ctx context.Context, asking chan struct{}) {
	select {
	case asking <- struct{}{}:
	default:
		return
	}

	go func() {
		defer func() { <-asking }()

		bounded, cancel := context.WithTimeout(ctx, w.stallTimeout)
		defer cancel()

		_ = w.requestProgress(bounded)
	}()
}

// watchRelay creates one etcd watch, turns its responses into batches, keeps the watch talking, and ends it
// when it went silent.
type watchRelay struct {
	// open creates the watch. It may block until the store acknowledges the watch or the context ends.
	open             func(context.Context) clientv3.WatchChan
	requestProgress  func(context.Context) error
	batch            func(clientv3.WatchResponse) (managedstore.Batch, bool)
	progressInterval time.Duration
	stallTimeout     time.Duration
}

// run relays until the context ends, the watch closes, or a batch carries an error. The watch is created
// beside the loop, so a store that does not acknowledge it counts as silent. The creation ends with the
// context, which the caller cancels when run returns.
func (w watchRelay) run(ctx context.Context, batches chan<- managedstore.Batch) {
	progress := time.NewTicker(w.progressInterval)
	defer progress.Stop()

	stall := time.NewTimer(w.stallTimeout)
	defer stall.Stop()

	asking := make(chan struct{}, 1)
	opened := make(chan clientv3.WatchChan, 1)

	go func() { opened <- w.open(ctx) }()

	var responses clientv3.WatchChan

	for {
		var (
			batch   managedstore.Batch
			deliver bool
		)

		select {
		case <-ctx.Done():
			return
		case <-progress.C:
			w.askForProgress(ctx, asking)

			continue
		case responses = <-opened:
			continue
		case <-stall.C:
			batch, deliver = managedstore.Batch{Err: fmt.Errorf("%w: nothing for %s", managedstore.ErrStalled, w.stallTimeout)}, true
		case response, open := <-responses:
			if !open {
				return
			}

			stall.Reset(w.stallTimeout)

			batch, deliver = w.batch(response)
		}

		if !deliver {
			continue
		}

		select {
		case <-ctx.Done():
			return
		case batches <- batch:
		}

		if batch.Err != nil {
			return
		}
	}
}

// batch maps one watch response. Changes up to the revision the caller has already seen are dropped. A
// response that then carries neither an error, nor events, nor progress is not delivered.
func (r *Repository) batch(response clientv3.WatchResponse, afterRevision int64) (managedstore.Batch, bool) {
	if err := response.Err(); err != nil {
		if response.CompactRevision != 0 {
			return managedstore.Batch{Err: fmt.Errorf("%w: %w", managedstore.ErrCompacted, err)}, true
		}

		return managedstore.Batch{Err: fmt.Errorf("%w: %w", managedstore.ErrUnavailable, err)}, true
	}

	if response.IsProgressNotify() {
		return managedstore.Batch{Revision: response.Header.GetRevision()}, true
	}

	batch := managedstore.Batch{Events: make([]managedstore.Event, 0, len(response.Events))}

	for _, event := range response.Events {
		if event.Kv.ModRevision <= afterRevision {
			continue
		}

		record := r.record(event.Kv.Key, event.Kv.Value, event.Kv.ModRevision)
		batch.Events = append(batch.Events, managedstore.Event{Record: record, Deleted: event.Type == clientv3.EventTypeDelete})
		batch.Revision = event.Kv.ModRevision
	}

	return batch, len(batch.Events) > 0
}

// commit runs a transaction with the conditions and the writes of one record. When a condition fails, the
// transaction reads the keys instead, the record key first, so that the caller can tell a missing record from a
// changed one, and a changed linked record from a changed record.
func (r *Repository) commit(ctx context.Context, conditions []clientv3.Cmp, writes []clientv3.Op, readBack ...string) (*clientv3.TxnResponse, error) {
	bounded, cancel := r.bounded(ctx)
	defer cancel()

	reads := make([]clientv3.Op, 0, len(readBack))
	for _, storeKey := range readBack {
		reads = append(reads, clientv3.OpGet(storeKey, clientv3.WithKeysOnly()))
	}

	response, err := r.client.Txn(bounded).If(conditions...).Then(writes...).Else(reads...).Commit()
	if err != nil {
		return nil, unavailable(ctx, err)
	}

	return response, nil
}

// bounded limits one request to the request timeout.
func (r *Repository) bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, r.requestTimeout)
}

// storeKey returns the etcd key of a record.
func (r *Repository) storeKey(key managedstore.Key) string {
	return r.root + key.Location()
}

// record maps an etcd key and value to the record the repository reports.
func (r *Repository) record(storeKey, value []byte, revision int64) managedstore.Record {
	return managedstore.NewRecord(strings.TrimPrefix(string(storeKey), r.root), value, revision)
}

// existing returns the condition of a write to an existing record: the named revision, or mere existence.
func existing(storeKey string, revision int64) clientv3.Cmp {
	if revision == managedstore.AnyRevision {
		return clientv3.Compare(clientv3.CreateRevision(storeKey), ">", 0)
	}

	return clientv3.Compare(clientv3.ModRevision(storeKey), "=", revision)
}

// refusal explains why a transaction on an existing record did not write: the record is missing, or it has
// another revision than the caller named. The record key is the first key the transaction read back.
func refusal(response *clientv3.TxnResponse) error {
	if response.Succeeded {
		return nil
	}

	if len(response.Responses) > 0 {
		if ranged := response.Responses[0].GetResponseRange(); ranged != nil && len(ranged.Kvs) > 0 {
			return managedstore.ErrRevisionMismatch
		}
	}

	return managedstore.ErrNotFound
}

// unavailable maps a failed request. A caller that gave up, or whose own deadline passed, gets its own reason
// back; a revision the store forgot means that the reader starts over; everything else means that the store
// could not answer.
func unavailable(caller context.Context, err error) error {
	if caller.Err() != nil {
		return context.Cause(caller)
	}

	if errors.Is(err, rpctypes.ErrCompacted) {
		return fmt.Errorf("%w: %w", managedstore.ErrCompacted, err)
	}

	return fmt.Errorf("%w: %w", managedstore.ErrUnavailable, err)
}

// positiveOr returns a duration when it is positive, and the fallback otherwise.
func positiveOr(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}

	return fallback
}
