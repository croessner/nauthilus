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

package managedstorefx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/managedstore/storetest"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.uber.org/fx"
)

const synchronizedMetric = "managed_store_synchronized"

// memoryStore is an in-memory store that records whether the service closed it.
type memoryStore struct {
	*managedstore.MemoryRepository

	closed atomic.Bool
}

// Close records that the service released the store.
func (s *memoryStore) Close() error {
	s.closed.Store(true)

	return nil
}

// serviceFixture is a service over an in-memory store with a registry of its own.
type serviceFixture struct {
	service  *Service
	store    *memoryStore
	registry *prometheus.Registry
	opened   atomic.Int32
}

// newServiceFixture builds a service whose store is the fixture's in-memory repository.
func newServiceFixture(t *testing.T, section *config.EtcdSection) *serviceFixture {
	t.Helper()

	fixture := &serviceFixture{
		store:    &memoryStore{MemoryRepository: managedstore.NewMemoryRepository()},
		registry: prometheus.NewRegistry(),
	}

	service, err := NewService(Options{
		Registerer: fixture.registry, Section: section, Kinds: []managedstore.Kind{storetest.ItemKind{}},
		Open: func(config.File, *config.EtcdSection) (Store, error) {
			fixture.opened.Add(1)

			return fixture.store, nil
		},
		Synchronizer: managedstore.SynchronizerOptions{RetryFloor: 10 * time.Millisecond, RetryCeiling: 20 * time.Millisecond},
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	fixture.service = service

	return fixture
}

// enabledSection returns an etcd section that turns managed resources on with the given start timeout.
func enabledSection(startTimeout time.Duration) *config.EtcdSection {
	return &config.EtcdSection{Endpoints: []string{"etcd-0:2379"}, StartTimeout: startTimeout}
}

// TestDisabledServiceStartsNothing verifies that an instance without etcd endpoints opens no store, exports no
// metrics and reports no state: managed resources are opt-in.
func TestDisabledServiceStartsNothing(t *testing.T) {
	fixture := newServiceFixture(t, &config.EtcdSection{})

	if err := fixture.service.Start(t.Context()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	if fixture.service.Enabled() || holdsAStore(fixture.service) {
		t.Fatal("a service without endpoints reports a running store")
	}

	if fixture.opened.Load() != 0 || testutil.CollectAndCount(fixture.registry) != 0 {
		t.Fatal("a service without endpoints opened a store or registered metrics")
	}

	if err := fixture.service.Stop(t.Context()); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}

	var absent *Service
	if absent.Enabled() || holdsAStore(absent) {
		t.Fatal("a nil service reports a running store")
	}
}

// holdsAStore reports whether a service gives out a state, an index or a repository.
func holdsAStore(service *Service) bool {
	_, running := service.Status()

	return running || service.Index() != nil || service.Repository() != nil
}

// TestStartReturnsWithACompleteIndex verifies the start gate from its good side: when Start returns, the index
// holds what the store held, the state and the metrics are there, and Stop releases all of it.
func TestStartReturnsWithACompleteIndex(t *testing.T) {
	fixture := newServiceFixture(t, enabledSection(5*time.Second))
	key := storetest.Key("first")

	if _, err := fixture.store.Create(t.Context(), key, storetest.Item("hello")); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	if err := fixture.service.Start(t.Context()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	status, _ := fixture.service.Status()
	if !holdsAStore(fixture.service) || !status.Synchronized || status.Records != 1 {
		t.Fatalf("Status() = %+v after Start", status)
	}

	if entry, found := fixture.service.Index().Lookup(key); !found || entry.Resource != `"hello"` {
		t.Fatalf("Lookup() = %+v, %v, want the stored note", entry, found)
	}

	if count := testutil.CollectAndCount(fixture.registry, synchronizedMetric); count != 1 {
		t.Fatalf("%s series = %d, want 1 while the service runs", synchronizedMetric, count)
	}

	assertStopReleasesEverything(t, fixture)
}

// assertStopReleasesEverything stops the service of a fixture and checks that nothing of it stays behind.
func assertStopReleasesEverything(t *testing.T, fixture *serviceFixture) {
	t.Helper()

	if err := fixture.service.Stop(t.Context()); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}

	if holdsAStore(fixture.service) || !fixture.store.closed.Load() || testutil.CollectAndCount(fixture.registry) != 0 {
		t.Fatal("Stop() left the state, the store or the metrics behind")
	}
}

// TestStartFailsWhenTheStoreStaysAway verifies the start gate from its bad side: without a complete read
// within the start timeout the start fails with the reason, and nothing stays behind.
func TestStartFailsWhenTheStoreStaysAway(t *testing.T) {
	// The timeout leaves room for the first failed read on a slow machine: the error names its reason.
	const timeout = 750 * time.Millisecond

	fixture := newServiceFixture(t, enabledSection(timeout))
	fixture.store.SetUnavailable(true)

	began := time.Now()

	err := fixture.service.Start(t.Context())
	if err == nil || !strings.Contains(err.Error(), "no complete read within 750ms") ||
		!strings.Contains(err.Error(), managedstore.ErrUnavailable.Error()) {
		t.Fatalf("Start() error = %v, want the timeout with the reason of the store", err)
	}

	if waited := time.Since(began); waited < timeout {
		t.Fatalf("Start() gave up after %s, before the start timeout", waited)
	}

	_, running := fixture.service.Status()
	if running || !fixture.store.closed.Load() || testutil.CollectAndCount(fixture.registry) != 0 {
		t.Fatal("a failed start left the state, the store or the metrics behind")
	}
}

// TestStartWaitsForAStoreThatComesUpLate verifies that a store that answers within the start timeout lets the
// instance start, which is what a cold start of etcd and Nauthilus together needs.
func TestStartWaitsForAStoreThatComesUpLate(t *testing.T) {
	fixture := newServiceFixture(t, enabledSection(10*time.Second))
	fixture.store.SetUnavailable(true)

	time.AfterFunc(100*time.Millisecond, func() { fixture.store.SetUnavailable(false) })

	if err := fixture.service.Start(t.Context()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	t.Cleanup(func() { _ = fixture.service.Stop(context.Background()) })

	if status, _ := fixture.service.Status(); !status.Synchronized || status.Failures == 0 {
		t.Fatalf("Status() = %+v, want a synchronized index after counted failures", status)
	}
}

// TestRunningServiceOutlivesTheStartContext verifies that the synchronization does not end with the context of
// the start hook, which the application cancels as soon as the start is over.
func TestRunningServiceOutlivesTheStartContext(t *testing.T) {
	fixture := newServiceFixture(t, enabledSection(5*time.Second))

	startContext, cancel := context.WithCancel(t.Context())

	if err := fixture.service.Start(startContext); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	t.Cleanup(func() { _ = fixture.service.Stop(context.Background()) })
	cancel()

	key := storetest.Key("later")
	if _, err := fixture.store.Create(t.Context(), key, storetest.Item("later")); err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, found := fixture.service.Index().Lookup(key); found {
			return
		}

		time.Sleep(5 * time.Millisecond)
	}

	t.Fatal("the index did not follow a change made after the start context ended")
}

// TestStartFailsAtOnceOnASettingNoRetryMends verifies that a connection that cannot be set up for a reason
// other than an absent store fails the start without waiting for the start timeout.
func TestStartFailsAtOnceOnASettingNoRetryMends(t *testing.T) {
	refused := errors.New("bad certificate")

	var attempts atomic.Int32

	service, err := NewService(Options{
		Registerer: prometheus.NewRegistry(), Section: enabledSection(time.Minute),
		Open: func(config.File, *config.EtcdSection) (Store, error) {
			attempts.Add(1)

			return nil, refused
		},
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	began := time.Now()

	if err = service.Start(t.Context()); !errors.Is(err, refused) || attempts.Load() != 1 || time.Since(began) > 10*time.Second {
		t.Fatalf("Start() error = %v after %d attempts and %s, want the reason of the opener at once", err, attempts.Load(), time.Since(began))
	}
}

// TestStartOpensAgainWhileTheStoreIsAway verifies that a store that cannot even be opened yet, as with a client
// that authenticates when it is created, is tried again within the start timeout, and that the start fails
// with the reason when the store stays away.
func TestStartOpensAgainWhileTheStoreIsAway(t *testing.T) {
	away := fmt.Errorf("%w: authentication timed out", managedstore.ErrUnavailable)

	fixture := newServiceFixture(t, enabledSection(10*time.Second))
	opened := fixture.service.options.Open

	fixture.service.options.Open = func(configured config.File, section *config.EtcdSection) (Store, error) {
		if fixture.opened.Load() < 3 {
			fixture.opened.Add(1)

			return nil, away
		}

		return opened(configured, section)
	}

	if err := fixture.service.Start(t.Context()); err != nil {
		t.Fatalf("Start() error = %v, want a start after the store came up", err)
	}

	t.Cleanup(func() { _ = fixture.service.Stop(context.Background()) })

	if status, running := fixture.service.Status(); !running || !status.Synchronized || fixture.opened.Load() != 4 {
		t.Fatalf("Status() = %+v after %d attempts to open, want a synchronized index after four", status, fixture.opened.Load())
	}

	never := newServiceFixture(t, enabledSection(150*time.Millisecond))
	never.service.options.Open = func(config.File, *config.EtcdSection) (Store, error) { return nil, away }

	err := never.service.Start(t.Context())
	if err == nil || !strings.Contains(err.Error(), "could not be opened within 150ms") || !errors.Is(err, managedstore.ErrUnavailable) {
		t.Fatalf("Start() error = %v, want the start timeout with the reason", err)
	}
}

// TestStartNamesACalledOffStartAsSuch verifies that a start that was called off is not reported as a store that
// took too long.
func TestStartNamesACalledOffStartAsSuch(t *testing.T) {
	fixture := newServiceFixture(t, enabledSection(time.Minute))
	fixture.store.SetUnavailable(true)

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)

	err := fixture.service.Start(ctx)
	if err == nil || !strings.Contains(err.Error(), "before the start was called off") || strings.Contains(err.Error(), "within") {
		t.Fatalf("Start() error = %v, want it to name the called-off start", err)
	}
}

// TestStartWarnsAboutAPasswordWithoutTLS verifies that an instance says so when it sends the etcd password over
// a connection without TLS, and stays quiet when the connection is encrypted or carries no password.
func TestStartWarnsAboutAPasswordWithoutTLS(t *testing.T) {
	const warning = "travels over a connection without TLS"

	for name, test := range map[string]struct {
		section config.EtcdSection
		want    bool
	}{
		"password without TLS": {section: config.EtcdSection{Endpoints: []string{"etcd-0:2379"}, Username: "nauthilus"}, want: true},
		"password over https":  {section: config.EtcdSection{Endpoints: []string{"https://etcd-0:2379"}, Username: "nauthilus"}},
		"password with TLS":    {section: config.EtcdSection{Endpoints: []string{"etcd-0:2379"}, Username: "nauthilus", TLS: config.TLS{Enabled: true}}},
		"no password":          {section: config.EtcdSection{Endpoints: []string{"etcd-0:2379"}}},
	} {
		t.Run(name, func(t *testing.T) {
			var logs strings.Builder

			service, err := NewService(Options{
				Logger: slog.New(slog.NewTextHandler(&logs, nil)), Registerer: prometheus.NewRegistry(), Section: &test.section,
				Open: func(config.File, *config.EtcdSection) (Store, error) {
					return &memoryStore{MemoryRepository: managedstore.NewMemoryRepository()}, nil
				},
			})
			if err != nil {
				t.Fatalf("NewService() error = %v", err)
			}

			if err = service.Start(t.Context()); err != nil {
				t.Fatalf("Start() error = %v", err)
			}

			t.Cleanup(func() { _ = service.Stop(context.Background()) })

			if got := strings.Contains(logs.String(), warning); got != test.want {
				t.Fatalf("warning logged = %v, want %v; log:\n%s", got, test.want, logs.String())
			}
		})
	}
}

// TestNewServiceRefusesContradictingKinds verifies that two kinds under one path fail the construction.
func TestNewServiceRefusesContradictingKinds(t *testing.T) {
	if _, err := NewService(Options{Kinds: []managedstore.Kind{storetest.ItemKind{}, storetest.ItemKind{}}}); err == nil {
		t.Fatal("NewService() accepted one kind path twice")
	}
}

// staticConfig serves one configuration as the current snapshot.
type staticConfig struct {
	file config.File
}

// Current returns the configuration as the first version.
func (c staticConfig) Current() configfx.Snapshot {
	return configfx.Snapshot{File: c.file, Version: 1}
}

// moduleFixture is an application that holds the module and one consumer of the service.
type moduleFixture struct {
	app             *fx.App
	service         *Service
	consumerStarted bool
}

// newModuleFixture builds the application around a configuration and extra options.
func newModuleFixture(t *testing.T, settings *config.FileSettings, options ...fx.Option) *moduleFixture {
	t.Helper()

	fixture := &moduleFixture{}

	options = append(options,
		fx.NopLogger,
		fx.Supply(fx.Annotate(staticConfig{file: settings}, fx.As(new(configfx.Provider)))),
		fx.Provide(func() *slog.Logger { return slog.New(slog.DiscardHandler) }),
		fx.Provide(fx.Annotate(func() managedstore.Kind { return storetest.ItemKind{} }, fx.ResultTags(`group:"`+KindsGroup+`"`))),
		Module(),
		fx.Invoke(func(lifecycle fx.Lifecycle, provided *Service) {
			fixture.service = provided

			lifecycle.Append(fx.Hook{OnStart: func(context.Context) error {
				fixture.consumerStarted = true

				return nil
			}})
		}),
	)

	fixture.app = fx.New(options...)
	if err := fixture.app.Err(); err != nil {
		t.Fatalf("fx.New() error = %v", err)
	}

	return fixture
}

// TestModuleStartsWithoutEtcdSettings verifies the module inside an application: kinds reach the service
// through the value group, and an instance without etcd settings starts and stops with the store off.
func TestModuleStartsWithoutEtcdSettings(t *testing.T) {
	fixture := newModuleFixture(t, &config.FileSettings{})

	if err := fixture.app.Start(t.Context()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	if fixture.service.Enabled() || len(fixture.service.options.Kinds) != 1 || !fixture.consumerStarted {
		t.Fatalf("service = %+v, consumer started = %v", fixture.service, fixture.consumerStarted)
	}

	if err := fixture.app.Stop(t.Context()); err != nil {
		t.Fatalf("Stop() error = %v", err)
	}
}

// TestModuleHoldsConsumersBehindTheStartGate verifies the order the start gate depends on: the hook of the
// service runs before the hook of a consumer, so a store that stays away fails the start before a consumer,
// such as the one that opens the listeners, has started.
func TestModuleHoldsConsumersBehindTheStartGate(t *testing.T) {
	store := &memoryStore{MemoryRepository: managedstore.NewMemoryRepository()}
	store.SetUnavailable(true)

	settings := &config.FileSettings{Storage: &config.StorageSection{Etcd: *enabledSection(100 * time.Millisecond)}}
	fixture := newModuleFixture(t, settings,
		fx.Supply(Opener(func(config.File, *config.EtcdSection) (Store, error) { return store, nil })))

	err := fixture.app.Start(t.Context())
	if err == nil || !strings.Contains(err.Error(), "no complete read within") {
		t.Fatalf("Start() error = %v, want the start gate to fail the start", err)
	}

	if fixture.consumerStarted || !store.closed.Load() {
		t.Fatalf("consumer started = %v, store closed = %v after a failed start gate", fixture.consumerStarted, store.closed.Load())
	}
}
