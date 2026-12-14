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

// Package managedstorefx owns an instance's connection to the managed resource store: it opens the store at
// start, holds the start until the first complete read, keeps the index current while the process runs, and
// exports its state.
package managedstorefx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/managedstore/etcdstore"
	"github.com/prometheus/client_golang/prometheus"
)

// Store is a repository that the service opened and has to close.
type Store interface {
	managedstore.Repository

	Close() error
}

// Opener opens the store that an etcd section describes. TLS material comes from the given configuration.
type Opener func(configured config.File, section *config.EtcdSection) (Store, error)

// Options carries what a Service is built from.
type Options struct {
	// Logger receives the reports of the service and its synchronizer.
	Logger *slog.Logger

	// Registerer receives the metrics while the service runs; nil selects the default registry.
	Registerer prometheus.Registerer

	// Open opens the store; nil selects OpenEtcd.
	Open Opener

	// Config is the boot configuration, and Section its etcd section.
	Config  config.File
	Section *config.EtcdSection

	// Kinds are the resource kinds this instance understands.
	Kinds []managedstore.Kind

	// Synchronizer tunes the synchronizer; the zero value selects its defaults.
	Synchronizer managedstore.SynchronizerOptions
}

// running is what a started service holds until it stops.
type running struct {
	store        Store
	synchronizer *managedstore.Synchronizer
	collector    prometheus.Collector
	cancel       context.CancelFunc
	done         chan struct{}
}

// Service is the instance's copy of the managed resource store. Without configured endpoints it is off: it
// starts nothing and reports no state.
type Service struct {
	options Options
	kinds   *managedstore.Kinds
	state   atomic.Pointer[running]
}

// NewService returns a service that is not started yet. It refuses kinds that contradict each other.
func NewService(options Options) (*Service, error) {
	if options.Logger == nil {
		options.Logger = slog.New(slog.DiscardHandler)
	}

	if options.Registerer == nil {
		options.Registerer = prometheus.DefaultRegisterer
	}

	if options.Open == nil {
		options.Open = OpenEtcd
	}

	if options.Section == nil {
		options.Section = &config.EtcdSection{}
	}

	if options.Synchronizer.Logger == nil {
		options.Synchronizer.Logger = options.Logger
	}

	kinds, err := managedstore.NewKinds(options.Kinds...)
	if err != nil {
		return nil, fmt.Errorf("managed resource kinds: %w", err)
	}

	return &Service{options: options, kinds: kinds}, nil
}

// OpenEtcd opens the etcd cluster of a section.
func OpenEtcd(configured config.File, section *config.EtcdSection) (Store, error) {
	tlsConfig, err := config.BuildClientTLSConfig(configured, section.GetTLS())
	if err != nil {
		return nil, fmt.Errorf("etcd TLS settings: %w", err)
	}

	// The etcd client authenticates again whenever its token expires, so it keeps the password for its lifetime.
	var password string

	section.GetPassword().WithString(func(value string) { password = strings.Clone(value) })

	return etcdstore.Open(etcdstore.Config{
		TLS:            tlsConfig,
		Root:           section.GetRoot(),
		Username:       section.GetUsername(),
		Password:       password,
		Endpoints:      section.GetEndpoints(),
		DialTimeout:    section.GetDialTimeout(),
		RequestTimeout: section.GetRequestTimeout(),
	})
}

// Enabled reports whether managed resources are on for this instance.
func (s *Service) Enabled() bool {
	return s != nil && s.options.Section.IsEnabled()
}

// Start opens the store and returns once the index holds one complete read of it. It is the start gate: the
// caller opens no listener before it returns, and a store that does not answer within the start timeout fails
// the start, so that an instance never serves without the resources it is configured to have.
func (s *Service) Start(ctx context.Context) error {
	if !s.Enabled() {
		return nil
	}

	section := s.options.Section
	timeout := section.GetStartTimeout()

	s.options.Logger.Info("Waiting for the first complete read of the managed resource store",
		slog.Int("endpoints", len(section.GetEndpoints())), slog.Duration("start_timeout", timeout))

	if section.GetUsername() != "" && !section.UsesTLS() {
		s.options.Logger.Warn("The etcd password of the managed resource store travels over a connection without TLS")
	}

	waitContext, cancelWait := context.WithTimeout(ctx, timeout)
	defer cancelWait()

	store, err := s.openStore(waitContext)
	if err != nil {
		return err
	}

	synchronizer := managedstore.NewSynchronizer(store, s.kinds, s.options.Synchronizer)
	collector := managedstore.NewCollector(synchronizer.Status)

	runContext, cancel := context.WithCancel(context.WithoutCancel(ctx))
	started := &running{store: store, synchronizer: synchronizer, collector: collector, cancel: cancel, done: make(chan struct{})}

	go func() {
		defer close(started.done)

		synchronizer.Run(runContext)
	}()

	if err = awaitFirstRead(waitContext, synchronizer, timeout); err == nil {
		err = s.options.Registerer.Register(collector)
	}

	if err != nil {
		return errors.Join(err, started.release())
	}

	s.state.Store(started)

	status := synchronizer.Status()
	s.options.Logger.Info("Managed resource store synchronized",
		slog.Int64("revision", status.AppliedRevision), slog.Int("records", status.Records),
		slog.Int("skipped_records", status.SkippedRecords))

	return nil
}

// openStore opens the store, and tries again with a growing pause while the store is away: a client that
// authenticates needs the cluster already when it is created. Any other failure is a setting that no retry
// mends and fails at once. One attempt takes no context and can last one dial timeout, so the wait can exceed
// the start timeout by that much.
func (s *Service) openStore(ctx context.Context) (Store, error) {
	pause, ceiling := s.options.Synchronizer.RetryPauses()
	reported := ""

	for {
		store, err := s.options.Open(s.options.Config, s.options.Section)
		if err == nil {
			return store, nil
		}

		if !errors.Is(err, managedstore.ErrUnavailable) {
			return nil, fmt.Errorf("open the managed resource store: %w", err)
		}

		if reason := err.Error(); reason != reported {
			s.options.Logger.Warn("The managed resource store cannot be opened yet; trying again", slog.String("error", reason))

			reported = reason
		}

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("the managed resource store could not be opened %s: %w",
				waitEnded(ctx, s.options.Section.GetStartTimeout()), err)
		case <-time.After(pause):
		}

		pause = min(2*pause, ceiling)
	}
}

// waitEnded says why the wait for the store ended: its time was up, or the start itself was called off.
func waitEnded(ctx context.Context, timeout time.Duration) string {
	if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
		return fmt.Sprintf("within %s", timeout)
	}

	return "before the start was called off"
}

// awaitFirstRead waits for the first complete read until the context ends and names the last failure of the
// store when none arrives.
func awaitFirstRead(ctx context.Context, synchronizer *managedstore.Synchronizer, timeout time.Duration) error {
	if err := synchronizer.WaitSynchronized(ctx); err != nil {
		reason := synchronizer.Status().LastError
		if reason == "" {
			reason = err.Error()
		}

		return fmt.Errorf("the managed resource store gave no complete read %s: %s", waitEnded(ctx, timeout), reason)
	}

	return nil
}

// Stop ends the synchronization and closes the store. The index of a stopped service is gone.
func (s *Service) Stop(context.Context) error {
	started := s.state.Swap(nil)
	if started == nil {
		return nil
	}

	s.options.Registerer.Unregister(started.collector)

	return started.release()
}

// release ends the synchronizer, waits for it, and closes the store.
func (r *running) release() error {
	r.cancel()
	<-r.done

	return r.store.Close()
}

// Status returns the state of the instance's copy of the store; false when managed resources are off or the
// service is not running.
func (s *Service) Status() (managedstore.Status, bool) {
	started := s.started()
	if started == nil {
		return managedstore.Status{}, false
	}

	return started.synchronizer.Status(), true
}

// Index returns the instance's copy of the store; nil when managed resources are off or the service is not
// running.
func (s *Service) Index() *managedstore.Index {
	started := s.started()
	if started == nil {
		return nil
	}

	return started.synchronizer.Index()
}

// Repository returns the store for writes; nil when managed resources are off or the service is not running.
func (s *Service) Repository() managedstore.Repository {
	started := s.started()
	if started == nil {
		return nil
	}

	return started.store
}

// started returns the running state of a service, which a nil service does not have.
func (s *Service) started() *running {
	if s == nil {
		return nil
	}

	return s.state.Load()
}
