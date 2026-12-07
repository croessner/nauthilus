// Copyright (C) 2024 Christian Rößner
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

package loopsfx

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/croessner/nauthilus/v4/server/app/configfx"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/lualib/connmgr"
	"github.com/croessner/nauthilus/v4/server/stats"
)

// ConnMgrService manages the lifecycle of connection monitoring with configurable intervals and context handling.
type ConnMgrService struct {
	interval                time.Duration
	startGenericConnections func(context.Context)

	cfgProvider configfx.Provider
	logger      *slog.Logger

	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	running bool
}

// NewDefaultConnMgrService creates a ConnMgrService with default settings for connection monitoring and context handling.
func NewDefaultConnMgrService(cfgProvider configfx.Provider, logger *slog.Logger) *ConnMgrService {
	return NewConnMgrService(5*time.Second, stats.UpdateGenericConnections, cfgProvider, logger)
}

// NewConnMgrService initializes and returns a new instance of ConnMgrService with the given interval and start function.
func NewConnMgrService(interval time.Duration, startGenericConnections func(context.Context), cfgProvider configfx.Provider, logger *slog.Logger) *ConnMgrService {
	return &ConnMgrService{
		interval:                interval,
		startGenericConnections: startGenericConnections,
		cfgProvider:             cfgProvider,
		logger:                  logger,
	}
}

// Start initializes and starts the connection monitoring process with the provided parent context.
func (s *ConnMgrService) Start(parent context.Context) error {
	snap := s.cfgProvider.Current()
	if snap.File == nil {
		return nil
	}

	if !snap.File.GetServer().GetInsights().IsMonitorConnectionsEnabled() {
		level.Info(s.logger).Log(definitions.LogKeyMsg, "Connection monitoring is disabled")

		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return nil
	}

	s.ctx, s.cancel = context.WithCancel(parent)
	s.running = true

	level.Info(s.logger).Log(definitions.LogKeyMsg, "Starting connection monitoring")

	manager := connmgr.GetConnectionManager()
	for _, listener := range snap.File.GetServer().GetHTTPListeners() {
		manager.Register(s.ctx, snap.File, listener.Address(), "local", httpListenerConnectionDescription(listener))
	}

	s.wg.Go(func() {
		manager.StartTickerWithContext(s.ctx, s.interval)
	})

	if s.startGenericConnections != nil {
		s.wg.Go(func() {
			s.startGenericConnections(s.ctx)
		})
	}

	manager.StartMonitoring(s.ctx, snap.File)

	return nil
}

// Stop terminates the connection monitoring service.
//
// It attempts to stop within the provided context deadline.
func (s *ConnMgrService) Stop(stopCtx context.Context) error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()

		return nil
	}

	cancel := s.cancel
	s.running = false
	s.cancel = nil
	s.ctx = nil

	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	done := make(chan struct{})

	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-stopCtx.Done():
		return stopCtx.Err()
	}
}

// httpListenerConnectionDescription keeps the legacy "HTTP server" label for the implicit listener so existing
// connection metrics stay stable, and names explicit listeners.
func httpListenerConnectionDescription(listener *config.HTTPListener) string {
	if listener.Name() == config.DefaultHTTPListenerName {
		return "HTTP server"
	}

	return "HTTP server " + listener.Name()
}
