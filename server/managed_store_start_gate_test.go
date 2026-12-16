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

package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// TestStartFailsWithoutTheManagedStoreAndOpensNoListener verifies the start gate in the application of the
// process: with etcd endpoints configured and no etcd answering, the start fails after the start timeout and
// the HTTP listener was never opened, so that no instance serves without its managed resources.
func TestStartFailsWithoutTheManagedStoreAndOpensNoListener(t *testing.T) {
	miniRedis, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer miniRedis.Close()

	listenAddress := reserveLoopbackAddress(t)
	etcdSection := fmt.Sprintf(`  etcd:
    endpoints: ["%s"]
    dial_timeout: 300ms
    request_timeout: 300ms
    start_timeout: 1500ms
`, reserveLoopbackAddress(t))

	prepared := prepareHookOnlyConfiguration(t, writeHookOnlyConfig(t, miniRedis.Addr(), listenAddress, etcdSection))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	app := newHookOnlyTestApp(ctx, cancel, prepared)

	startCtx, startCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer startCancel()

	began := time.Now()
	listenerSeen := watchForListener(startCtx, listenAddress)

	err = app.Start(startCtx)

	startCancel()

	if err == nil {
		_ = app.Stop(context.Background())

		t.Fatal("the application started without its managed resource store")
	}

	if !strings.Contains(err.Error(), "no complete read within 1.5s") {
		t.Fatalf("start error = %v, want the start gate of the managed resource store", err)
	}

	if waited := time.Since(began); waited < 1500*time.Millisecond {
		t.Fatalf("the start failed after %s, before the start timeout", waited)
	}

	if <-listenerSeen {
		t.Fatal("the HTTP listener was open while the start gate waited")
	}
}

// watchForListener dials an address until the context ends and reports whether a connection ever succeeded.
func watchForListener(ctx context.Context, address string) <-chan bool {
	seen := make(chan bool, 1)

	go func() {
		for ctx.Err() == nil {
			if conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
				_ = conn.Close()

				seen <- true

				return
			}

			time.Sleep(20 * time.Millisecond)
		}

		seen <- false
	}()

	return seen
}
