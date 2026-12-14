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
	"os"
	"regexp"
	"testing"

	"github.com/croessner/nauthilus/v4/server/app/reloadfx"
	"go.uber.org/fx"
)

// hookCountingLifecycle records how many hooks a lifecycle registration appended.
type hookCountingLifecycle struct {
	hooks int
}

// Append counts one lifecycle hook.
func (l *hookCountingLifecycle) Append(fx.Hook) {
	l.hooks++
}

// TestRuntimeLifecycleHandsTheReloadManagerToTheStore keeps the configuration routes connected to the manager
// that also serves the reload signal. The store cannot take the manager at construction, because the manager
// depends on components built from the store.
func TestRuntimeLifecycleHandsTheReloadManagerToTheStore(t *testing.T) {
	manager := &reloadfx.Manager{}
	store := &contextStore{}
	lifecycle := &hookCountingLifecycle{}

	registerRuntimeLifecycle(lifecycle, runtimeLifecycleParams{Store: store, ConfigControl: manager})

	if store.configControl != manager {
		t.Fatal("the runtime store does not hold the reload manager")
	}

	if lifecycle.hooks != 1 {
		t.Fatalf("lifecycle hooks = %d, want the runtime hook", lifecycle.hooks)
	}
}

// TestBackchannelRoutesReceiveTheReloadManagerOfTheStore keeps the second half of that connection: the
// backchannel routes take their configuration control from the store. Without it the routes stay registered
// and answer every request as unavailable.
func TestBackchannelRoutesReceiveTheReloadManagerOfTheStore(t *testing.T) {
	contents, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read production composition root: %v", err)
	}

	binding := regexp.MustCompile(`ConfigControl:\s+runtime\.store\.configControl,`)
	if got := len(binding.FindAll(contents, -1)); got != 1 {
		t.Fatalf("backchannel dependencies bind the reload manager of the store %d times, want once", got)
	}
}
