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

package mfa_backchannel

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/backend/accountcache"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/core"
)

// TestMFAMutationPurgesTheCachedIdentity is the reproducer for TOTP and recovery-code changes made through the
// backchannel: a successful change must purge the cached authentication of the identity, as the IdP and the
// authority do, and a failed change must leave it alone.
func TestMFAMutationPurgesTheCachedIdentity(t *testing.T) {
	cases := []struct {
		name       string
		operateErr error
		wantCached bool
	}{
		{name: "successful change"},
		{name: "failed change", operateErr: errors.New("backend unavailable"), wantCached: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.FileSettings{Server: &config.ServerSection{Redis: config.Redis{
				AccountLocalCache: config.AccountLocalCache{Enabled: true, TTL: time.Minute, Shards: 1},
			}}}
			accounts := accountcache.NewManager(cfg)
			auth := core.NewAuthStateFromContextWithDeps(nil, core.AuthDeps{
				Cfg: cfg, Logger: slog.Default(), AccountCache: accounts,
			}).(*core.AuthState)
			auth.Request.Username = "alice"

			accounts.Set(cfg, "alice", "imap", "", "alice-account")

			mutate := purgingMFAMutation(func(core.BackendManager, *core.AuthState, totpRequest) error {
				return tc.operateErr
			})

			if err := mutate(nil, auth, totpRequest{}); !errors.Is(err, tc.operateErr) {
				t.Fatalf("mutation error = %v, want %v", err, tc.operateErr)
			}

			if _, cached := accounts.Get("alice", "imap", ""); cached != tc.wantCached {
				t.Fatalf("account mapping cached = %v, want %v", cached, tc.wantCached)
			}
		})
	}
}
