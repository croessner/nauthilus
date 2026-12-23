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

package lualib

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	lua "github.com/croessner/gopher-lua-jit"
	"github.com/croessner/nauthilus/v4/pluginapi/v1/password"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/util"
)

func TestPasswordManagerGeneratePasswordHashReturnsFullSHA256(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	cfg := &config.FileSettings{Server: &config.ServerSection{}}
	util.SetDefaultEnvironment(config.NewTestEnvironmentConfig())
	L.Push(lua.LString("contract-password"))

	manager := NewPasswordManager(context.TODO(), cfg, nil)
	manager.generatePasswordHash(L)
	got := L.ToString(-2)

	if len(got) != 64 {
		t.Fatalf("generate_password_hash returned %q, want 64 lowercase hex characters", got)
	}

	if _, err := hex.DecodeString(got); err != nil {
		t.Fatalf("generate_password_hash returned malformed digest %q: %v", got, err)
	}
}

func TestPasswordManagerGeneratePasswordHashUsesCapturedConfig(t *testing.T) {
	const plainPassword = "captured-config-password"

	processConfig := passwordManagerTestConfig("process-owned-nonce")
	capturedConfig := passwordManagerTestConfig("captured-generation-nonce")

	L := lua.NewState()
	defer L.Close()

	L.Push(lua.LString(plainPassword))

	manager := NewPasswordManager(t.Context(), capturedConfig, nil)
	manager.generatePasswordHash(L)
	got := L.ToString(-2)

	wantBytes, ok := util.PreparePasswordBytesWithConfig([]byte(plainPassword), capturedConfig)
	if !ok {
		t.Fatal("captured password config was unavailable")
	}
	defer clear(wantBytes)

	want := util.GetHashBytes(wantBytes)
	if got != want {
		t.Fatalf("generatePasswordHash() = %q, want captured-config digest %q", got, want)
	}

	processBytes, ok := util.PreparePasswordBytesWithConfig([]byte(plainPassword), processConfig)
	if !ok {
		t.Fatal("process password config was unavailable")
	}
	defer clear(processBytes)

	if got == util.GetHashBytes(processBytes) {
		t.Fatal("generatePasswordHash() used the process-wide password nonce")
	}
}

// passwordManagerTestConfig constructs one exact password-nonce authority for Lua tests.
func passwordManagerTestConfig(nonce string) config.File {
	return &config.FileSettings{Server: &config.ServerSection{
		Redis: config.Redis{PasswordNonce: secret.New(nonce)},
	}}
}

func TestBundledGeneralPasswordHashConsumersUseCanonicalLuaAPI(t *testing.T) {
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to locate Lua consumer fixtures")
	}

	consumers := map[string]string{
		"telegram": "password_hash = nauthilus_password.generate_password_hash(request.password)",
		"metrics":  "pcall(nauthilus_password.generate_password_hash, request.password)",
	}

	for name, call := range consumers {
		path := filepath.Join(filepath.Dir(currentFile), "..", "lua-plugins.d", map[string]string{
			"telegram": filepath.Join("actions", "telegram.lua"),
			"metrics":  filepath.Join("environment", "account_longwindow_metrics.lua"),
		}[name])

		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s Lua consumer: %v", name, err)
		}

		if !strings.Contains(string(source), call) {
			t.Fatalf("%s does not consume the canonical Lua password-hash API", name)
		}
	}
}

func TestValidatePassword(t *testing.T) {
	// Define the test cases
	tests := []struct {
		name     string
		password string
		table    *lua.LTable
		want     bool
	}{
		{
			name:     "WeakPassword",
			password: "weak",
			table:    passwordPolicyTable(),
			want:     false,
		},
		{
			name:     "StrongPassword",
			password: "Strong1@",
			table:    passwordPolicyTable(),
			want:     true,
		},
		{
			name:     "PasswordWithoutNumber",
			password: "Strong@",
			table:    passwordPolicyTable(),
			want:     false,
		},
		{
			name:     "PasswordWithoutSpecialChar",
			password: "Strong1",
			table:    passwordPolicyTable(),
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			L := lua.NewState()

			defer L.Close()

			L.SetGlobal("passwordPolicy", tt.table)
			L.Push(tt.table)
			L.Push(lua.LString(tt.password))

			m := NewPasswordManager(context.TODO(), nil, nil)
			m.validatePassword(L)

			got := L.ToBool(-2)
			err := L.Get(-1)

			if err != lua.LNil {
				t.Errorf("Expected nil error but got %v", err)
			}

			if got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// passwordPolicyTable returns the shared strict policy used by password validation cases.
func passwordPolicyTable() *lua.LTable {
	tbl := lua.LTable{}

	tbl.RawSetString("min_length", lua.LNumber(8))
	tbl.RawSetString("min_upper", lua.LNumber(1))
	tbl.RawSetString("min_lower", lua.LNumber(1))
	tbl.RawSetString("min_number", lua.LNumber(1))
	tbl.RawSetString("min_special", lua.LNumber(1))

	return &tbl
}

func TestPasswordManagerComparePasswordsMatchesPublicHelper(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	const (
		hashPassword  = "{SSHA256}9BT0VNzrkTp51/skOYDjOEFoYPN9FoGx/Gd+njZv5tEOgtl6TvODXg=="
		plainPassword = "bc123"
	)

	L.Push(lua.LString(hashPassword))
	L.Push(lua.LString(plainPassword))

	m := NewPasswordManager(context.TODO(), nil, nil)

	m.comparePasswords(L)

	got := L.ToBool(-2)

	errValue := L.Get(-1)

	if errValue != lua.LNil {
		t.Fatalf("comparePasswords() error = %v", errValue)
	}

	want, err := password.CompareHashString(hashPassword, plainPassword)
	if err != nil {
		t.Fatalf("CompareHashString() error = %v", err)
	}

	if got != want {
		t.Fatalf("comparePasswords() = %t, want %t", got, want)
	}
}

func TestPasswordManagerGeneratePasswordHashMatchesPublicHelper(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	const plainPassword = "s3cret"

	cfg := &config.FileSettings{Server: &config.ServerSection{}}
	util.SetDefaultEnvironment(config.NewTestEnvironmentConfig())

	L.Push(lua.LString(plainPassword))

	m := NewPasswordManager(context.TODO(), cfg, nil)

	m.generatePasswordHash(L)

	got := L.ToString(-2)

	errValue := L.Get(-1)

	if errValue != lua.LNil {
		t.Fatalf("generatePasswordHash() error = %v", errValue)
	}

	want := password.GenerateHashString(plainPassword, password.HashOptions{})
	if got != want {
		t.Fatalf("generatePasswordHash() = %q, want %q", got, want)
	}
}

func TestGetCountryName(t *testing.T) {
	// Define the test cases
	tests := []struct {
		name    string
		isoCode string
		want    string
	}{
		{
			name:    "TestWithValidISOCodeUS",
			isoCode: "US",
			want:    "United States",
		},
		{
			name:    "TestWithValidISOCodeGB",
			isoCode: "GB",
			want:    "United Kingdom",
		},
		{
			name:    "TestWithInvalidISOCodeXYZ",
			isoCode: "XYZ",
			want:    "Unknown",
		},
		{
			name:    "TestWithEmptyISOCode",
			isoCode: "",
			want:    "Unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			L := lua.NewState()

			defer L.Close()

			L.Push(lua.LString(tt.isoCode))

			m := NewMiscManager(context.TODO(), nil, nil)
			m.getCountryName(L)

			got := L.ToString(-2)
			err := L.Get(-1)

			if err != lua.LNil {
				t.Errorf("Expected nil error but got %v", err)
			}

			if got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

type waitRandomCase struct {
	name    string
	minWait lua.LNumber
	maxWait lua.LNumber
	err     bool
}

// waitRandomCases returns the Lua argument combinations for the random wait helper.
func waitRandomCases() []waitRandomCase {
	return []waitRandomCase{
		{
			name:    "TestValidRange",
			minWait: 100,
			maxWait: 500,
			err:     false,
		},
		{
			name:    "TestNegativeMinWait",
			minWait: -100,
			maxWait: 500,
			err:     true,
		},
		{
			name:    "TestNegativeMaxWait",
			minWait: 100,
			maxWait: -500,
			err:     true,
		},
		{
			name:    "TestMinWaitGreaterThanMaxWait",
			minWait: 1000,
			maxWait: 500,
			err:     true,
		},
		{
			name:    "TestEqualMinAndMaxWait",
			minWait: 500,
			maxWait: 500,
			err:     true,
		},
	}
}

func TestWaitRandom(t *testing.T) {
	for _, tt := range waitRandomCases() {
		t.Run(tt.name, func(t *testing.T) {
			assertWaitRandomCase(t, tt)
		})
	}
}

// assertWaitRandomCase executes waitRandom and verifies the expected Lua result shape.
func assertWaitRandomCase(t *testing.T, tt waitRandomCase) {
	t.Helper()

	L := lua.NewState()
	defer L.Close()

	L.Push(tt.minWait)
	L.Push(tt.maxWait)

	m := NewMiscManager(context.TODO(), nil, nil)
	m.waitRandom(L)

	hasError := L.Get(-1) != lua.LNil
	if hasError != tt.err {
		t.Errorf("Unexpected result, got error: %v, want error: %v", hasError, tt.err)
	}

	if tt.err {
		return
	}

	value := L.ToInt(-2)
	if value < int(tt.minWait) || value > int(tt.maxWait) {
		t.Errorf("Returned value is outside the given range. Got: %d, Range: (%d - %d)", value, int(tt.minWait), int(tt.maxWait))
	}
}

// TestScopedIPHonorsConfiguredPrefixes reproduces nauthilus_misc.scoped_ip ignoring the loaded configuration: every
// context, including the affinity context and the short aliases, must apply its configured prefix lengths.
func TestScopedIPHonorsConfiguredPrefixes(t *testing.T) {
	cfg := &config.FileSettings{
		BruteForce: &config.BruteForceSection{IPScoping: config.IPScoping{
			RepeatingWrongPasswordIPv6CIDR: 64, AffinityIPv4CIDR: 28,
		}},
		Lua: &config.LuaSection{Config: &config.LuaConf{LuaIPv4CIDR: 16}},
	}

	L := lua.NewState()
	defer L.Close()

	L.PreloadModule(definitions.LuaModMisc, LoaderModMisc(context.Background(), cfg, nil))

	script := `
local misc = require("nauthilus_misc")
rwp = misc.scoped_ip("rwp", "2001:db8:1:2:3::1")
affinity = misc.scoped_ip("affinity", "192.0.2.17")
generic = misc.scoped_ip("192.0.2.17")
metrics = misc.scoped_ip("metrics", "192.0.2.17")
`
	if err := L.DoString(script); err != nil {
		t.Fatalf("DoString() error = %v", err)
	}

	want := map[string]string{
		"rwp":      "2001:db8:1:2::/64",
		"affinity": "192.0.2.16/28",
		"generic":  "192.0.0.0/16",
		"metrics":  "192.0.0.0/16",
	}

	for name, expected := range want {
		if got := L.GetGlobal(name).String(); got != expected {
			t.Fatalf("scoped_ip %s = %s, want %s", name, got, expected)
		}
	}
}
