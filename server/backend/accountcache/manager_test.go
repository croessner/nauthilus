package accountcache

import (
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/stretchr/testify/assert"
)

func TestGetAccountMappingField(t *testing.T) {
	tests := []struct {
		username     string
		protocol     string
		oidcClientID string
		expected     string
	}{
		{"user1", "imap", "", "user1|imap|"},
		{"user1", "oidc", "clientA", "user1|oidc|clientA"},
		{"user2", "", "", "user2||"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			assert.Equal(t, tt.expected, GetAccountMappingField(tt.username, tt.protocol, tt.oidcClientID))
		})
	}
}

func TestManager_GetSet(t *testing.T) {
	cfg := &config.FileSettings{
		Server: &config.ServerSection{
			Redis: config.Redis{
				AccountLocalCache: config.AccountLocalCache{
					Enabled:  true,
					Shards:   1,
					TTL:      5 * time.Minute,
					CleanUp:  1 * time.Minute,
					MaxItems: 100,
				},
			},
		},
	}

	mgr := NewManager(cfg)

	username := "testuser"

	// Set for IMAP
	mgr.Set(cfg, username, "imap", "", "account_imap")

	// Set for OIDC
	mgr.Set(cfg, username, "oidc", "cid123", "account_oidc")

	// Get IMAP
	val, ok := mgr.Get(username, "imap", "")
	assert.True(t, ok)
	assert.Equal(t, "account_imap", val)

	// Get OIDC
	val, ok = mgr.Get(username, "oidc", "cid123")
	assert.True(t, ok)
	assert.Equal(t, "account_oidc", val)

	// Get Non-existent
	val, ok = mgr.Get(username, "pop3", "")
	assert.False(t, ok)
	assert.Empty(t, val)
}

func TestManager_Disabled(t *testing.T) {
	cfg := &config.FileSettings{
		Server: &config.ServerSection{
			Redis: config.Redis{
				AccountLocalCache: config.AccountLocalCache{
					Enabled:  false,
					Shards:   1,
					TTL:      5 * time.Minute,
					CleanUp:  1 * time.Minute,
					MaxItems: 100,
				},
			},
		},
	}

	mgr := NewManager(cfg)

	username := "testuser"
	mgr.Set(cfg, username, "imap", "", "account_imap")

	// Should not be in cache because it was disabled during Set
	val, ok := mgr.Get(username, "imap", "")
	assert.False(t, ok)
	assert.Empty(t, val)
}

func TestAccountMappingFieldUsernameRoundTrip(t *testing.T) {
	cases := []struct {
		username, protocol, oidcClientID string
	}{
		{"alice", "imap", ""},
		{"alice|x", "imap", ""},
		{"a|b|c", "oidc", "clientA"},
		{"", "imap", ""},
		{"bob", "", ""},
	}

	for _, tc := range cases {
		field := GetAccountMappingField(tc.username, tc.protocol, tc.oidcClientID)
		username, ok := AccountMappingFieldUsername(field)

		assert.True(t, ok, field)
		assert.Equal(t, tc.username, username, field)
	}
}

func TestAccountMappingFieldUsernameRejectsForeignShapes(t *testing.T) {
	for _, field := range []string{"", "alice", "alice|imap"} {
		_, ok := AccountMappingFieldUsername(field)

		assert.False(t, ok, field)
	}
}

// TestTenantScopedAccountMappingFields pins both field forms: the default tenant keeps the legacy field, a named
// tenant qualifies the operator-controlled tail, and the client-chosen username still parses from either.
func TestTenantScopedAccountMappingFields(t *testing.T) {
	tests := []struct {
		name      string
		tenant    string
		wantField string
	}{
		{name: "empty tenant", tenant: "", wantField: "alice|imap|client"},
		{name: "default tenant", tenant: "default", wantField: "alice|imap|client"},
		{name: "named tenant", tenant: "acme", wantField: "alice|imap|acme\x1fclient"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			field := GetAccountMappingField("alice", "imap", TenantScoped(test.tenant, "client"))
			if field != test.wantField {
				t.Fatalf("field = %q, want %q", field, test.wantField)
			}

			if owner, ok := AccountMappingFieldUsername(field); !ok || owner != "alice" {
				t.Fatalf("AccountMappingFieldUsername(%q) = %q, %t, want alice", field, owner, ok)
			}
		})
	}
}
