package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	"github.com/croessner/nauthilus/v4/server/secret"
)

// TestPluginAdmissionProjectionExcludesCredentials retains only authorization metadata for startup cross-checks.
func TestPluginAdmissionProjectionExcludesCredentials(t *testing.T) {
	api := policyconfig.APIConfig{Enabled: true, Limits: policyconfig.APILimitsConfig{PerClientConcurrency: 4, PerClientRequestsPerSecond: 20},
		Clients: []policyconfig.ClientProfileConfig{{Principal: "Writer", MaxConcurrency: 2,
			Authentication: policyconfig.ClientAuthenticationConfig{Basic: &policyconfig.BasicAuthenticationConfig{Username: "private-user", Password: secret.New("private-password")}},
			Targets:        []policyconfig.ClientTargetConfig{{Namespace: "workflow", Actions: []string{"submit"}}}, AllowedSchemas: []string{"workflow/submit/v1"}}}}
	result := runtimePluginAdmissionMap(policyconfig.PolicyConfig{API: api})
	clients := result["clients"].([]any)

	client := clients[0].(map[string]any)
	if len(client) != 6 || client["principal"] != "Writer" || client["max_concurrency"] != 2 || client["requests_per_second"] != 20 {
		t.Fatalf("unexpected admission projection keys or limits")
	}

	if _, exists := client["authentication"]; exists {
		t.Fatal("credentials exposed")
	}

	cfg := loadRuntimePluginHostConfig(t)

	view, err := runtimePluginConfigMap(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if _, exists := view["policy_admission"]; !exists {
		t.Fatal("production host omits admission projection")
	}
}

// TestPluginConfigViewDropsSecretTypedFields keeps every secret-typed host setting out of the configuration view
// that all native plugins share, inline or resolved from a file reference, and the settings of every module too:
// a module reads its own settings from its module view, never those of another module from the shared one.
func TestPluginConfigViewDropsSecretTypedFields(t *testing.T) {
	const (
		fileSecret   = "file-resolved-encryption-secret-0123456789"
		inlineSecret = "inline-basic-auth-password-0123456789"
		moduleSecret = "module-owned-setting-0123456789"
	)

	secretFile := filepath.Join(t.TempDir(), "encryption-secret")
	if err := os.WriteFile(secretFile, []byte(fileSecret+"\n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	sections := fmt.Sprintf(`storage:
  redis:
    encryption_secret: "${file:%s}"
    password_nonce: "plugin-host-password-nonce-0123456789"
auth:
  backchannel:
    basic_auth:
      enabled: true
      username: "plugin-host"
      password: %q`, secretFile, inlineSecret)
	cfg := loadRuntimePluginHostConfigWith(t, "        password: "+moduleSecret, sections)

	view, err := runtimePluginConfigMap(cfg)
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}

	for _, value := range []string{fileSecret, inlineSecret, moduleSecret} {
		if strings.Contains(string(encoded), value) {
			t.Fatalf("plugin config view carries a secret-typed host setting or the settings of a module")
		}
	}

	if !strings.Contains(string(encoded), "plugin-host") || !strings.Contains(string(encoded), `"name":"geoip"`) {
		t.Fatalf("plugin config view lost a non-secret host setting or the module list")
	}
}
