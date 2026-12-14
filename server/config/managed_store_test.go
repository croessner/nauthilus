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

package config

import (
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/secret"

	"github.com/spf13/viper"
)

// assertValidationOutcome checks the result of a validator: no error when want is empty, otherwise an error
// whose text contains want.
func assertValidationOutcome(t *testing.T, err error, want string) {
	t.Helper()

	if want == "" {
		if err != nil {
			t.Fatalf("validation error = %v, want none", err)
		}

		return
	}

	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("validation error = %v, want text %q", err, want)
	}
}

// etcdTimeouts returns the three time budgets of a section.
func etcdTimeouts(section *EtcdSection) [3]time.Duration {
	return [3]time.Duration{section.GetDialTimeout(), section.GetRequestTimeout(), section.GetStartTimeout()}
}

// TestEtcdConfigurationDefaults pins the defaults of the managed resource store.
func TestEtcdConfigurationDefaults(t *testing.T) {
	disabled := &FileSettings{}
	if disabled.GetEtcd().IsEnabled() || disabled.validateEtcd() != nil {
		t.Fatal("an absent etcd section must leave managed resources off and stay valid")
	}

	defaults := &EtcdSection{Endpoints: []string{"etcd-0:2379"}}
	if !defaults.IsEnabled() || defaults.GetRoot() != "/nauthilus/" ||
		etcdTimeouts(defaults) != [3]time.Duration{5 * time.Second, 5 * time.Second, 2 * time.Minute} {
		t.Fatalf("defaults = %+v", defaults)
	}

	if custom := (&EtcdSection{Root: "/prod/nauthilus"}).GetRoot(); custom != "/prod/nauthilus/" {
		t.Fatalf("GetRoot() = %q, want the root with a closing separator", custom)
	}
}

// TestEtcdConfigurationValidation pins what the validation of the managed resource store refuses.
func TestEtcdConfigurationValidation(t *testing.T) {
	const invalidForm = "must be host:port"

	password := secret.New("etcd-password")
	endpoints := []string{"etcd-0:2379", "etcd-1:2379"}
	secure := []string{"https://etcd-0:2379", "https://[2001:db8::1]:2379"}
	one := func(endpoint string) EtcdSection { return EtcdSection{Endpoints: []string{endpoint}} }

	tests := map[string]struct {
		section EtcdSection
		want    string
	}{
		"valid":                    {section: EtcdSection{Endpoints: endpoints, Root: "/prod", Username: "nauthilus", Password: password}},
		"valid with TLS":           {section: EtcdSection{Endpoints: endpoints, TLS: TLS{Enabled: true}}},
		"valid https":              {section: EtcdSection{Endpoints: secure}},
		"valid plain http":         {section: one("http://etcd-0:2379/")},
		"settings without cluster": {section: EtcdSection{StartTimeout: time.Minute}, want: "storage.etcd.endpoints is required"},
		"endpoint without port":    {section: one("etcd-0"), want: invalidForm},
		"endpoint without host":    {section: one(":2379"), want: invalidForm},
		"endpoint with empty port": {section: one("etcd-0:"), want: invalidForm},
		"endpoint with named port": {section: one("etcd-0:client"), want: invalidForm},
		"endpoint with port zero":  {section: one("etcd-0:0"), want: invalidForm},
		"endpoint with a path":     {section: one("https://etcd-0:2379/v3"), want: invalidForm},
		"endpoint with a fragment": {section: one("https://etcd-0:2379#v3"), want: invalidForm},
		"URL without port":         {section: one("https://etcd-0"), want: invalidForm},
		"endpoint of another kind": {section: one("unix:///run/etcd.sock"), want: invalidForm},
		"socket endpoint":          {section: one("unix:/run/etcd.sock"), want: invalidForm},
		"secure socket endpoint":   {section: one("unixs:etcd.sock"), want: invalidForm},
		"endpoint with a user":     {section: one("https://user@etcd-0:2379"), want: invalidForm},
		"mixed endpoint forms":     {section: EtcdSection{Endpoints: []string{"etcd-1:2379", "https://etcd-0:2379"}}, want: "must all have one form"},
		"plain endpoint with TLS":  {section: EtcdSection{Endpoints: []string{"http://etcd-0:2379"}, TLS: TLS{Enabled: true}}, want: "plain http endpoint"},
		"TLS files without TLS":    {section: EtcdSection{Endpoints: endpoints, TLS: TLS{CAFile: "/etc/ca.pem"}}, want: "storage.etcd.tls.enabled"},
		"relative root":            {section: EtcdSection{Endpoints: endpoints, Root: "nauthilus"}, want: "storage.etcd.root"},
		"root inside tenants":      {section: EtcdSection{Endpoints: endpoints, Root: "/nauthilus/tenants/acme"}, want: "storage.etcd.root"},
		"user without password":    {section: EtcdSection{Endpoints: endpoints, Username: "nauthilus"}, want: "must be set together"},
		"password without user":    {section: EtcdSection{Endpoints: endpoints, Password: password}, want: "must be set together"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			settings := &FileSettings{Storage: &StorageSection{Etcd: test.section}}

			assertValidationOutcome(t, settings.validateEtcd(), test.want)
		})
	}
}

// TestEtcdTLSFilesBelongToTheArtifactManifest verifies that the trust and identity files of the etcd connection
// are captured with the configuration, like those of every other connection.
func TestEtcdTLSFilesBelongToTheArtifactManifest(t *testing.T) {
	settings := &FileSettings{Storage: &StorageSection{Etcd: EtcdSection{
		Endpoints: []string{"etcd-0:2379"},
		TLS:       TLS{Enabled: true, CAFile: "/etc/etcd/ca.pem", Cert: "/etc/etcd/client.pem", Key: "/etc/etcd/client.key"},
	}}}

	manifest := ProductionArtifactManifestFor(settings)
	want := []string{"/etc/etcd/ca.pem", "/etc/etcd/client.pem", "/etc/etcd/client.key"}

	if strings.Join(manifest.ManagedStoreTLS, ",") != strings.Join(want, ",") {
		t.Fatalf("ManagedStoreTLS = %v, want %v", manifest.ManagedStoreTLS, want)
	}

	captured := strings.Join(manifest.SnapshotSpec().Paths, ",")
	for _, path := range want {
		if !strings.Contains(captured, path) {
			t.Fatalf("snapshot paths %q do not capture %q", captured, path)
		}
	}
}

// loadEtcdTestConfig loads a configuration that carries only the given etcd section.
func loadEtcdTestConfig(t *testing.T, etcd map[string]any) (*FileSettings, error) {
	t.Helper()

	viper.Reset()
	t.Cleanup(viper.Reset)

	viper.Set("storage", map[string]any{"etcd": etcd})

	cfg := &FileSettings{}

	return cfg, cfg.HandleFile()
}

// TestEtcdSectionLoadsFromTheConfigurationFile verifies the section as an operator writes it: the keys decode,
// durations parse, the password is a secret, and a rejected section fails the load.
func TestEtcdSectionLoadsFromTheConfigurationFile(t *testing.T) {
	cfg, err := loadEtcdTestConfig(t, map[string]any{
		"endpoints":       []string{"https://etcd-0:2379", "https://etcd-1:2379"},
		"root":            "/prod/nauthilus",
		"username":        "nauthilus",
		"password":        "etcd-password",
		"dial_timeout":    "3s",
		"request_timeout": "4s",
		"start_timeout":   "90s",
	})
	if err != nil {
		t.Fatalf("HandleFile() error = %v", err)
	}

	etcd := cfg.GetEtcd()
	if !etcd.IsEnabled() || len(etcd.GetEndpoints()) != 2 || etcd.GetRoot() != "/prod/nauthilus/" ||
		etcd.GetUsername() != "nauthilus" || etcd.GetPassword().IsZero() ||
		etcdTimeouts(etcd) != [3]time.Duration{3 * time.Second, 4 * time.Second, 90 * time.Second} {
		t.Fatalf("GetEtcd() = %+v", etcd)
	}
}

// TestEtcdSectionFailsTheLoadWhenRefused verifies that a refused section fails the load of the configuration.
func TestEtcdSectionFailsTheLoadWhenRefused(t *testing.T) {
	_, err := loadEtcdTestConfig(t, map[string]any{"endpoints": []string{"etcd-0"}})
	assertValidationOutcome(t, err, "storage.etcd.endpoints")

	if _, err = loadEtcdTestConfig(t, map[string]any{"endpoints": []string{"etcd-0:2379"}, "start_timeout": "2h"}); err == nil {
		t.Fatal("HandleFile() accepted a start timeout above one hour")
	}
}

// TestARefusedEtcdEndpointKeepsItsCredentialsOutOfTheError verifies that an endpoint with credentials in it is
// refused without being repeated: the error reaches the log and the answer of a validation.
func TestARefusedEtcdEndpointKeepsItsCredentialsOutOfTheError(t *testing.T) {
	settings := &FileSettings{Storage: &StorageSection{Etcd: EtcdSection{
		Endpoints: []string{"https://nauthilus:etcd-password@etcd-0:2379"},
	}}}

	err := settings.validateEtcd()
	if err == nil || strings.Contains(err.Error(), "etcd-password") || !strings.Contains(err.Error(), "storage.etcd.endpoints[0]") {
		t.Fatalf("validateEtcd() = %v, want the position of the endpoint and none of its text", err)
	}
}

// TestEtcdTransportSecurity pins which settings give the connection TLS: the switch of the section, or https
// endpoints, which then use the trust anchors of the system.
func TestEtcdTransportSecurity(t *testing.T) {
	for name, test := range map[string]struct {
		section EtcdSection
		want    bool
	}{
		"plain":        {section: EtcdSection{Endpoints: []string{"etcd-0:2379"}}},
		"plain http":   {section: EtcdSection{Endpoints: []string{"http://etcd-0:2379"}}},
		"TLS switch":   {section: EtcdSection{Endpoints: []string{"etcd-0:2379"}, TLS: TLS{Enabled: true}}, want: true},
		"https":        {section: EtcdSection{Endpoints: []string{"https://etcd-0:2379"}}, want: true},
		"no endpoints": {section: EtcdSection{}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := test.section.UsesTLS(); got != test.want {
				t.Fatalf("UsesTLS() = %v, want %v", got, test.want)
			}
		})
	}
}
