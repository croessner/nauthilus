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

package secretref

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config/secretref/vaulttest"
	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	fakeVaultNamespace = "team-a"
	fakeVaultPath      = "secret/data/nauthilus/ldap"
	fakeVaultValue     = "bind-password-from-vault"
)

// newFakeVault starts a fake server with one secret at fakeVaultPath.
func newFakeVault(t *testing.T) *vaulttest.Server {
	t.Helper()

	fake := vaulttest.New(t)
	fake.Put(fakeVaultPath, map[string]any{"bind_pw": fakeVaultValue, "empty": "", "number": 42})

	return fake
}

// newAppRoleProvider returns a provider for the fake server with the fake AppRole credentials.
func newAppRoleProvider(address string, secretID string) *VaultProvider {
	return NewVaultProvider(VaultConfig{
		Address:   address + "/",
		Namespace: fakeVaultNamespace,
		Auth:      AppRoleAuth{Mount: "approle", RoleID: vaulttest.RoleID, SecretID: secret.New(secretID)},
	})
}

func TestVaultProviderReadsEveryPathOnceAndRevokesItsToken(t *testing.T) {
	fake := newFakeVault(t)
	provider := newAppRoleProvider(fake.URL, vaulttest.SecretID)

	for range 3 {
		value, err := provider.Resolve(fakeVaultPath + "#bind_pw")
		if err != nil || value != fakeVaultValue {
			t.Fatalf("Resolve() = %q, %v; want the secret value", value, err)
		}
	}

	if logins, reads := fake.Count("POST auth/approle/login"), fake.Count("GET "+fakeVaultPath); logins != 1 || reads != 1 {
		t.Fatalf("logins = %d, reads = %d; want one of each per load", logins, reads)
	}

	if fake.Namespace() != fakeVaultNamespace {
		t.Fatalf("namespace header = %q, want %q", fake.Namespace(), fakeVaultNamespace)
	}

	if err := provider.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if !fake.Revoked() {
		t.Fatal("Close() did not revoke the token")
	}
}

func TestVaultProviderLogsInWithTheServiceAccountToken(t *testing.T) {
	fake := newFakeVault(t)

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(vaulttest.JWT+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	provider := NewVaultProvider(VaultConfig{
		Address: fake.URL,
		Auth:    KubernetesAuth{Mount: "kubernetes/cluster-a", Role: vaulttest.KubernetesRole, TokenFile: tokenFile},
	})

	if value, err := provider.Resolve(fakeVaultPath + "#bind_pw"); err != nil || value != fakeVaultValue {
		t.Fatalf("Resolve() = %q, %v; want the secret value", value, err)
	}

	if fake.Count("POST auth/kubernetes/cluster-a/login") != 1 {
		t.Fatal("the Kubernetes login did not reach the mount of the auth method")
	}
}

func TestVaultProviderRefusalsRepeatNothingOfTheRequest(t *testing.T) {
	fake := newFakeVault(t)
	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()

	tests := []struct {
		provider *VaultProvider
		want     error
		name     string
		target   string
	}{
		{name: "no key separator", target: fakeVaultPath, want: ErrVaultTarget},
		{name: "absolute path", target: "/" + fakeVaultPath + "#bind_pw", want: ErrVaultTarget},
		{name: "dot segment", target: "secret/data/../sys#bind_pw", want: ErrVaultTarget},
		{name: "empty key", target: fakeVaultPath + "#", want: ErrVaultTarget},
		{name: "no KV v2 data segment", target: "auth/token/lookup-self#id", want: ErrVaultTarget},
		{name: "data segment as mount", target: "data/nauthilus#id", want: ErrVaultTarget},
		{name: "data segment without secret", target: "secret/data#id", want: ErrVaultTarget},
		{name: "missing secret", target: "secret/data/nauthilus/absent#bind_pw", want: ErrVaultSecretMissing},
		{name: "missing key", target: fakeVaultPath + "#absent", want: ErrVaultKeyMissing},
		{name: "number value", target: fakeVaultPath + "#number", want: ErrVaultValueNotText},
		{name: "empty value", target: fakeVaultPath + "#empty", want: ErrEmptySecret},
		{
			name: "refused login", target: fakeVaultPath + "#bind_pw", want: ErrVaultLoginRefused,
			provider: newAppRoleProvider(fake.URL, "wrong-secret-id"),
		},
		{
			name: "unreachable server", target: fakeVaultPath + "#bind_pw", want: ErrVaultUnreachable,
			provider: newAppRoleProvider(unreachable.URL, vaulttest.SecretID),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider := test.provider
			if provider == nil {
				provider = newAppRoleProvider(fake.URL, vaulttest.SecretID)
			}

			_, err := provider.Resolve(test.target)
			if !errors.Is(err, test.want) {
				t.Fatalf("Resolve() error = %v, want %v", err, test.want)
			}

			for _, withheld := range []string{"nauthilus", "absent", "bind_pw", vaulttest.SecretID, "wrong-secret-id", vaulttest.Token, "127.0.0.1"} {
				if strings.Contains(err.Error(), withheld) {
					t.Fatalf("Resolve() error %q repeats %q", err, withheld)
				}
			}
		})
	}

	if fake.Count("POST auth/token/revoke-self") != 0 {
		t.Fatal("a refused resolution revoked a token")
	}
}

func TestVaultProviderRemembersARefusedLogin(t *testing.T) {
	fake := newFakeVault(t)
	provider := newAppRoleProvider(fake.URL, "wrong-secret-id")

	for range 2 {
		if _, err := provider.Resolve(fakeVaultPath + "#bind_pw"); !errors.Is(err, ErrVaultLoginRefused) {
			t.Fatalf("Resolve() error = %v, want %v", err, ErrVaultLoginRefused)
		}
	}

	if fake.Count("POST auth/approle/login") != 1 {
		t.Fatal("a refused login was tried again within the same load")
	}

	if err := provider.Close(); err != nil {
		t.Fatalf("Close() without a token = %v, want nil", err)
	}

	if fake.Revoked() {
		t.Fatal("Close() revoked a token it never had")
	}
}

func TestVaultProviderFollowsNoRedirectWithItsToken(t *testing.T) {
	fake := newFakeVault(t)

	var leaked bool

	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		leaked = leaked || request.Header.Get("X-Vault-Token") != ""
	}))
	t.Cleanup(elsewhere.Close)

	redirecting := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/login") {
			fake.ServeHTTP(writer, request)

			return
		}

		http.Redirect(writer, request, elsewhere.URL+request.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirecting.Close)

	_, err := newAppRoleProvider(redirecting.URL, vaulttest.SecretID).Resolve(fakeVaultPath + "#bind_pw")
	if err == nil || leaked {
		t.Fatalf("Resolve() error = %v, token sent elsewhere = %t; want a refused redirect", err, leaked)
	}
}

func TestVaultProviderReadsNestedMounts(t *testing.T) {
	fake := newFakeVault(t)
	fake.Put("kv/team-a/data/app", map[string]any{"password": fakeVaultValue})

	if value, err := newAppRoleProvider(fake.URL, vaulttest.SecretID).Resolve("kv/team-a/data/app#password"); err != nil || value != fakeVaultValue {
		t.Fatalf("Resolve() = %q, %v; want the value below a nested mount", value, err)
	}
}

func TestVaultProviderReportsAFailedRevocation(t *testing.T) {
	fake := newFakeVault(t)
	denying := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/revoke-self") {
			writer.WriteHeader(http.StatusForbidden)

			return
		}

		fake.ServeHTTP(writer, request)
	}))
	t.Cleanup(denying.Close)

	provider := newAppRoleProvider(denying.URL, vaulttest.SecretID)
	if _, err := provider.Resolve(fakeVaultPath + "#bind_pw"); err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}

	if err := provider.Close(); !errors.Is(err, ErrVaultRevocation) {
		t.Fatalf("Close() error = %v, want %v", err, ErrVaultRevocation)
	}

	if err := newAppRoleProvider(fake.URL, vaulttest.SecretID).Close(); err != nil {
		t.Fatalf("Close() without a login = %v, want nil", err)
	}
}
