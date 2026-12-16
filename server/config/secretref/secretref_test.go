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
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testSecretValue = "s3cr3t-value"

// writeSecretFile writes content to a file in a fresh directory and returns its absolute path.
func writeSecretFile(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	return path
}

func TestFileProviderRemovesOneTrailingNewline(t *testing.T) {
	testCases := []struct {
		name    string
		content string
		want    string
	}{
		{name: "none", content: testSecretValue, want: testSecretValue},
		{name: "newline", content: testSecretValue + "\n", want: testSecretValue},
		{name: "crlf", content: testSecretValue + "\r\n", want: testSecretValue},
		{name: "only one", content: testSecretValue + "\n\n", want: testSecretValue + "\n"},
		{name: "inner kept", content: "line1\nline2\n", want: "line1\nline2"},
		{name: "spaces kept", content: " " + testSecretValue + " \n", want: " " + testSecretValue + " "},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := NewFileProvider().Resolve(writeSecretFile(t, testCase.content))
			if err != nil {
				t.Fatalf("resolve: %v", err)
			}

			if got != testCase.want {
				t.Fatalf("resolve = %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestFileProviderRefusesWhatItCannotDeliver(t *testing.T) {
	directory := t.TempDir()
	symlinkTarget := writeSecretFile(t, testSecretValue)
	symlink := filepath.Join(directory, "link")

	if err := os.Symlink(symlinkTarget, symlink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	testCases := []struct {
		want   error
		name   string
		target string
	}{
		{name: "relative", target: "run/secrets/x", want: ErrRelativePath},
		{name: "empty", target: "", want: ErrRelativePath},
		{name: "missing", target: filepath.Join(directory, "missing"), want: ErrFileMissing},
		{name: "directory", target: directory, want: ErrNotRegularFile},
		{name: "empty file", target: writeSecretFile(t, ""), want: ErrEmptySecret},
		{name: "newline only", target: writeSecretFile(t, "\n"), want: ErrEmptySecret},
		{name: "too large", target: writeSecretFile(t, strings.Repeat("a", MaxFileBytes+1)), want: ErrFileTooLarge},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewFileProvider().Resolve(testCase.target)
			if !errors.Is(err, testCase.want) {
				t.Fatalf("resolve error = %v, want %v", err, testCase.want)
			}

			if testCase.target != "" && err != nil && strings.Contains(err.Error(), testCase.target) {
				t.Fatalf("error %q repeats the configured path", err)
			}
		})
	}

	if got, err := NewFileProvider().Resolve(symlink); err != nil || got != testSecretValue {
		t.Fatalf("resolve through symlink = %q, %v; want the target content", got, err)
	}

	if got, err := NewFileProvider().Resolve(writeSecretFile(t, strings.Repeat("a", MaxFileBytes))); err != nil ||
		len(got) != MaxFileBytes {
		t.Fatalf("resolve at the size bound = %d bytes, %v; want %d bytes", len(got), err, MaxFileBytes)
	}
}

func TestFileProviderReportsAnUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}

	path := writeSecretFile(t, testSecretValue)
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	if _, err := NewFileProvider().Resolve(path); !errors.Is(err, ErrFileUnreadable) {
		t.Fatalf("resolve error = %v, want %v", err, ErrFileUnreadable)
	}
}

func TestProvenanceCountsAndOrdersItsSources(t *testing.T) {
	provenance := NewProvenance()
	provenance.Record("storage.redis.password", Source{Origin: OriginFile, Target: "/run/secrets/redis"})
	provenance.Record("auth.backends.ldap.default.bind_pw", Source{Origin: OriginInline})
	provenance.Record("identity.oidc.clients[0].client_secret", Source{Origin: OriginEnv, Target: "CLIENT_SECRET"})
	provenance.Record("identity.oidc.clients[1].client_secret", Source{Origin: OriginInline})

	counts := provenance.Counts()
	if counts[OriginInline] != 2 || counts[OriginEnv] != 1 || counts[OriginFile] != 1 {
		t.Fatalf("counts = %v, want two inline, one env and one file", counts)
	}

	inline := provenance.Paths(OriginInline)
	want := []string{"auth.backends.ldap.default.bind_pw", "identity.oidc.clients[1].client_secret"}

	if strings.Join(inline, ",") != strings.Join(want, ",") {
		t.Fatalf("inline paths = %v, want %v", inline, want)
	}

	provenance.Remove("storage.redis.password")

	if _, ok := provenance.Lookup("storage.redis.password"); ok {
		t.Fatal("a removed path is still recorded")
	}

	if files := provenance.Paths(OriginFile); len(files) != 0 {
		t.Fatalf("file paths = %v, want none", files)
	}
}

func TestOriginNamesAreStable(t *testing.T) {
	for origin, want := range map[Origin]string{OriginInline: "inline", OriginEnv: "env", OriginFile: "file"} {
		if got := origin.String(); got != want {
			t.Fatalf("origin %d = %q, want %q", origin, got, want)
		}
	}
}

// TestFileProviderRefusesAFIFOWithoutWaitingForAWriter refuses a named pipe at once: a blocking open would wait for
// a writer forever and stall the start, a reload or a validation.
func TestFileProviderRefusesAFIFOWithoutWaitingForAWriter(t *testing.T) {
	target := filepath.Join(t.TempDir(), "secret-pipe")
	if err := syscall.Mkfifo(target, 0o600); err != nil {
		t.Skipf("named pipes are not available: %v", err)
	}

	result := make(chan error, 1)

	go func() {
		_, err := NewFileProvider().Resolve(target)
		result <- err
	}()

	select {
	case err := <-result:
		if !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("Resolve() error = %v, want %v", err, ErrNotRegularFile)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Resolve() blocked on a named pipe")
	}
}
