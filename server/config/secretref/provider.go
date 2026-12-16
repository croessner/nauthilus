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

// Package secretref resolves secret references in the configuration document and records where each secret
// value came from. A reference names a provider and a target, such as ${file:/run/secrets/redis}; the file
// provider is the only built-in one.
package secretref

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

const (
	// SchemeFile names the provider that reads a secret from a local file.
	SchemeFile = "file"

	// SchemeEnv names an environment variable reference, ${env:NAME}, which is an alias of ${NAME}.
	SchemeEnv = "env"

	// MaxFileBytes bounds one secret file. Secrets are passwords, tokens and PEM keys; a larger file is a
	// delivery fault, not a secret.
	MaxFileBytes = 64 << 10
)

var (
	// ErrRelativePath reports a file reference whose target is not an absolute path.
	ErrRelativePath = errors.New("the path is not absolute")

	// ErrFileMissing reports a file reference whose file does not exist.
	ErrFileMissing = errors.New("the file does not exist")

	// ErrFileUnreadable reports a file reference whose file the process may not read.
	ErrFileUnreadable = errors.New("the file is not readable")

	// ErrNotRegularFile reports a file reference that names a directory or another non-regular file.
	ErrNotRegularFile = errors.New("the path is not a regular file")

	// ErrFileTooLarge reports a secret file above MaxFileBytes.
	ErrFileTooLarge = fmt.Errorf("the file is larger than %d bytes", MaxFileBytes)

	// ErrEmptySecret reports a reference that resolves to an empty value.
	ErrEmptySecret = errors.New("the secret is empty")

	// errReadFailed reports any other read failure without the operating system's text, which names the path.
	errReadFailed = errors.New("the file cannot be read")
)

// Provider resolves the target of one secret reference into the secret value.
type Provider interface {
	Resolve(target string) (string, error)

	// Origin names the source a resolved value is recorded with.
	Origin() Origin
}

// FileProvider reads a secret from a local file, as written by an agent, a CSI driver or a mounted Kubernetes
// secret. Symbolic links are followed, because mounted secrets are links into a versioned directory.
type FileProvider struct{}

// NewFileProvider returns the file provider.
func NewFileProvider() FileProvider {
	return FileProvider{}
}

// Origin reports that the file provider delivers file references.
func (FileProvider) Origin() Origin {
	return OriginFile
}

// Resolve reads the file and removes one trailing newline. Errors never repeat the path or the content, so
// they are safe in reload results; the configuration path that holds the reference identifies it.
func (FileProvider) Resolve(target string) (string, error) {
	if !filepath.IsAbs(target) {
		return "", ErrRelativePath
	}

	raw, err := readBoundedFile(target)
	if err != nil {
		return "", err
	}

	defer clear(raw)

	value := trimOneNewline(raw)
	if len(value) == 0 {
		return "", ErrEmptySecret
	}

	return string(value), nil
}

// readBoundedFile opens one regular file and reads at most MaxFileBytes of it. The open does not block, so a named
// pipe without a writer is refused by the regular-file check instead of stalling the caller; for a regular file
// O_NONBLOCK changes nothing. Symbolic links are followed, as mounted Kubernetes secrets need.
func readBoundedFile(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, classifyOpenError(err)
	}

	defer func() {
		_ = file.Close()
	}()

	info, err := file.Stat()
	if err != nil {
		return nil, errReadFailed
	}

	if !info.Mode().IsRegular() {
		return nil, ErrNotRegularFile
	}

	raw, err := io.ReadAll(io.LimitReader(file, MaxFileBytes+1))
	if err != nil {
		clear(raw)

		return nil, errReadFailed
	}

	if len(raw) > MaxFileBytes {
		clear(raw)

		return nil, ErrFileTooLarge
	}

	return raw, nil
}

// classifyOpenError maps an open failure to a path-free error.
func classifyOpenError(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ErrFileMissing
	case errors.Is(err, fs.ErrPermission):
		return ErrFileUnreadable
	default:
		return errReadFailed
	}
}

// trimOneNewline removes one trailing "\n" or "\r\n". Editors and `echo` append one; several secret
// validators reject whitespace.
func trimOneNewline(raw []byte) []byte {
	if trimmed, ok := bytes.CutSuffix(raw, []byte("\r\n")); ok {
		return trimmed
	}

	trimmed, _ := bytes.CutSuffix(raw, []byte("\n"))

	return trimmed
}
