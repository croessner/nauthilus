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

// Package vaulttest runs a small fake of the API that HashiCorp Vault and OpenBao share: the AppRole and Kubernetes
// logins, KV v2 reads and token revocation. Tests of the Vault secret provider use it.
package vaulttest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Credentials the fake server accepts.
const (
	Token          = "hvs.fake-client-token"
	RoleID         = "fake-role-id"
	SecretID       = "fake-secret-id"
	JWT            = "fake.service-account.jwt"
	KubernetesRole = "nauthilus"
)

// dataKey is the member that wraps a KV v2 answer and, inside it, the secret.
const dataKey = "data"

// Server is a running fake that records what it was asked.
type Server struct {
	secrets   map[string]map[string]any
	requests  map[string]int
	URL       string
	namespace string
	mu        sync.Mutex
	revoked   bool
}

// New starts a fake server without secrets; the test closes it at its end.
func New(t testing.TB) *Server {
	t.Helper()

	server := &Server{secrets: make(map[string]map[string]any), requests: make(map[string]int)}
	httpServer := httptest.NewServer(server)
	t.Cleanup(httpServer.Close)

	server.URL = httpServer.URL

	return server
}

// Put stores the data of one KV v2 secret under its API path, such as secret/data/app.
func (s *Server) Put(path string, data map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.secrets[path] = data
}

// Count returns how often the server saw one request, written as "<method> <path below /v1/>".
func (s *Server) Count(request string) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.requests[request]
}

// Revoked reports whether a token was revoked.
func (s *Server) Revoked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.revoked
}

// Namespace returns the namespace header of the last request.
func (s *Server) Namespace() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.namespace
}

// ServeHTTP dispatches one request.
func (s *Server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	path := strings.TrimPrefix(request.URL.Path, "/v1/")
	s.requests[request.Method+" "+path]++
	s.namespace = request.Header.Get("X-Vault-Namespace")

	switch {
	case request.Method == http.MethodPost && strings.HasSuffix(path, "/login"):
		serveLogin(writer, request)
	case request.Header.Get("X-Vault-Token") != Token:
		writer.WriteHeader(http.StatusForbidden)
	case request.Method == http.MethodPost && path == "auth/token/revoke-self":
		s.revoked = true

		writer.WriteHeader(http.StatusNoContent)
	case request.Method == http.MethodGet:
		s.serveRead(writer, path)
	default:
		writer.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// serveLogin accepts the fake AppRole or Kubernetes credentials; a refusal names the request path, as real
// servers name what failed.
func serveLogin(writer http.ResponseWriter, request *http.Request) {
	var body map[string]string

	_ = json.NewDecoder(request.Body).Decode(&body)

	approle := body["role_id"] == RoleID && body["secret_id"] == SecretID
	kubernetes := body["role"] == KubernetesRole && body["jwt"] == JWT

	if !approle && !kubernetes {
		writer.WriteHeader(http.StatusBadRequest)
		_, _ = writer.Write([]byte(`{"errors":["invalid role or secret ID for ` + request.URL.Path + `"]}`))

		return
	}

	_ = json.NewEncoder(writer).Encode(map[string]any{"auth": map[string]any{"client_token": Token}})
}

// serveRead answers a KV v2 read; a missing secret answers 404 with a body that names the path.
func (s *Server) serveRead(writer http.ResponseWriter, path string) {
	data, exists := s.secrets[path]
	if !exists {
		writer.WriteHeader(http.StatusNotFound)
		_, _ = writer.Write([]byte(`{"errors":["no secret at ` + path + `"]}`))

		return
	}

	_ = json.NewEncoder(writer).Encode(map[string]any{dataKey: map[string]any{dataKey: data, "metadata": map[string]any{}}})
}
