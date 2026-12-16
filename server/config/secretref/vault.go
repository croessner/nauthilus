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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	// SchemeVault names the provider that reads a key of a KV v2 secret from HashiCorp Vault or OpenBao.
	SchemeVault = "vault"

	// maxVaultResponseBytes bounds one answer of the server; a KV secret is small.
	maxVaultResponseBytes = 1 << 20

	vaultTokenHeader     = "X-Vault-Token"
	vaultNamespaceHeader = "X-Vault-Namespace"
	vaultTargetKeySep    = "#"
	vaultKVDataSegment   = "data"
)

var (
	// ErrVaultTarget reports a reference that is not <mount>/data/<secret>#<key> with a clean relative path.
	ErrVaultTarget = errors.New("the reference is not <KV v2 API path>#<key>, such as secret/data/app#password")

	// ErrVaultRevocation reports a token the server did not revoke; it expires with the TTL of its role.
	ErrVaultRevocation = errors.New("the server did not revoke the token of the load")

	// ErrVaultSecretMissing reports a path without a current secret version.
	ErrVaultSecretMissing = errors.New("the secret does not exist")

	// ErrVaultKeyMissing reports a secret without the referenced key.
	ErrVaultKeyMissing = errors.New("the key does not exist in the secret")

	// ErrVaultValueNotText reports a key whose value is no string.
	ErrVaultValueNotText = errors.New("the value of the key is not a string")

	// ErrVaultDenied reports a read the token may not make.
	ErrVaultDenied = errors.New("the server denied access to the secret")

	// ErrVaultLoginRefused reports a login the server refused.
	ErrVaultLoginRefused = errors.New("the server refused the login")

	// ErrVaultUnreachable reports a request that got no answer. The transport error is left out, because it
	// names the address and the request path.
	ErrVaultUnreachable = errors.New("the server cannot be reached")

	// errVaultResponse reports an answer that is not the documented JSON.
	errVaultResponse = errors.New("the server answered with an unexpected response")
)

// VaultAuth produces the login request of one Vault auth method.
type VaultAuth interface {
	// loginRequest returns the mount of the auth method and the JSON body of its login.
	loginRequest() (string, map[string]string, error)
}

// AppRoleAuth logs in with a role ID and a secret ID.
type AppRoleAuth struct {
	SecretID secret.Value
	Mount    string
	RoleID   string
}

// loginRequest returns the AppRole login body.
func (a AppRoleAuth) loginRequest() (string, map[string]string, error) {
	var secretID string

	a.SecretID.WithString(func(value string) { secretID = strings.Clone(value) })

	return a.Mount, map[string]string{"role_id": a.RoleID, "secret_id": secretID}, nil
}

// KubernetesAuth logs in with the service account token of the pod.
type KubernetesAuth struct {
	Mount     string
	Role      string
	TokenFile string
}

// loginRequest reads the service account token, which the kubelet rotates, at every login.
func (a KubernetesAuth) loginRequest() (string, map[string]string, error) {
	token, err := NewFileProvider().Resolve(a.TokenFile)
	if err != nil {
		return "", nil, fmt.Errorf("service account token: %w", err)
	}

	return a.Mount, map[string]string{"role": a.Role, "jwt": token}, nil
}

// VaultConfig configures one Vault provider. HTTPClient carries the TLS settings and the request timeout.
type VaultConfig struct {
	HTTPClient *http.Client
	Auth       VaultAuth
	Address    string
	Namespace  string
}

// VaultProvider resolves ${vault:path#key} references for one load of the configuration. It logs in at the first
// reference, reads every path once, and Close revokes the token, so that no token outlives the load.
type VaultProvider struct {
	reads    map[string]map[string]any
	loginErr error
	config   VaultConfig
	token    secret.Value
	loggedIn bool
}

// NewVaultProvider returns a provider that has not contacted the server yet. Its client follows no redirect,
// because the client would send the token header to the new address.
func NewVaultProvider(config VaultConfig) *VaultProvider {
	client := http.Client{}
	if config.HTTPClient != nil {
		client = *config.HTTPClient
	}

	client.CheckRedirect = refuseRedirect
	config.HTTPClient = &client
	config.Address = strings.TrimRight(config.Address, "/")

	return &VaultProvider{config: config, reads: make(map[string]map[string]any)}
}

// Origin reports that the provider delivers Vault references.
func (*VaultProvider) Origin() Origin {
	return OriginVault
}

// Resolve returns the string value of one key of a KV v2 secret. Errors never repeat the path, the key or what
// the server said; the configuration path that holds the reference identifies it.
func (p *VaultProvider) Resolve(target string) (string, error) {
	path, key, err := parseVaultTarget(target)
	if err != nil {
		return "", err
	}

	data, err := p.read(path)
	if err != nil {
		return "", err
	}

	value, exists := data[key]
	if !exists {
		return "", ErrVaultKeyMissing
	}

	text, isText := value.(string)
	if !isText {
		return "", ErrVaultValueNotText
	}

	if text == "" {
		return "", ErrEmptySecret
	}

	return text, nil
}

// Close revokes the token of the load and forgets what the load read. A failed revocation is reported but is no
// error of the load: the token then expires with the TTL of its role.
func (p *VaultProvider) Close() error {
	if p == nil || !p.loggedIn || p.token.IsZero() {
		return nil
	}

	response, err := p.send(http.MethodPost, "auth/token/revoke-self", nil)

	p.token = secret.Value{}
	p.reads = make(map[string]map[string]any)

	if err != nil {
		return fmt.Errorf("%w: %w", ErrVaultRevocation, err)
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxVaultResponseBytes))
	_ = response.Body.Close()

	if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrVaultRevocation, response.StatusCode)
	}

	return nil
}

// read returns the data of one KV v2 secret, from the server at its first use in this load.
func (p *VaultProvider) read(path string) (map[string]any, error) {
	if data, cached := p.reads[path]; cached {
		return data, nil
	}

	if err := p.login(); err != nil {
		return nil, err
	}

	response, err := p.send(http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var body struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}

	if err = decodeVaultResponse(response, &body, readStatusError); err != nil {
		return nil, err
	}

	if body.Data.Data == nil {
		return nil, ErrVaultSecretMissing
	}

	p.reads[path] = body.Data.Data

	return body.Data.Data, nil
}

// login authenticates once per provider; a refused login is remembered, so later references fail at once.
func (p *VaultProvider) login() error {
	if p.loggedIn || p.loginErr != nil {
		return p.loginErr
	}

	p.loginErr = p.authenticate()
	p.loggedIn = p.loginErr == nil

	return p.loginErr
}

// authenticate sends the login of the configured auth method and keeps the client token.
func (p *VaultProvider) authenticate() error {
	if p.config.Auth == nil {
		return ErrVaultLoginRefused
	}

	mount, payload, err := p.config.Auth.loginRequest()
	if err != nil {
		return err
	}

	encoded, err := json.Marshal(payload)
	clear(payload)

	if err != nil {
		return errVaultResponse
	}

	defer clear(encoded)

	response, err := p.send(http.MethodPost, "auth/"+mount+"/login", encoded)
	if err != nil {
		return err
	}

	var body struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}

	if err = decodeVaultResponse(response, &body, loginStatusError); err != nil {
		return err
	}

	if body.Auth.ClientToken == "" {
		return errVaultResponse
	}

	p.token = secret.New(body.Auth.ClientToken)

	return nil
}

// send makes one request below /v1/ with the token and the namespace of the provider.
func (p *VaultProvider) send(method string, path string, payload []byte) (*http.Response, error) {
	endpoint := p.config.Address + "/v1/" + escapeVaultPath(path)

	request, err := http.NewRequest(method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, ErrVaultUnreachable
	}

	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}

	if p.config.Namespace != "" {
		request.Header.Set(vaultNamespaceHeader, p.config.Namespace)
	}

	p.token.WithString(func(token string) { request.Header.Set(vaultTokenHeader, token) })

	response, err := p.config.HTTPClient.Do(request)
	if err != nil {
		return nil, ErrVaultUnreachable
	}

	return response, nil
}

// decodeVaultResponse decodes a 200 answer into target and maps every other status with statusError. The body
// of an error answer is discarded unread beyond the bound, because it can name the path.
func decodeVaultResponse(response *http.Response, target any, statusError func(int) error) error {
	defer func() {
		_ = response.Body.Close()
	}()

	limited := io.LimitReader(response.Body, maxVaultResponseBytes+1)

	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, limited)

		return statusError(response.StatusCode)
	}

	raw, err := io.ReadAll(limited)
	defer clear(raw)

	if err != nil || len(raw) > maxVaultResponseBytes {
		return errVaultResponse
	}

	if err = json.Unmarshal(raw, target); err != nil {
		return errVaultResponse
	}

	return nil
}

// readStatusError maps the status of a failed KV read.
func readStatusError(status int) error {
	switch status {
	case http.StatusNotFound:
		return ErrVaultSecretMissing
	case http.StatusForbidden:
		return ErrVaultDenied
	default:
		return fmt.Errorf("the server answered the read with status %d", status)
	}
}

// loginStatusError maps the status of a failed login.
func loginStatusError(status int) error {
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		return ErrVaultLoginRefused
	default:
		return fmt.Errorf("the server answered the login with status %d", status)
	}
}

// refuseRedirect keeps the redirect answer, which the caller then reports as an unexpected status.
func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// parseVaultTarget splits path#key and refuses a path that is absolute, empty, has empty or dot segments, carries
// a query, or lacks the shape of a KV v2 data path: a mount, the data segment and a secret name. It checks the
// syntax only; the Vault policy of the role decides which endpoints the token reads.
func parseVaultTarget(target string) (string, string, error) {
	separator := strings.LastIndex(target, vaultTargetKeySep)
	if separator <= 0 || separator == len(target)-1 {
		return "", "", ErrVaultTarget
	}

	path, key := target[:separator], target[separator+1:]
	if strings.ContainsAny(path, "?#") || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") {
		return "", "", ErrVaultTarget
	}

	segments := strings.Split(path, "/")
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", "", ErrVaultTarget
		}
	}

	if !slices.Contains(segments[1:max(len(segments)-1, 1)], vaultKVDataSegment) {
		return "", "", ErrVaultTarget
	}

	return path, key, nil
}

// escapeVaultPath escapes every segment of a request path.
func escapeVaultPath(path string) string {
	segments := strings.Split(path, "/")
	for index := range segments {
		segments[index] = url.PathEscape(segments[index])
	}

	return strings.Join(segments, "/")
}
