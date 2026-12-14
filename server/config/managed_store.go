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
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/managedstore"
	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	defaultEtcdStartTimeout = 2 * time.Minute

	etcdSchemeHTTP      = "http"
	etcdSchemeHTTPS     = "https"
	etcdSchemeSeparator = "://"

	pathEtcd          = "storage.etcd"
	pathEtcdEndpoints = pathEtcd + ".endpoints"
)

// EtcdSection configures the etcd cluster that holds managed resources. It is bootstrap configuration: the
// process needs it to reach the store, so it comes from the local file and the environment only and changes
// with a restart. Managed resources are on when endpoints are set.
type EtcdSection struct {
	Password       secret.Value  `mapstructure:"password" validate:"omitempty"`
	TLS            TLS           `mapstructure:"tls" validate:"omitempty"`
	Endpoints      []string      `mapstructure:"endpoints" validate:"omitempty,dive,printascii,excludesall= "`
	Root           string        `mapstructure:"root" validate:"omitempty,printascii"`
	Username       string        `mapstructure:"username" validate:"omitempty,printascii,excludesall= "`
	DialTimeout    time.Duration `mapstructure:"dial_timeout" validate:"omitempty,gt=0,max=1m"`
	RequestTimeout time.Duration `mapstructure:"request_timeout" validate:"omitempty,gt=0,max=1m"`
	StartTimeout   time.Duration `mapstructure:"start_timeout" validate:"omitempty,gt=0,max=1h"`
}

// GetEtcd returns the etcd configuration; the empty section leaves managed resources off.
func (f *FileSettings) GetEtcd() *EtcdSection {
	if f == nil || f.Storage == nil {
		return &EtcdSection{}
	}

	return &f.Storage.Etcd
}

// etcdSectionProvider is a configuration that carries the etcd section, which only the file settings do.
type etcdSectionProvider interface {
	GetEtcd() *EtcdSection
}

// EtcdSectionOf returns the etcd section of a configuration. A configuration that carries none, such as a test
// double, yields the empty section, which leaves managed resources off.
func EtcdSectionOf(configured File) *EtcdSection {
	if provider, ok := configured.(etcdSectionProvider); ok {
		return provider.GetEtcd()
	}

	return &EtcdSection{}
}

// IsEnabled reports whether an etcd cluster is configured, which turns managed resources on.
func (s *EtcdSection) IsEnabled() bool {
	return s != nil && len(s.Endpoints) > 0
}

// GetEndpoints returns the client URLs of the cluster members.
func (s *EtcdSection) GetEndpoints() []string {
	if s == nil {
		return nil
	}

	return append([]string(nil), s.Endpoints...)
}

// GetRoot returns the key prefix of the installation in its normalized form.
func (s *EtcdSection) GetRoot() string {
	if s == nil {
		return managedstore.DefaultRoot
	}

	root, err := managedstore.NormalizeRoot(s.Root)
	if err != nil {
		return managedstore.DefaultRoot
	}

	return root
}

// GetUsername returns the etcd user; empty when the cluster needs none.
func (s *EtcdSection) GetUsername() string {
	if s == nil {
		return ""
	}

	return s.Username
}

// GetPassword returns the password of the etcd user.
func (s *EtcdSection) GetPassword() secret.Value {
	if s == nil {
		return secret.Value{}
	}

	return s.Password
}

// GetTLS returns the transport settings of the connection.
func (s *EtcdSection) GetTLS() *TLS {
	if s == nil {
		return &TLS{}
	}

	return &s.TLS
}

// GetDialTimeout returns the time budget of one connection attempt.
func (s *EtcdSection) GetDialTimeout() time.Duration {
	if s == nil || s.DialTimeout <= 0 {
		return managedstore.DefaultDialTimeout
	}

	return s.DialTimeout
}

// GetRequestTimeout returns the time budget of one read or write.
func (s *EtcdSection) GetRequestTimeout() time.Duration {
	if s == nil || s.RequestTimeout <= 0 {
		return managedstore.DefaultRequestTimeout
	}

	return s.RequestTimeout
}

// GetStartTimeout returns how long a starting instance waits for its first complete read of the store before it
// gives up.
func (s *EtcdSection) GetStartTimeout() time.Duration {
	if s == nil || s.StartTimeout <= 0 {
		return defaultEtcdStartTimeout
	}

	return s.StartTimeout
}

// isConfigured reports whether any setting of the section is present.
func (s *EtcdSection) isConfigured() bool {
	return len(s.Endpoints) > 0 || s.Root != "" || s.Username != "" || !s.Password.IsZero() || s.TLS.isConfigured() ||
		s.DialTimeout != 0 || s.RequestTimeout != 0 || s.StartTimeout != 0
}

// validateEtcd checks the connection settings of the managed resource store. Settings without endpoints are an
// error, because they would leave the feature off without a word.
func (f *FileSettings) validateEtcd() error {
	section := f.GetEtcd()
	if !section.IsEnabled() {
		if section.isConfigured() {
			return fmt.Errorf("%s is required when %s is configured", pathEtcdEndpoints, pathEtcd)
		}

		return nil
	}

	if err := section.validateEndpoints(); err != nil {
		return err
	}

	if !section.TLS.IsEnabled() && section.TLS.isConfigured() {
		return fmt.Errorf("%s.tls has settings, but %s.tls.enabled is not set; the connection would not use them", pathEtcd, pathEtcd)
	}

	if _, err := managedstore.NormalizeRoot(section.Root); err != nil {
		return fmt.Errorf("%s.root: %w", pathEtcd, err)
	}

	if (section.Username == "") != section.Password.IsZero() {
		return fmt.Errorf("%s.username and %s.password must be set together", pathEtcd, pathEtcd)
	}

	return nil
}

// UsesTLS reports whether the connection to the cluster is encrypted: the section turns TLS on, or its
// endpoints are https URLs, which the client then verifies against the trust anchors of the system.
func (s *EtcdSection) UsesTLS() bool {
	if s == nil || len(s.Endpoints) == 0 {
		return false
	}

	return s.TLS.IsEnabled() || etcdEndpointScheme(s.Endpoints[0]) == etcdSchemeHTTPS
}

// validateEndpoints checks every endpoint and that all of them have one form. The etcd client takes the
// transport of all members from the first endpoint, so a mixed list would decide encryption by its order.
func (s *EtcdSection) validateEndpoints() error {
	for position, endpoint := range s.Endpoints {
		name := fmt.Sprintf("%s[%d]", pathEtcdEndpoints, position)

		if err := validateEtcdEndpoint(endpoint); err != nil {
			return fmt.Errorf("%s %w", name, err)
		}

		if etcdEndpointScheme(endpoint) != etcdEndpointScheme(s.Endpoints[0]) {
			return fmt.Errorf("%s must all have one form: host:port, http:// or https://", pathEtcdEndpoints)
		}

		if s.TLS.IsEnabled() && etcdEndpointScheme(endpoint) == etcdSchemeHTTP {
			return fmt.Errorf("%s is a plain http endpoint, but %s.tls is enabled", name, pathEtcd)
		}
	}

	return nil
}

// etcdEndpointScheme returns the scheme of an endpoint, and the empty string for the host:port form.
func etcdEndpointScheme(endpoint string) string {
	scheme, _, found := strings.Cut(endpoint, etcdSchemeSeparator)
	if !found {
		return ""
	}

	return scheme
}

// errEtcdEndpointForm describes the accepted forms of an endpoint. It does not repeat the endpoint, which may
// carry credentials by mistake; the caller names its position.
var errEtcdEndpointForm = errors.New("must be host:port or an http(s) URL with a port and without a path, a user or a fragment")

// validateEtcdEndpoint accepts "host:port" and http or https URLs with a host and a port and nothing else.
func validateEtcdEndpoint(endpoint string) error {
	address := endpoint

	if strings.Contains(endpoint, etcdSchemeSeparator) {
		host, err := etcdURLHost(endpoint)
		if err != nil {
			return err
		}

		address = host
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return errEtcdEndpointForm
	}

	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		return errEtcdEndpointForm
	}

	return nil
}

// etcdURLHost returns the host and port of an endpoint in URL form and refuses a URL that carries more.
func etcdURLHost(endpoint string) (string, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != etcdSchemeHTTP && parsed.Scheme != etcdSchemeHTTPS) {
		return "", errEtcdEndpointForm
	}

	if strings.Trim(parsed.Path, "/") != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return "", errEtcdEndpointForm
	}

	return parsed.Host, nil
}
