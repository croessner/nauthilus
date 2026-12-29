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

package config

import (
	"bytes"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	"github.com/croessner/nauthilus/v4/server/config/policyconfig"
	"github.com/croessner/nauthilus/v4/server/config/secretref"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/log"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/secret"

	"github.com/go-playground/validator/v10"
	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

// The configuration file is briefly documented in the markdown file Configuration-FileSettings.md.

// file holds the currently active configuration.
//
// It is stored in an atomic container to allow safe concurrent readers while the configuration
// is being reloaded.
var file atomic.Value // stores File

// fileLoaded indicates whether a configuration has been loaded.
//
// We cannot store a nil interface value in atomic.Value, so we track the loaded state separately.
var fileLoaded atomic.Bool

// activeFileSource projects the config view from the atomic runtime generation after boot.
var activeFileSource atomic.Value // stores func() File

var activeFileSourceBound atomic.Bool

// ErrIndependentConfigPublication rejects config-only reload after generation ownership.
var ErrIndependentConfigPublication = stderrors.New("configuration publication requires the runtime generation coordinator")

// ConfigFilePath stores the path to the configuration file specified via the -config flag
var ConfigFilePath string

// ConfigFileType stores the config format specified via the -config-format flag.
// Defaults to yaml when not set.
var ConfigFileType = "yaml"

// GetFile returns the loaded FileSettings configuration instance.
func GetFile() File {
	if sourceValue := activeFileSource.Load(); sourceValue != nil {
		if active := sourceValue.(func() File)(); active != nil {
			return active
		}
	}

	if !fileLoaded.Load() {
		panic("FileSettings not loaded")
	}

	v := file.Load()
	if v == nil {
		panic("FileSettings not loaded")
	}

	return v.(File)
}

// IsFileLoaded reports whether a FileSettings configuration has been loaded.
func IsFileLoaded() bool {
	if sourceValue := activeFileSource.Load(); sourceValue != nil && sourceValue.(func() File)() != nil {
		return true
	}

	return fileLoaded.Load()
}

// BindActiveFileSource installs the read-only config projection over atomic server state.
func BindActiveFileSource(source func() File) error {
	if source == nil {
		return fmt.Errorf("active config source is nil")
	}

	if !activeFileSourceBound.CompareAndSwap(false, true) {
		return fmt.Errorf("active config source is already bound")
	}

	activeFileSource.Store(source)

	return nil
}

// ReleaseActiveFileSource lets a later runtime bind its own config projection after the current one has
// stopped. The projection itself stays installed, so reads during the rest of the shutdown still see the last
// active configuration instead of falling back to the boot file.
func ReleaseActiveFileSource() {
	activeFileSourceBound.Store(false)
}

// SetTestFile sets the global `file` variable to the provided `testFile` implementing the `File` interface.
func SetTestFile(testFile File) {
	if testFile == nil {
		fileLoaded.Store(false)

		return
	}

	file.Store(testFile)
	fileLoaded.Store(true)
}

// GetterHandler is an interface that provides methods to retrieve configuration and protocol information.
type GetterHandler interface {
	// GetConfig retrieves the configuration associated with the implementing object or returns nil if unavailable.
	GetConfig() any

	// GetProtocols retrieves protocol configurations associated with the implementing object or returns nil if unavailable.
	GetProtocols() any
}

// File represents an interface encapsulating various methods for configuration, file handling, and related operations.
type File interface {
	/*
		General file handling methods
	*/

	// HandleFile processes the configuration file.
	HandleFile() error

	// GetConfigFileAsJSON returns the configuration file contents as a JSON-formatted string. An error is returned if conversion fails.
	GetConfigFileAsJSON() ([]byte, error)

	/*
		Lua-related methods
	*/

	// HaveLuaHooks checks if Lua hooks are being used.
	HaveLuaHooks() bool

	// HaveLuaInit checks if a Lua initialization script exists.
	HaveLuaInit() bool

	// HaveLua checks if Lua-based configuration in general is available.
	HaveLua() bool

	// HaveLuaBackend returns a boolean indicating whether a Lua backend is available in the current configuration.
	HaveLuaBackend() bool

	// GetLuaInitScriptPath returns the path to the Lua initialization script.
	GetLuaInitScriptPath() string

	// GetLuaInitScriptPaths returns all paths to Lua initialization scripts.
	GetLuaInitScriptPaths() []string

	// GetLuaPackagePath retrieves the Lua package path from the configuration.
	GetLuaPackagePath() string

	// GetLuaNumberOfWorkers returns the number of Lua workers configured for handling Lua scripts.
	GetLuaNumberOfWorkers() int

	// GetLuaActionNumberOfWorkers returns the number of Lua Action workers.
	GetLuaActionNumberOfWorkers() int

	// GetLuaEnvironmentSourceVMPoolSize returns the VM pool size for Lua environment sources.
	GetLuaEnvironmentSourceVMPoolSize() int

	// GetLuaSubjectSourceVMPoolSize returns the VM pool size for Lua subject sources.
	GetLuaSubjectSourceVMPoolSize() int

	// GetLuaHookVMPoolSize returns the VM pool size for Lua hooks.
	GetLuaHookVMPoolSize() int

	// GetLuaScriptPath returns the path to the Lua script.
	GetLuaScriptPath() string

	// GetLuaCacheFlushScriptPath returns the path to the Lua cache flush script.
	GetLuaCacheFlushScriptPath() string

	// GetLuaSearchProtocol retrieves the Lua search protocol for a given protocol name.
	GetLuaSearchProtocol(protocol string, backendName string) (*LuaSearchProtocol, error)

	// GetLuaOptionalBackends retrieves a map of Lua configurations for optional backends, indexed by their names.
	GetLuaOptionalBackends() map[string]*LuaConf

	/*
		LDAP-related methods
	*/

	// HaveLDAPBackend checks if an LDAP backend is being used.
	HaveLDAPBackend() bool

	// LDAPHavePoolOnly checks whether LDAP connections are only handled via a pool.
	LDAPHavePoolOnly(backendName string) bool

	// GetLDAPConfigLookupPoolSize returns the pool size for LDAP lookups.
	GetLDAPConfigLookupPoolSize() int

	// GetLDAPConfigAuthPoolSize returns the pool size for LDAP authentication.
	GetLDAPConfigAuthPoolSize() int

	// GetLDAPConfigConnectAbortTimeout retrieves the timeout duration for aborting LDAP connect attempts.
	GetLDAPConfigConnectAbortTimeout() time.Duration

	// GetLDAPConfigLookupIdlePoolSize retrieves the idle pool size for LDAP lookups.
	GetLDAPConfigLookupIdlePoolSize() int

	// GetLDAPConfigAuthIdlePoolSize retrieves the idle pool size for LDAP authentication.
	GetLDAPConfigAuthIdlePoolSize() int

	// GetLDAPConfigBindDN returns the Bind DN for LDAP.
	GetLDAPConfigBindDN() string

	// GetLDAPConfigBindPW retrieves the password for the LDAP bind.
	GetLDAPConfigBindPW() secret.Value

	// GetLDAPConfigEncryptionSecret retrieves the encryption secret for LDAP.
	GetLDAPConfigEncryptionSecret() secret.Value

	// GetLDAPConfigTLSCAFile returns the TLS CA file for LDAP.
	GetLDAPConfigTLSCAFile() string

	// GetLDAPConfigTLSClientCert retrieves the TLS client certificate for LDAP.
	GetLDAPConfigTLSClientCert() string

	// GetLDAPConfigTLSClientKey returns the TLS client key for LDAP.
	GetLDAPConfigTLSClientKey() string

	// GetLDAPConfigNumberOfWorkers returns the configured number of worker threads for LDAP processing.
	GetLDAPConfigNumberOfWorkers() int

	// GetLDAPConfigServerURIs retrieves a list of LDAP server URIs.
	GetLDAPConfigServerURIs() []string

	// GetLDAPConfigStartTLS indicates if StartTLS is enabled for LDAP.
	GetLDAPConfigStartTLS() bool

	// GetLDAPConfigTLSSkipVerify checks whether TLS verification for LDAP is skipped.
	GetLDAPConfigTLSSkipVerify() bool

	// GetLDAPConfigSASLExternal checks if SASL External is configured for LDAP.
	GetLDAPConfigSASLExternal() bool

	// GetLDAPSearchProtocol retrieves the LDAP search protocol for a given protocol name.
	GetLDAPSearchProtocol(protocol string, poolName string) (*LDAPSearchProtocol, error)

	// GetLDAPOptionalPools returns a map of optional LDAP pool configurations, indexed by their respective keys.
	GetLDAPOptionalPools() map[string]*LDAPConf

	/*
		Backend server-related methods
	*/

	// GetBackendServers returns a list of backend servers.
	GetBackendServers() []*BackendServer

	// GetBackendServerMonitoring provides the configuration and status of server monitoring.
	GetBackendServerMonitoring() *BackendServerMonitoring

	/*
		RuntimeModules and options
	*/

	// HasRuntimeModule checks whether a specific runtimeModule is available.
	HasRuntimeModule(runtimeModule string) bool

	// ShouldRunControl checks if a given runtimeModule is enabled and should be executed in the current auth context (noAuth).
	ShouldRunControl(runtimeModule string, noAuth bool) bool

	/*
		Authentication and security methods
	*/

	// GetClientHost returns the client's hostname.
	GetClientHost() string

	// GetOIDCCID returns the OpenID Connect Client ID as a string.
	GetOIDCCID() string

	// GetClientIP retrieves the client's IP address.
	GetClientIP() string

	// GetClientPort returns the client's port.
	GetClientPort() string

	// GetClientID retrieves the client's ID.
	GetClientID() string

	// GetExternalSessionID retrieves the upstream session ID header name.
	GetExternalSessionID() string

	// GetUsername returns the username of the currently authenticated user.
	GetUsername() string

	// GetPassword retrieves the user's password.
	GetPassword() string

	// GetPasswordEncoded returns the encoded password.
	GetPasswordEncoded() string

	// GetLoginAttempt retrieves the current login attempt.
	GetLoginAttempt() string

	// GetAuthMethod provides the authentication method used.
	GetAuthMethod() string

	/*
		Network-related methods
	*/

	// GetLocalIP returns the local IP address.
	GetLocalIP() string

	// GetLocalPort retrieves the local port.
	GetLocalPort() string

	/*
		Protocol and rules
	*/

	// GetProtocol returns the protocol as a string, typically used to retrieve and determine the communication protocol in use.
	GetProtocol() string

	// GetAllProtocols returns all available protocols.
	GetAllProtocols() []string

	// GetBruteForceRules retrieves the brute force protection rules.
	GetBruteForceRules() []BruteForceRule

	/*
		Configuration and section retrievers
	*/

	// GetServer retrieves the server section of the configuration.
	GetServer() *ServerSection

	// GetRBLs retrieves the Realtime Block Lists (RBL).
	GetRBLs() *RBLSection

	// GetClearTextList returns a list of clear-text entries configured for the application.
	GetClearTextList() []string

	// GetRelayDomains retrieves the relay domains configuration section of the file.
	GetRelayDomains() *RelayDomainsSection

	// GetBruteForce retrieves the BruteForceSection configuration, containing brute force protection rules and settings.
	GetBruteForce() *BruteForceSection

	// GetLua retrieves the LuaSection from the configuration, containing actions, environment sources, subject sources, hooks, and related config.
	GetLua() *LuaSection

	// GetLDAP returns the LDAPSection object containing configuration and search definitions for LDAP operations.
	GetLDAP() *LDAPSection

	// GetIDP returns the IDPSection object containing configuration for the internal Identity Provider.
	GetIDP() *IDPSection

	// GetPlugins returns native plugin loader configuration.
	GetPlugins() *PluginsSection

	// GetPolicy returns the normalized unified policy configuration.
	GetPolicy() policyconfig.PolicyConfig
}

// FileSettings represents a comprehensive configuration structure utilized to manage server settings, blackhole lists, brute force,
// Lua scripting, OAuth2, LDAP, and other miscellaneous configurations. It includes synchronization via a mutex.
type FileSettings struct {
	artifactSnapshot atomic.Pointer[ArtifactSnapshot] `mapstructure:"-" validate:"-"`
	rawSettings      map[string]any                   `mapstructure:"-" validate:"-"`
	secretSources    *secretref.Provenance            `mapstructure:"-" validate:"-"`
	Runtime          *RuntimeSection                  `mapstructure:"runtime" validate:"omitempty"`
	Observability    *ObservabilitySection            `mapstructure:"observability" validate:"omitempty"`
	Storage          *StorageSection                  `mapstructure:"storage" validate:"omitempty"`
	Auth             *AuthSection                     `mapstructure:"auth" validate:"omitempty"`
	Identity         *IdentitySection                 `mapstructure:"identity" validate:"omitempty"`
	Plugins          *PluginsSection                  `mapstructure:"plugins" validate:"omitempty"`
	Tenancy          *TenancySection                  `mapstructure:"tenancy" validate:"omitempty"`
	Tenants          map[string]*TenantSection        `mapstructure:"tenants" validate:"omitempty,dive"`
	tenantSet        *TenantSet                       `mapstructure:"-" validate:"-"`
	Policy           policyconfig.PolicyConfig        `mapstructure:"policy" validate:"-"`

	Server                  *ServerSection           `mapstructure:"-" validate:"-"`
	RBLs                    *RBLSection              `mapstructure:"-" validate:"-"`
	ClearTextList           []string                 `mapstructure:"-" validate:"-"`
	RelayDomains            *RelayDomainsSection     `mapstructure:"-" validate:"-"`
	BackendServerMonitoring *BackendServerMonitoring `mapstructure:"-" validate:"-"`
	BruteForce              *BruteForceSection       `mapstructure:"-" validate:"-"`
	Lua                     *LuaSection              `mapstructure:"-" validate:"-"`
	LDAP                    *LDAPSection             `mapstructure:"-" validate:"-"`
	IDP                     *IDPSection              `mapstructure:"-" validate:"-"`
	Other                   map[string]any           `mapstructure:",remain"`
	Mu                      sync.Mutex               `mapstructure:"-"`
	developerMode           bool                     `mapstructure:"-" validate:"-"`
}

var _ File = (*FileSettings)(nil)

// ArtifactSnapshot returns the immutable candidate-bound artifact source, when sealed.
func (f *FileSettings) ArtifactSnapshot() *ArtifactSnapshot {
	if f == nil {
		return nil
	}

	return f.artifactSnapshot.Load()
}

// attachArtifactSnapshot installs exactly one immutable artifact source on this candidate.
func (f *FileSettings) attachArtifactSnapshot(snapshot *ArtifactSnapshot) *ArtifactSnapshot {
	if f == nil || snapshot == nil {
		return nil
	}

	if f.artifactSnapshot.CompareAndSwap(nil, snapshot) {
		return snapshot
	}

	snapshot.Release()

	return f.artifactSnapshot.Load()
}

// GetConfigFileAsJSON returns this loaded snapshot without consulting ambient configuration state.
func (f *FileSettings) GetConfigFileAsJSON() ([]byte, error) {
	f.Mu.Lock()
	defer f.Mu.Unlock()

	allSettings := f.rawSettings

	if allSettings == nil {
		allSettings = map[string]any{}
	}

	jsonBytes, err := json.Marshal(allSettings)

	return jsonBytes, err
}

// GetRBLs retrieves the RBLSection configuration from the FileSettings instance.
// Returns nil if the FileSettings instance is nil.
func (f *FileSettings) GetRBLs() *RBLSection {
	if f == nil {
		return &RBLSection{}
	}

	if f.RBLs == nil {
		f.materializeLegacySections()
	}

	return f.RBLs
}

// GetClearTextList retrieves a list of clear text strings from the FileSettings instance.
// Returns nil if the FileSettings instance is nil.
func (f *FileSettings) GetClearTextList() []string {
	if f == nil {
		return []string{}
	}

	if f.ClearTextList == nil {
		f.materializeLegacySections()
	}

	return f.ClearTextList
}

// GetRelayDomains retrieves the RelayDomainsSection from the FileSettings. Returns nil if the FileSettings is nil.
func (f *FileSettings) GetRelayDomains() *RelayDomainsSection {
	if f == nil {
		return &RelayDomainsSection{}
	}

	if f.RelayDomains == nil {
		f.materializeLegacySections()
	}

	return f.RelayDomains
}

// GetBruteForce returns the BruteForceSection associated with the FileSettings instance. Returns nil if the instance is nil.
func (f *FileSettings) GetBruteForce() *BruteForceSection {
	if f == nil {
		return &BruteForceSection{}
	}

	if f.BruteForce == nil {
		f.materializeLegacySections()
	}

	return f.BruteForce
}

// GetLua retrieves the LuaSection from the FileSettings instance.
// Returns nil if the FileSettings instance is nil.
func (f *FileSettings) GetLua() *LuaSection {
	if f == nil {
		return &LuaSection{}
	}

	if f.Lua == nil {
		f.materializeLegacySections()
	}

	return f.Lua
}

// GetLDAP retrieves the LDAPSection from the FileSettings instance. Returns nil if the FileSettings is nil.
func (f *FileSettings) GetLDAP() *LDAPSection {
	if f == nil {
		return &LDAPSection{}
	}

	if f.LDAP == nil {
		f.materializeLegacySections()
	}

	return f.LDAP
}

// GetPlugins returns the native plugin loader configuration.
func (f *FileSettings) GetPlugins() *PluginsSection {
	if f == nil || f.Plugins == nil {
		return &PluginsSection{}
	}

	return f.Plugins
}

// GetNauthilusAuthorityClients returns outbound authority client configs.
func (f *FileSettings) GetNauthilusAuthorityClients() map[string]*NauthilusAuthorityClientSection {
	if f == nil || f.Runtime == nil || f.Runtime.Clients.GRPC.NauthilusAuthorities == nil {
		return map[string]*NauthilusAuthorityClientSection{}
	}

	return f.Runtime.Clients.GRPC.NauthilusAuthorities
}

// GetNauthilusAuthorityClient returns one outbound authority client config by name.
func (f *FileSettings) GetNauthilusAuthorityClient(name string) (*NauthilusAuthorityClientSection, bool) {
	clients := f.GetNauthilusAuthorityClients()
	client, ok := clients[name]

	return client, ok
}

// GetRemoteBackend returns one remote backend config by name.
func (f *FileSettings) GetRemoteBackend(name string) (*RemoteBackendSection, bool) {
	if f == nil || f.Auth == nil || f.Auth.Backends.Remote == nil {
		return nil, false
	}

	if definitions.IsDefaultBackendName(name) {
		name = RemoteBackendDefaultName
	}

	backend, ok := f.Auth.Backends.Remote[name]

	return backend, ok
}

// HaveRemoteBackend reports whether any remote backend is configured.
func (f *FileSettings) HaveRemoteBackend() bool {
	if f == nil || f.Auth == nil {
		return false
	}

	return len(f.Auth.Backends.Remote) > 0
}

/*
 * Backend server monitoring
 */

// GetBackendServerMonitoring is a method on the FileSettings struct.
// It returns the BackendServerMonitoring field from the FileSettings struct.
// Returns an empty BackendServerMonitoring if the FileSettings is nil or if the BackendServerMonitoring field is nil.
func (f *FileSettings) GetBackendServerMonitoring() *BackendServerMonitoring {
	if f == nil {
		return &BackendServerMonitoring{}
	}

	if f.BackendServerMonitoring == nil {
		f.materializeLegacySections()
	}

	if f.BackendServerMonitoring == nil {
		return &BackendServerMonitoring{}
	}

	return f.BackendServerMonitoring
}

// GetBackendServers retrieves the list of backend servers for the FileSettings instance or returns an empty list if none are configured.
func (f *FileSettings) GetBackendServers() []*BackendServer {
	if f == nil {
		return []*BackendServer{}
	}

	if f.GetBackendServerMonitoring() != nil {
		return f.GetBackendServerMonitoring().GetBackendServers()
	}

	return []*BackendServer{}
}

// GetBackendServer retrieves the first BackendServer that matches the specified protocol from the FileSettings's backend servers.
// Returns an empty BackendServer if no matching server is found or if the FileSettings object is nil.
func (f *FileSettings) GetBackendServer(protocol string) *BackendServer {
	if f == nil {
		return &BackendServer{}
	}

	for _, server := range f.GetBackendServers() {
		if server.GetProtocol() == protocol {
			return server
		}
	}

	return &BackendServer{}
}

/*
 * LDAP Config
 */

// GetLDAPConfigNumberOfWorkers retrieves the number of workers for the LDAP configuration. Defaults to a predefined value.
func (f *FileSettings) GetLDAPConfigNumberOfWorkers() int {
	if f == nil {
		return definitions.DefaultNumberOfWorkers
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return definitions.DefaultNumberOfWorkers
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetNumberOfWorkers()
	}

	return definitions.DefaultNumberOfWorkers
}

// GetLDAPConfigStartTLS determines if StartTLS is enabled for the LDAP configuration in the provided file.
// Returns false if the file or configuration is nil or not of type *LDAPConf.
func (f *FileSettings) GetLDAPConfigStartTLS() bool {
	if f == nil {
		return false
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return false
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.IsStartTLS()
	}

	return false
}

// GetLDAPConfigTLSSkipVerify retrieves the TLSSkipVerify value from the LDAP configuration in the file.
// Returns false if the file or configuration is nil or not of type *LDAPConf.
func (f *FileSettings) GetLDAPConfigTLSSkipVerify() bool {
	if f == nil {
		return false
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return false
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.IsTLSSkipVerify()
	}

	return false
}

// GetLDAPConfigSASLExternal checks if the LDAP configuration uses SASL External authentication and returns its status.
// It returns false if the FileSettings receiver or the LDAP configuration is nil, or if the type assertion fails.
func (f *FileSettings) GetLDAPConfigSASLExternal() bool {
	if f == nil {
		return false
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return false
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.IsSASLExternal()
	}

	return false
}

// GetLDAPConfigLookupIdlePoolSize returns the configured idle connection pool size for LDAP lookups or a default value if unset.
func (f *FileSettings) GetLDAPConfigLookupIdlePoolSize() int {
	if f == nil {
		return definitions.LDAPIdlePoolSize
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return definitions.LDAPIdlePoolSize
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetLookupIdlePoolSize()
	}

	return definitions.LDAPIdlePoolSize
}

// GetLDAPConfigAuthIdlePoolSize retrieves the authentication idle pool size for the LDAP configuration.
// It returns the default value if the configuration is nil or not properly set.
func (f *FileSettings) GetLDAPConfigAuthIdlePoolSize() int {
	if f == nil {
		return definitions.LDAPIdlePoolSize
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return definitions.LDAPIdlePoolSize
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetAuthIdlePoolSize()
	}

	return definitions.LDAPIdlePoolSize
}

// GetLDAPConfigLookupPoolSize returns the size of the LDAP lookup connection pool, or a default if no configuration exists.
func (f *FileSettings) GetLDAPConfigLookupPoolSize() int {
	if f == nil {
		return definitions.LDAPIdlePoolSize
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return definitions.LDAPIdlePoolSize
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetLookupPoolSize()
	}

	return definitions.LDAPIdlePoolSize
}

// GetLDAPConfigAuthPoolSize returns the authentication pool size configured for an LDAP backend or a default value if not set.
func (f *FileSettings) GetLDAPConfigAuthPoolSize() int {
	if f == nil {
		return definitions.LDAPIdlePoolSize
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return definitions.LDAPIdlePoolSize
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetAuthPoolSize()
	}

	return definitions.LDAPIdlePoolSize
}

// GetLDAPConfigConnectAbortTimeout retrieves the abort timeout duration from the LDAP configuration, or returns 0 if not applicable.
func (f *FileSettings) GetLDAPConfigConnectAbortTimeout() time.Duration {
	if f == nil {
		return 0
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return 0
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetConnectAbortTimeout()
	}

	return 0
}

// GetLDAPConfigBindDN returns the BindDN value from the LDAP configuration if available, otherwise it returns an empty string.
func (f *FileSettings) GetLDAPConfigBindDN() string {
	if f == nil {
		return ""
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return ""
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetBindDN()
	}

	return ""
}

// GetLDAPConfigBindPW retrieves the BindPW (bind password) from the LDAP configuration if available.
func (f *FileSettings) GetLDAPConfigBindPW() secret.Value {
	if f == nil {
		return secret.Value{}
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return secret.Value{}
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetBindPW()
	}

	return secret.Value{}
}

// GetLDAPConfigEncryptionSecret retrieves the encryption secret from the LDAP configuration if available.
func (f *FileSettings) GetLDAPConfigEncryptionSecret() secret.Value {
	if f == nil {
		return secret.Value{}
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return secret.Value{}
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetEncryptionSecret()
	}

	return secret.Value{}
}

// GetLDAPConfigTLSCAFile retrieves the TLS CA file for the LDAP configuration if available, returning an empty string if not.
func (f *FileSettings) GetLDAPConfigTLSCAFile() string {
	if f == nil {
		return ""
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return ""
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetTLSCAFile()
	}

	return ""
}

// GetLDAPConfigTLSClientCert retrieves the TLS client certificate for the LDAP configuration.
// Returns an empty string if the file or configuration is nil, or if the assertion of the config type fails.
func (f *FileSettings) GetLDAPConfigTLSClientCert() string {
	if f == nil {
		return ""
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return ""
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetTLSClientCert()
	}

	return ""
}

// GetLDAPConfigTLSClientKey retrieves the TLS client key for the LDAP configuration. Returns an empty string if not set.
func (f *FileSettings) GetLDAPConfigTLSClientKey() string {
	if f == nil {
		return ""
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return ""
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetTLSClientKey()
	}

	return ""
}

// GetLDAPConfigServerURIs retrieves the LDAP server URIs from the configuration or returns "ldap://localhost" as a default value.
func (f *FileSettings) GetLDAPConfigServerURIs() []string {
	if f == nil {
		return []string{defaultLDAPServerURI}
	}

	getConfig := f.GetConfig(definitions.BackendLDAP)
	if getConfig == nil {
		return []string{defaultLDAPServerURI}
	}

	if ldapConf, assertOk := getConfig.(*LDAPConf); assertOk {
		return ldapConf.GetServerURIs()
	}

	return []string{defaultLDAPServerURI}
}

// GetLDAPSearchProtocol retrieves the LDAPSearchProtocol configuration based on the specified protocol.
// If the protocol is not found, it falls back to the default protocol.
// Returns an error if the configuration or default protocol is missing.
// Returns nil if no matching protocol is found and there's no error.
func (f *FileSettings) GetLDAPSearchProtocol(protocol string, poolName string) (*LDAPSearchProtocol, error) {
	if f == nil {
		return nil, errors.ErrLDAPConfig.WithDetail("Missing search::protocol section and no default")
	}

	reqPoolName := definitions.EffectiveBackendName(poolName)

	getProtocols := f.GetProtocols(definitions.BackendLDAP)
	if getProtocols == nil {
		return nil, errors.ErrLDAPConfig.WithDetail("Missing search::protocol section and no default")
	}

	ldapProtocols, ok := getProtocols.([]LDAPSearchProtocol)
	if !ok {
		return nil, errors.ErrLDAPConfig.WithDetail("Invalid protocol configuration type")
	}

	for index := range ldapProtocols {
		if !ldapPoolNameMatches(ldapProtocols[index].GetPoolName(), reqPoolName) {
			continue
		}

		protocols := ldapProtocols[index].GetProtocols()
		if slices.Contains(protocols, protocol) {
			return &ldapProtocols[index], nil
		}
	}

	return nil, nil
}

// ldapPoolNameMatches reports whether a configured LDAP pool name satisfies a requested pool.
func ldapPoolNameMatches(configPoolName string, reqPoolName string) bool {
	if configPoolName == reqPoolName {
		return true
	}

	// Historically, the configuration defaulted to `__meta_default__`, while runtime
	// pooling uses `default`. Accept both as equivalent to keep configs without
	// explicit `pool_name` working.
	return (configPoolName == definitions.DefaultBackendName && reqPoolName == RemoteBackendDefaultName) ||
		(configPoolName == RemoteBackendDefaultName && reqPoolName == definitions.DefaultBackendName)
}

// ResolveLDAPSearchPoolName returns the pool name for a given LDAP protocol if it is uniquely configured.
// It returns false if no pool or multiple pools match the protocol.
func ResolveLDAPSearchPoolName(cfg File, protocol string) (string, bool) {
	if cfg == nil || protocol == "" {
		return "", false
	}

	getter, ok := cfg.(interface {
		GetProtocols(definitions.Backend) any
	})
	if !ok {
		return "", false
	}

	getProtocols := getter.GetProtocols(definitions.BackendLDAP)
	if getProtocols == nil {
		return "", false
	}

	ldapProtocols, ok := getProtocols.([]LDAPSearchProtocol)
	if !ok {
		return "", false
	}

	matches := make(map[string]struct{})

	for index := range ldapProtocols {
		protocols := ldapProtocols[index].GetProtocols()
		if slices.Contains(protocols, protocol) {
			matches[ldapProtocols[index].GetPoolName()] = struct{}{}
		}
	}

	if len(matches) != 1 {
		return "", false
	}

	for name := range matches {
		return name, true
	}

	return "", false
}

// GetLDAPOptionalPools retrieves a map of optional LDAP pool configurations from the file settings.
// Returns an empty map if the file settings or LDAP section is not properly configured.
func (f *FileSettings) GetLDAPOptionalPools() map[string]*LDAPConf {
	if f == nil {
		return map[string]*LDAPConf{}
	}

	if f.GetLDAP() == nil {
		return map[string]*LDAPConf{}
	}

	pools := f.GetLDAP().GetOptionalLDAPPools()
	if pools == nil {
		return map[string]*LDAPConf{}
	}

	return pools
}

/*
 * Lua config
 */

// GetLuaNumberOfWorkers retrieves the number of workers configured for the Lua backend or returns the default if unset.
func (f *FileSettings) GetLuaNumberOfWorkers() int {
	if f == nil {
		return definitions.DefaultNumberOfWorkers
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return definitions.DefaultNumberOfWorkers
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		return luaConf.GetNumberOfWorkers()
	}

	return definitions.DefaultNumberOfWorkers
}

// GetLuaActionNumberOfWorkers retrieves the number of workers configured for Lua actions or returns default (10) if unset.
func (f *FileSettings) GetLuaActionNumberOfWorkers() int {
	if f == nil {
		return definitions.MaxActionWorkers
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return definitions.MaxActionWorkers
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		return luaConf.GetActionNumberOfWorkers()
	}

	return definitions.MaxActionWorkers
}

// GetLuaEnvironmentSourceVMPoolSize returns the VM pool size for Lua environment sources.
func (f *FileSettings) GetLuaEnvironmentSourceVMPoolSize() int {
	if f == nil {
		return definitions.DefaultNumberOfWorkers
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return definitions.DefaultNumberOfWorkers
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		return luaConf.GetEnvironmentVMPoolSize()
	}

	return definitions.DefaultNumberOfWorkers
}

// GetLuaSubjectSourceVMPoolSize returns the VM pool size for Lua subject sources.
func (f *FileSettings) GetLuaSubjectSourceVMPoolSize() int {
	if f == nil {
		return definitions.DefaultNumberOfWorkers
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return definitions.DefaultNumberOfWorkers
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		return luaConf.GetSubjectVMPoolSize()
	}

	return definitions.DefaultNumberOfWorkers
}

// GetLuaHookVMPoolSize returns the VM pool size for Lua hooks.
func (f *FileSettings) GetLuaHookVMPoolSize() int {
	if f == nil {
		return definitions.DefaultNumberOfWorkers
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return definitions.DefaultNumberOfWorkers
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		return luaConf.GetHookVMPoolSize()
	}

	return definitions.DefaultNumberOfWorkers
}

// GetLuaScriptPath retrieves the backend Lua script file path from the configuration. Returns an empty string if unavailable.
func (f *FileSettings) GetLuaScriptPath() string {
	if f == nil {
		return ""
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return ""
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		if luaConf == nil {
			return ""
		}

		return luaConf.GetBackendScriptPath()
	}

	return ""
}

// GetLuaCacheFlushScriptPath returns the path to the Lua cache flush script from lua.config.cache_flush_script_path.
func (f *FileSettings) GetLuaCacheFlushScriptPath() string {
	if f == nil {
		return ""
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return ""
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		if luaConf == nil {
			return ""
		}

		return luaConf.GetCacheFlushScriptPath()
	}

	return ""
}

// GetLuaInitScriptPath returns the path to the Lua init script specified in the configuration.
// If the configuration or LuaConf is nil, it returns an empty string.
// If InitScriptPaths is set, it returns the first path from that list.
// Otherwise, it returns the value of InitScriptPath.
func (f *FileSettings) GetLuaInitScriptPath() string {
	if f == nil {
		return ""
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return ""
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		if luaConf == nil {
			return ""
		}

		initScriptPaths := luaConf.GetInitScriptPaths()
		if len(initScriptPaths) > 0 {
			return initScriptPaths[0]
		}

		return luaConf.GetInitScriptPath()
	}

	return ""
}

// GetLuaInitScriptPaths returns all paths to Lua init scripts specified in the configuration.
// It combines both the single InitScriptPath and the list in InitScriptPaths.
// If the configuration or LuaConf is nil, it returns an empty slice.
func (f *FileSettings) GetLuaInitScriptPaths() []string {
	if f == nil {
		return nil
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return nil
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		if luaConf == nil {
			return nil
		}

		var paths []string

		// Add the single init script path if it's set
		initScriptPath := luaConf.GetInitScriptPath()
		if initScriptPath != "" {
			paths = append(paths, initScriptPath)
		}

		// Add all paths from the list
		initScriptPaths := luaConf.GetInitScriptPaths()
		if len(initScriptPaths) > 0 {
			paths = append(paths, initScriptPaths...)
		}

		return paths
	}

	return nil
}

// GetLuaPackagePath returns the Lua package path based on the file configuration or a default path if not specified.
func (f *FileSettings) GetLuaPackagePath() string {
	if f == nil {
		return definitions.LuaPackagePath
	}

	getConfig := f.GetConfig(definitions.BackendLua)
	if getConfig == nil {
		return definitions.LuaPackagePath
	}

	if luaConf, assertOk := getConfig.(*LuaConf); assertOk {
		if luaConf == nil {
			return definitions.LuaPackagePath
		}

		packagePath := luaConf.GetPackagePath()
		if packagePath == "" {
			return definitions.LuaPackagePath
		}

		return packagePath
	}

	return definitions.LuaPackagePath
}

// GetLuaSearchProtocol retrieves a LuaSearchProtocol configuration matching the specified protocol.
// Returns a default LuaSearchProtocol if the protocol cannot be found and protocol is set to ProtoDefault.
// Returns a DetailedError if the protocol cannot be found and no default is configured.
// Returns nil if no matching protocol is found and there's no error.
// Accepts a string representing the protocol to search for.
func (f *FileSettings) GetLuaSearchProtocol(protocol string, backendName string) (*LuaSearchProtocol, error) {
	if f == nil {
		return nil, errors.ErrLuaConfig.WithDetail("Missing search::protocol section and no default")
	}

	getProtocols := f.GetProtocols(definitions.BackendLua)
	if getProtocols == nil {
		return nil, errors.ErrLuaConfig.WithDetail("Missing search::protocol section and no default")
	}

	luaProtocols, ok := getProtocols.([]LuaSearchProtocol)
	if !ok {
		return nil, errors.ErrLuaConfig.WithDetail("Invalid protocol configuration type")
	}

	for index := range luaProtocols {
		if luaProtocols[index].GetBackendName() != backendName {
			continue
		}

		protocols := luaProtocols[index].GetProtocols()
		if slices.Contains(protocols, protocol) {
			return &luaProtocols[index], nil
		}
	}

	return nil, nil
}

// GetLuaOptionalBackends retrieves the optional Lua backends configuration from FileSettings. Returns an empty map if unavailable.
func (f *FileSettings) GetLuaOptionalBackends() map[string]*LuaConf {
	if f == nil {
		return map[string]*LuaConf{}
	}

	if f.GetLua() == nil {
		return map[string]*LuaConf{}
	}

	backends := f.GetLua().GetOptionalLuaBackends()
	if backends == nil {
		return map[string]*LuaConf{}
	}

	return backends
}

// HaveLuaHooks returns true if the FileSettings instance has Lua hooks associated with it, otherwise returns false.
func (f *FileSettings) HaveLuaHooks() bool {
	if f == nil {
		return false
	}

	if f.HaveLua() {
		return len(f.GetLua().GetHooks()) > 0
	}

	return false
}

// HaveLuaInit checks if any Lua initialization script paths are set in the configuration.
// It first confirms that the FileSettings instance supports Lua by invoking HaveLua method.
// Then, it retrieves the Lua configuration using GetConfig with the definitions.BackendLua constant.
// If the retrieved configuration is of type *LuaConf and either InitScriptPath is not empty
// or InitScriptPaths contains at least one entry, it returns true.
// Otherwise, it returns false.
func (f *FileSettings) HaveLuaInit() bool {
	if f == nil {
		return false
	}

	if f.HaveLua() {
		getConfig := f.GetConfig(definitions.BackendLua)
		if getConfig == nil {
			return false
		}

		luaConf, ok := getConfig.(*LuaConf)
		if !ok || luaConf == nil {
			return false
		}

		return luaConf.GetInitScriptPath() != "" || len(luaConf.GetInitScriptPaths()) > 0
	}

	return false
}

// HaveLua is a method on the FileSettings struct.
// It checks if the Lua field in the FileSettings struct is not nil.
// It returns a boolean value indicating whether Lua is present or not.
func (f *FileSettings) HaveLua() bool {
	if f == nil {
		return false
	}

	return f.Lua != nil
}

// HaveLuaBackend checks if the FileSettings instance has a Lua backend configured and returns true if found, otherwise false.
func (f *FileSettings) HaveLuaBackend() bool {
	if f == nil {
		return false
	}

	if f.Server == nil {
		return false
	}

	for _, backendType := range f.GetServer().GetBackends() {
		if backendType.Get() == definitions.BackendLua {
			return true
		}
	}

	return false
}

// HaveLDAPBackend checks if the configuration includes an LDAP backend and returns true if it exists, otherwise false.
func (f *FileSettings) HaveLDAPBackend() bool {
	if f == nil {
		return false
	}

	if f.Server == nil {
		return false
	}

	for _, backendType := range f.GetServer().GetBackends() {
		if backendType.Get() == definitions.BackendLDAP {
			return true
		}
	}

	return false
}

/*
 * Dynamic server configuration
 */

// GetServer retrieves the ServerSection from the FileSettings. Returns an empty ServerSection if the FileSettings is nil or if no Server is present.
func (f *FileSettings) GetServer() *ServerSection {
	if f == nil {
		return &ServerSection{}
	}

	if f.Server == nil {
		f.materializeLegacySections()
	}

	if f.Server != nil && f.Server.RuntimeModules == nil {
		f.Server.normalizeConfiguredRuntimeModules()
	}

	if f.Server == nil {
		return &ServerSection{}
	}

	return f.Server
}

// HaveServer is a method on the FileSettings struct.
// It returns true if the Server field in the FileSettings struct is not nil, indicating that a server exists.
func (f *FileSettings) HaveServer() bool {
	if f == nil {
		return false
	}

	return f.Server != nil
}

/*
 * Generic environment mapping
 */

// RetrieveGetterMap returns a map associating each supported backend with its corresponding GetterHandler implementation.
// This method initializes a new map for the backends, and populates it by checking if certain backend sections exist.
// If the provided FileSettings object is nil, it returns an empty map.
func (f *FileSettings) RetrieveGetterMap() map[definitions.Backend]GetterHandler {
	if f == nil {
		return map[definitions.Backend]GetterHandler{}
	}

	getterMap := make(map[definitions.Backend]GetterHandler, 3)

	if ldapSection, ok := f.GetSection(definitions.BackendLDAP).(*LDAPSection); ok {
		getterMap[definitions.BackendLDAP] = ldapSection
	}

	if luaSection, ok := f.GetSection(definitions.BackendLua).(*LuaSection); ok {
		getterMap[definitions.BackendLua] = luaSection
	}

	return getterMap
}

// GetConfig retrieves the configuration for a given backend from the FileSettings receiver or returns nil if unavailable.
func (f *FileSettings) GetConfig(backend definitions.Backend) any {
	if f == nil {
		return nil
	}

	getterMap := f.RetrieveGetterMap()

	if config, found := getterMap[backend]; found {
		if config == nil {
			return nil
		}

		return config.GetConfig()
	}

	return nil
}

// GetProtocols retrieves protocol configurations for the specified backend type.
// Returns nil if the backend is not found or has no associated protocols.
func (f *FileSettings) GetProtocols(backend definitions.Backend) any {
	if f == nil {
		return nil
	}

	getterMap := f.RetrieveGetterMap()

	if proto, found := getterMap[backend]; found {
		if proto == nil {
			return nil
		}

		return proto.GetProtocols()
	}

	return nil
}

// GetSection retrieves the section corresponding to the provided backend type from the FileSettings. Returns nil if not found.
func (f *FileSettings) GetSection(backend definitions.Backend) any {
	if f == nil {
		return nil
	}

	switch backend {
	case definitions.BackendLDAP:
		return f.GetLDAP()
	case definitions.BackendLua:
		return f.GetLua()
	default:
		return nil
	}
}

// GetBruteForceRules retrieves the list of brute force rules defined in the configuration file.
// If no rules are defined or the FileSettings instance is nil, it returns an empty slice.
func (f *FileSettings) GetBruteForceRules() []BruteForceRule {
	if f == nil {
		return []BruteForceRule{}
	}

	bruteForce := f.GetBruteForce()
	if bruteForce != nil {
		buckets := bruteForce.GetBuckets()
		if len(buckets) > 0 {
			return buckets
		}
	}

	return []BruteForceRule{}
}

// GetAllProtocols returns a unique slice of strings (a Set) for all defined protocols in the database search sections.
// Returns an empty slice if the FileSettings is nil.
func (f *FileSettings) GetAllProtocols() []string {
	if f == nil {
		return []string{}
	}

	protocols := NewStringSet()

	if ldapProtocols := f.GetProtocols(definitions.BackendLDAP); ldapProtocols != nil {
		for index := range ldapProtocols.([]LDAPSearchProtocol) {
			protoList := ldapProtocols.([]LDAPSearchProtocol)[index].GetProtocols()
			for protoIndex := range protoList {
				protocols.Set(protoList[protoIndex])
			}
		}
	}

	if luaProtocols := f.GetProtocols(definitions.BackendLua); luaProtocols != nil {
		for index := range luaProtocols.([]LuaSearchProtocol) {
			protoList := luaProtocols.([]LuaSearchProtocol)[index].GetProtocols()
			for protoIndex := range protoList {
				protocols.Set(protoList[protoIndex])
			}
		}
	}

	return protocols.GetStringSlice()
}

// GetUsername returns the HTTP request header for the username
func (f *FileSettings) GetUsername() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetUsername()
}

// GetPassword returns the HTTP request header for the password
func (f *FileSettings) GetPassword() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetPassword()
}

// GetPasswordEncoded returns the HTTP request header to indicate if the password was encoded
func (f *FileSettings) GetPasswordEncoded() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetPasswordEncoded()
}

// GetProtocol returns the HTTP request header for the used protocol
func (f *FileSettings) GetProtocol() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetProtocol()
}

// GetLoginAttempt returns the HTTP request header for login-attempts
func (f *FileSettings) GetLoginAttempt() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetLoginAttempt()
}

// GetAuthMethod returns the HTTP request header for the auth mechanism LOGIN or PLAIN
func (f *FileSettings) GetAuthMethod() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetAuthMethod()
}

// GetLocalIP returns the HTTP request header that represents the local IP address for the server that accepts client requests
func (f *FileSettings) GetLocalIP() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetLocalIP()
}

// GetLocalPort returns the HTTP request header that represents the local TCP port for the server that accepts client requests
func (f *FileSettings) GetLocalPort() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetLocalPort()
}

// GetOIDCCID retrieves the OIDC Client ID from the FileSettings' DefaultHTTPRequestHeader. Returns an empty string if nil.
func (f *FileSettings) GetOIDCCID() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetOIDCCID()
}

// GetClientIP returns the HTTP request header that holds the client IP of the request
func (f *FileSettings) GetClientIP() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetClientIP()
}

// GetClientPort returns the HTTP request header that holds the client TCP port of the request
func (f *FileSettings) GetClientPort() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetClientPort()
}

// GetClientHost returns the HTTP request header used to retrieve an optional client hostname
func (f *FileSettings) GetClientHost() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetClientHost()
}

// GetClientID returns the HTTP request header used to retrieve an optional client ID
func (f *FileSettings) GetClientID() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetClientID()
}

// GetExternalSessionID returns the HTTP request header used to retrieve an optional upstream session ID.
func (f *FileSettings) GetExternalSessionID() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetExternalSessionID()
}

// GetSSL returns the HTTP request header used to indicate SSL security for the current client connection
func (f *FileSettings) GetSSL() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSL()
}

// GetSSLSessionID retrieves the SSL session ID from the file's default HTTP request header. Returns an empty string
// if the file is nil.
func (f *FileSettings) GetSSLSessionID() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLSessionID()
}

// GetSSLVerify retrieves the SSL verification status from the default HTTP request header configuration.
// If the FileSettings receiver is nil, it returns an empty string.
func (f *FileSettings) GetSSLVerify() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLVerify()
}

// GetSSLSubject retrieves the SSL subject from the default HTTP request header. Returns an empty string if the file is nil.
func (f *FileSettings) GetSSLSubject() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLSubject()
}

// GetSSLClientCN retrieves the SSL client common name (CN) from the default HTTP request header.
func (f *FileSettings) GetSSLClientCN() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLClientCN()
}

// GetSSLIssuer retrieves the SSL certificate issuer from the default HTTP request header of the server configuration.
func (f *FileSettings) GetSSLIssuer() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLIssuer()
}

// GetSSLClientNotBefore retrieves the "SSLClientNotBefore" value from the default HTTP request header of the server.
// Returns an empty string if the FileSettings instance is nil.
func (f *FileSettings) GetSSLClientNotBefore() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLClientNotBefore()
}

// GetSSLClientNotAfter retrieves the SSL client certificate's "not after" expiration date as a string. Returns an empty
// string if the FileSettings is nil.
func (f *FileSettings) GetSSLClientNotAfter() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLClientNotAfter()
}

// GetSSLSubjectDN returns the SSL subject distinguished name from the Server's default HTTP request header.
func (f *FileSettings) GetSSLSubjectDN() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLSubjectDN()
}

// GetSSLIssuerDN retrieves the Distinguished Name (DN) of the SSL issuer from the default HTTP request header.
func (f *FileSettings) GetSSLIssuerDN() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLIssuerDN()
}

// GetSSLClientSubjectDN returns the SSL client subject distinguished name from the default HTTP request header.
// If the FileSettings receiver is nil, it returns an empty string.
func (f *FileSettings) GetSSLClientSubjectDN() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLClientSubjectDN()
}

// GetSSLClientIssuerDN returns the distinguished name (DN) of the SSL client issuer from the default HTTP request header.
func (f *FileSettings) GetSSLClientIssuerDN() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLClientIssuerDN()
}

// GetSSLCipher retrieves the SSL cipher from the default HTTP request header of the server configuration.
// Returns an empty string if the FileSettings instance is nil.
func (f *FileSettings) GetSSLCipher() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLCipher()
}

// GetSSLProtocol retrieves the SSL protocol from the DefaultHTTPRequestHeader of the Server configuration.
func (f *FileSettings) GetSSLProtocol() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLProtocol()
}

// GetSSLSerial retrieves the SSL serial number from the default HTTP request header of the server configuration.
// Returns an empty string if the FileSettings receiver is nil.
func (f *FileSettings) GetSSLSerial() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLSerial()
}

// GetSSLFingerprint retrieves the SSL fingerprint from the server's default HTTP request header.
// If the FileSettings is nil, it returns an empty string.
func (f *FileSettings) GetSSLFingerprint() string {
	if f == nil {
		return ""
	}

	return f.GetServer().GetDefaultHTTPRequestHeader().GetSSLFingerprint()
}

// validateBruteForce validates the brute force configuration rules in the FileSettings object.
// Returns an error if any rule is invalid or violates constraints; otherwise, returns nil.
func (f *FileSettings) validateBruteForce() error {
	bruteForce := f.GetBruteForce()
	if bruteForce != nil {
		for index, rule := range bruteForce.GetBuckets() {
			if err := f.validateBruteForceTenantFilter(index, rule.GetFilterByTenant()); err != nil {
				return err
			}

			if rule.IPv4 && rule.IPv6 {
				return fmt.Errorf("%w: %s", errors.ErrRuleNoIPv4AndIPv6, rule.String())
			}

			if !rule.IPv4 && !rule.IPv6 {
				return fmt.Errorf("%w: %s", errors.ErrRuleMissingIPv4AndIPv6, rule.String())
			}

			if rule.Period < time.Second {
				rule.Period = rule.Period * time.Second

				if rule.Period > definitions.DurationMaxPeriod {
					return fmt.Errorf("%w: %s", errors.ErrDurationTooHigh, rule.String())
				}
			}
		}
	}

	return nil
}

// validateBruteForceTenantFilter requires every filter_by_tenant entry of a bucket rule to name the default tenant
// or a configured tenant, so a typo cannot silently disable the rule.
func (f *FileSettings) validateBruteForceTenantFilter(ruleIndex int, tenants []string) error {
	for index, tenant := range tenants {
		path := fmt.Sprintf("auth.controls.brute_force.buckets[%d].filter_by_tenant[%d]", ruleIndex, index)

		if tenant == "" {
			return NewValidationProblem(path, "must not be empty")
		}

		if err := f.validateTenantReference(path, tenant); err != nil {
			return err
		}
	}

	return nil
}

// LDAPHavePoolOnly checks if the LDAP configuration is set to use the `PoolOnly` mode. Returns false if any element is nil.
func (f *FileSettings) LDAPHavePoolOnly(backendName string) bool {
	if f == nil || f.LDAP == nil {
		return false
	}

	if backendName == definitions.DefaultBackendName {
		ldapConfig := f.GetLDAP().GetConfig()
		if ldapConfig == nil {
			return false
		}

		return ldapConfig.(*LDAPConf).IsPoolOnly()
	}

	if f.GetLDAP().GetOptionalLDAPPools() == nil {
		return false
	}

	for poolKey, poolSettings := range f.GetLDAP().GetOptionalLDAPPools() {
		if poolKey == backendName {
			if poolSettings == nil {
				return false
			}

			return poolSettings.IsPoolOnly()
		}
	}

	return false
}

// validatePassDBBackends validates the configuration of password database backends defined in the server's configuration.
// It ensures required sections, such as 'ldap', are properly configured and assigns default values where applicable.
// If any backend has invalid or incomplete settings, it returns an appropriate error.
func (f *FileSettings) validatePassDBBackends() error {
	if f == nil || f.Server == nil {
		return nil
	}

	for _, backend := range f.Server.Backends {
		switch backend.Get() {
		case definitions.BackendLDAP:
			if err := f.validateLDAPPassDBBackend(); err != nil {
				return err
			}

		default:
		}
	}

	return nil
}

// validateLDAPPassDBBackend validates and normalizes LDAP password backend settings.
func (f *FileSettings) validateLDAPPassDBBackend() error {
	if f.GetLDAP() == nil {
		return errors.ErrNoLDAPSection
	}

	if !f.GetLDAP().GetConfig().(*LDAPConf).IsPoolOnly() && len(f.GetLDAP().GetSearch()) == 0 {
		return errors.ErrNoLDAPSearchSection
	}

	f.setDefaultLDAPPoolSizes()

	if f.ldapSearchRequiresEncryptionSecret() && f.GetLDAPConfigEncryptionSecret().IsZero() {
		return errors.ErrLDAPConfig.WithDetail("Missing LDAP encryption secret for TOTP data in LDAP")
	}

	return nil
}

// setDefaultLDAPPoolSizes applies lookup and auth pool defaults.
func (f *FileSettings) setDefaultLDAPPoolSizes() {
	if f.GetLDAPConfigLookupPoolSize() < 1 {
		f.LDAP.Config.LookupPoolSize = runtime.NumCPU()
	}

	if f.GetLDAPConfigLookupIdlePoolSize() < 1 {
		f.LDAP.Config.LookupIdlePoolSize = definitions.LDAPIdlePoolSize
	}

	if f.GetLDAPConfigLookupPoolSize() < f.GetLDAPConfigLookupIdlePoolSize() {
		f.LDAP.Config.LookupPoolSize = f.LDAP.Config.LookupIdlePoolSize
	}

	if f.GetLDAPConfigAuthPoolSize() < 1 {
		f.LDAP.Config.AuthPoolSize = runtime.NumCPU()
	}

	if f.GetLDAPConfigAuthIdlePoolSize() < 1 {
		f.LDAP.Config.AuthIdlePoolSize = definitions.LDAPIdlePoolSize
	}

	if f.GetLDAPConfigAuthPoolSize() < f.GetLDAPConfigAuthIdlePoolSize() {
		f.LDAP.Config.AuthPoolSize = f.LDAP.Config.AuthIdlePoolSize
	}
}

// ldapSearchRequiresEncryptionSecret reports whether LDAP TOTP fields need encryption.
func (f *FileSettings) ldapSearchRequiresEncryptionSecret() bool {
	for _, protocol := range f.GetLDAP().GetSearch() {
		if protocol.GetTotpSecretField() != "" || protocol.GetTotpRecoveryField() != "" {
			return true
		}
	}

	return false
}

// checkAddress verifies the validity of a network address, returning an error if it is improperly formatted.
func checkAddress(address string) error {
	_, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid address: %w", err)
	}

	return nil
}

// validateAddress ensures the server address is set and valid, defaulting to HTTPAddress if unset. Returns an error if invalid.
func (f *FileSettings) validateAddress() error {
	if f == nil || f.Server == nil || f.Server.HasExplicitHTTPListeners() {
		return nil
	}

	if f.GetServer().GetListenAddress() == "" {
		f.Server.Address = definitions.HTTPAddress
	}

	return checkAddress(f.Server.Address)
}

// setDefaultInstanceName ensures the Server.InstanceName field is set to a default value if it is currently empty.
func (f *FileSettings) setDefaultInstanceName() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.GetServer().GetInstanceName() == "" {
		f.Server.InstanceName = definitions.InstanceName
	}

	return nil
}

// setDefaultDNSTimeout sets the default DNS timeout value for the file's server if not already specified.
func (f *FileSettings) setDefaultDNSTimeout() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.GetServer().GetDNS().GetTimeout() == 0 {
		f.Server.DNS.Timeout = definitions.DNSResolveTimeout * time.Second
	}

	return nil
}

// setDefaultPosCacheTTL sets a default Positive Cache TTL for Redis if it is not already configured.
func (f *FileSettings) setDefaultPosCacheTTL() error {
	if f == nil || f.Server == nil {
		return nil
	}

	redis := f.GetServer().GetRedis()

	if redis.GetPosCacheTTL() <= 0 {
		f.Server.Redis.PosCacheTTL = definitions.RedisPosCacheTTL * time.Second
	}

	if redis.GetPosCacheTTL() < time.Second {
		f.Server.Redis.PosCacheTTL = f.Server.Redis.PosCacheTTL * time.Second

		if redis.GetPosCacheTTL() > definitions.DurationMaxPeriod {
			return fmt.Errorf("%w: %s", errors.ErrDurationTooHigh, redis.GetPosCacheTTL().String())
		}
	}

	return nil
}

// setDefaultNegCacheTTL sets the default TTL for negative cache entries in Redis if it is not already configured.
func (f *FileSettings) setDefaultNegCacheTTL() error {
	if f == nil || f.Server == nil {
		return nil
	}

	redis := f.GetServer().GetRedis()

	if redis.GetNegCacheTTL() <= 0 {
		f.Server.Redis.NegCacheTTL = definitions.RedisNegCacheTTL * time.Second
	}

	if redis.GetNegCacheTTL() < time.Second {
		f.Server.Redis.NegCacheTTL = f.Server.Redis.NegCacheTTL * time.Second

		if redis.GetNegCacheTTL() > definitions.DurationMaxPeriod {
			return fmt.Errorf("%w: %s", errors.ErrDurationTooHigh, f.Server.Redis.NegCacheTTL.String())
		}
	}

	return nil
}

// setDefaultMasterUserFormat sets the default master-user format if none has been defined.
func (f *FileSettings) setDefaultMasterUserFormat() error {
	if f == nil || f.Server == nil {
		return nil
	}

	masterUser := f.GetServer().GetMasterUser()

	if masterUser.GetUserFormat() == "" {
		f.Server.MasterUser.UserFormat = DefaultMasterUserFormat
	}

	return nil
}

// setDefaultHeaders ensures all default HTTP request headers are set. If any header is empty, it is replaced with its default value.
func (f *FileSettings) setDefaultHeaders() error {
	if f == nil || f.Server == nil {
		return nil
	}

	// Initialize DefaultHTTPRequestHeader if it's nil
	if f.Server.DefaultHTTPRequestHeader == (DefaultHTTPRequestHeader{}) {
		f.Server.DefaultHTTPRequestHeader = DefaultHTTPRequestHeader{}
	}

	defaults := map[string]*string{
		"Auth-User":            &f.Server.DefaultHTTPRequestHeader.Username,
		"Auth-Pass":            &f.Server.DefaultHTTPRequestHeader.Password,
		"Auth-Protocol":        &f.Server.DefaultHTTPRequestHeader.Protocol,
		"Auth-Method":          &f.Server.DefaultHTTPRequestHeader.AuthMethod,
		"Auth-Login-Attempt":   &f.Server.DefaultHTTPRequestHeader.LoginAttempt,
		"Auth-SSL-Serial":      &f.Server.DefaultHTTPRequestHeader.SSLSerial,
		"Auth-SSL-Fingerprint": &f.Server.DefaultHTTPRequestHeader.SSLFingerprint,
		"Client-IP":            &f.Server.DefaultHTTPRequestHeader.ClientIP,

		"X-Auth-Password-Encoded": &f.Server.DefaultHTTPRequestHeader.PasswordEncoded,
		"X-Local-IP":              &f.Server.DefaultHTTPRequestHeader.LocalIP,
		"X-Auth-Port":             &f.Server.DefaultHTTPRequestHeader.LocalPort,
		"X-Client-Port":           &f.Server.DefaultHTTPRequestHeader.ClientPort,
		"X-Client-ID":             &f.Server.DefaultHTTPRequestHeader.ClientID,
		"X-External-Session-ID":   &f.Server.DefaultHTTPRequestHeader.ExternalSessionID,
		"X-OIDC-CID":              &f.Server.DefaultHTTPRequestHeader.OIDCCID,
		"X-Nauthilus-Tenant":      &f.Server.DefaultHTTPRequestHeader.Tenant,

		"X-SSL":                   &f.Server.DefaultHTTPRequestHeader.SSL,
		"X-SSL-Session-ID":        &f.Server.DefaultHTTPRequestHeader.SSLSessionID,
		"X-SSL-Client-Verify":     &f.Server.DefaultHTTPRequestHeader.SSLVerify,
		"X-SSL-Client-DN":         &f.Server.DefaultHTTPRequestHeader.SSLSubject,
		"X-SSL-Client-CN":         &f.Server.DefaultHTTPRequestHeader.SSLClientCN,
		"X-SSL-Issuer":            &f.Server.DefaultHTTPRequestHeader.SSLIssuer,
		"X-SSL-Client-NotBefore":  &f.Server.DefaultHTTPRequestHeader.SSLClientNotBefore,
		"X-SSL-Client-NotAfter":   &f.Server.DefaultHTTPRequestHeader.SSLClientNotAfter,
		"X-SSL-Subject-DN":        &f.Server.DefaultHTTPRequestHeader.SSLSubjectDN,
		"X-SSL-Issuer-DN":         &f.Server.DefaultHTTPRequestHeader.SSLIssuerDN,
		"X-SSL-Client-Subject-DN": &f.Server.DefaultHTTPRequestHeader.SSLClientSubjectDN,
		"X-SSL-Client-Issuer-DN":  &f.Server.DefaultHTTPRequestHeader.SSLClientIssuerDN,
		"X-SSL-Cipher":            &f.Server.DefaultHTTPRequestHeader.SSLCipher,
		"X-SSL-Protocol":          &f.Server.DefaultHTTPRequestHeader.SSLProtocol,
	}

	for defaultHeader, field := range defaults {
		if *field == "" {
			*field = defaultHeader
		}
	}

	return nil
}

// setDefaultMaxConcurrentRequests ensures that the MaxConcurrentRequests parameter is set to a valid value.
func (f *FileSettings) setDefaultMaxConcurrentRequests() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.GetServer().GetMaxConcurrentRequests() == 0 {
		f.Server.MaxConcurrentRequests = definitions.MaxConcurrentRequests
	}

	return nil
}

// setDefaultPasswordHistory sets MaxPasswordHistoryEntries to a default value if non-positive and returns an error if any.
func (f *FileSettings) setDefaultPasswordHistory() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.GetServer().GetMaxPasswordHistoryEntries() <= 0 {
		f.Server.MaxPasswordHistoryEntries = definitions.MaxPasswordHistoryEntries
	}

	return nil
}

// setDefaultLanguageResources sets the path to the language resources to a default value if it is not already configured.
func (f *FileSettings) setDefaultLanguageResources() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.Server.Frontend.LanguageResources == "" {
		f.Server.Frontend.LanguageResources = definitions.LanguageResourcesPath
	}

	return nil
}

// setDefaultHTMLStaticContentPath sets the path to the HTML static content to a default value if it is not already configured.
func (f *FileSettings) setDefaultHTMLStaticContentPath() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.Server.Frontend.HTMLStaticContentPath == "" {
		f.Server.Frontend.HTMLStaticContentPath = definitions.HTMLStaticContentPath
	}

	return nil
}

// setDefaultDefaultLanguage sets the default language to a default value if it is not already configured.
func (f *FileSettings) setDefaultDefaultLanguage() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.Server.Frontend.DefaultLanguage == "" {
		f.Server.Frontend.DefaultLanguage = definitions.DefaultLanguage
	}

	return nil
}

// setDefaultBackendServerSettings sets the default backend server settings if they are not already configured.
func (f *FileSettings) setDefaultBackendServerSettings() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.Server.SMTPBackendAddress == "" {
		f.Server.SMTPBackendAddress = definitions.SMTPBackendAddress
	}

	if f.Server.SMTPBackendPort == 0 {
		f.Server.SMTPBackendPort = definitions.SMTPBackendPort
	}

	if f.Server.IMAPBackendAddress == "" {
		f.Server.IMAPBackendAddress = definitions.IMAPBackendAddress
	}

	if f.Server.IMAPBackendPort == 0 {
		f.Server.IMAPBackendPort = definitions.IMAPBackendPort
	}

	if f.Server.POP3BackendAddress == "" {
		f.Server.POP3BackendAddress = definitions.POP3BackendAddress
	}

	if f.Server.POP3BackendPort == 0 {
		f.Server.POP3BackendPort = definitions.POP3BackendPort
	}

	return nil
}

// setDefaultSecuritySettings sets the default security-related settings if they are not already configured.
func (f *FileSettings) setDefaultSecuritySettings() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.Server.NginxWaitDelay == 0 {
		f.Server.NginxWaitDelay = definitions.WaitDelay
	}

	if f.Server.MaxLoginAttempts == 0 {
		f.Server.MaxLoginAttempts = definitions.MaxLoginAttempts
	}

	if f.Server.LuaScriptTimeout == 0 {
		f.Server.LuaScriptTimeout = definitions.LuaMaxExecutionTime
	}

	if f.Server.LocalCacheAuthTTL == 0 {
		f.Server.LocalCacheAuthTTL = 30 * time.Second
	}

	f.setDefaultCORSSettings()

	return nil
}

// setDefaultCORSSettings applies default CORS policy values.
func (f *FileSettings) setDefaultCORSSettings() {
	cors := &f.Server.CORS
	if cors.Enabled == nil {
		enabled := false
		cors.Enabled = &enabled
	}

	if len(cors.Policies) == 0 {
		cors.Policies = []CORSPolicy{
			{
				Name:         defaultCORSPolicyName,
				PathPrefixes: append([]string(nil), defaultCORSPathPrefixes...),
			},
		}
	}

	for index := range cors.Policies {
		policy := &cors.Policies[index]

		if policy.Enabled == nil {
			enabled := true
			policy.Enabled = &enabled
		}

		if len(policy.AllowMethods) == 0 {
			policy.AllowMethods = append([]string(nil), defaultCORSAllowMethods...)
		}

		if len(policy.AllowHeaders) == 0 {
			policy.AllowHeaders = append([]string(nil), defaultCORSAllowHeaders...)
		}

		if policy.MaxAge == 0 {
			policy.MaxAge = defaultCORSMaxAge
		}
	}
}

// setDefaultFrontendSettings sets the default frontend settings if they are not already configured.
func (f *FileSettings) setDefaultFrontendSettings() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if f.Server.Frontend.TotpSkew == 0 {
		f.Server.Frontend.TotpSkew = 1
	}

	if f.Server.Frontend.TotpIssuer == "" {
		f.Server.Frontend.TotpIssuer = defaultFrontendTOTPIssuer
	}

	f.setDefaultFrontendSecurityHeaders()

	return nil
}

// setDefaultFrontendSecurityHeaders applies default frontend security headers.
func (f *FileSettings) setDefaultFrontendSecurityHeaders() {
	headers := &f.Server.Frontend.SecurityHeaders
	setDefaultFrontendPrimarySecurityHeaders(headers)
	setDefaultFrontendCrossOriginSecurityHeaders(headers)
	setDefaultFrontendMiscSecurityHeaders(headers)
}

// setDefaultFrontendPrimarySecurityHeaders applies base browser security headers.
func setDefaultFrontendPrimarySecurityHeaders(headers *FrontendSecurityHeaders) {
	if headers.Enabled == nil {
		enabled := true
		headers.Enabled = &enabled
	}

	if headers.ContentSecurityPolicy.IsZero() {
		headers.ContentSecurityPolicy = NewContentSecurityPolicyValueFromString(defaultContentSecurityPolicy)
	}

	if headers.StrictTransportSecurity.IsZero() {
		headers.StrictTransportSecurity = NewStrictTransportSecurityValueFromString(defaultStrictTransportSecurity)
	}

	if headers.XContentTypeOptions == "" {
		headers.XContentTypeOptions = "nosniff"
	}

	if headers.XFrameOptions == "" {
		headers.XFrameOptions = "DENY"
	}

	if headers.ReferrerPolicy == "" {
		headers.ReferrerPolicy = "no-referrer"
	}

	if headers.PermissionsPolicy.IsZero() {
		headers.PermissionsPolicy = NewPermissionsPolicyValueFromString(defaultPermissionsPolicy)
	}
}

// setDefaultFrontendCrossOriginSecurityHeaders applies cross-origin isolation headers.
func setDefaultFrontendCrossOriginSecurityHeaders(headers *FrontendSecurityHeaders) {
	if headers.CrossOriginOpenerPolicy == "" {
		headers.CrossOriginOpenerPolicy = securityHeaderValueSameOrigin
	}

	if headers.CrossOriginResourcePolicy == "" {
		headers.CrossOriginResourcePolicy = securityHeaderValueSameOrigin
	}

	if headers.CrossOriginEmbedderPolicy == "" {
		headers.CrossOriginEmbedderPolicy = "unsafe-none"
	}
}

// setDefaultFrontendMiscSecurityHeaders applies remaining frontend security header defaults.
func setDefaultFrontendMiscSecurityHeaders(headers *FrontendSecurityHeaders) {
	if headers.XPermittedCrossDomainPolicies == "" {
		headers.XPermittedCrossDomainPolicies = securityHeaderValueNone
	}

	if headers.XDNSPrefetchControl == "" {
		headers.XDNSPrefetchControl = "off"
	}
}

// setDefaultIDPSettings sets the default IDP settings if they are not already configured.
func (f *FileSettings) setDefaultIDPSettings() error {
	if f == nil || f.IDP == nil {
		return nil
	}

	if f.IDP.WebAuthn.RPDisplayName == "" {
		f.IDP.WebAuthn.RPDisplayName = "Nauthilus"
	}

	if f.IDP.WebAuthn.RPID == "" {
		f.IDP.WebAuthn.RPID = defaultWebAuthnRPID
	}

	if len(f.IDP.WebAuthn.RPOrigins) == 0 {
		f.IDP.WebAuthn.RPOrigins = []string{defaultWebAuthnRPOrigin}
	}

	return nil
}

// setDefaultTrustedProxies sets the default trusted proxies if they are not already configured.
func (f *FileSettings) setDefaultTrustedProxies() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if len(f.Server.TrustedProxies) == 0 {
		f.Server.TrustedProxies = []string{"127.0.0.1", "::1"}
	}

	return nil
}

// validateFrontend checks if the frontend-related directories exist.
func (f *FileSettings) validateFrontend() error {
	if f == nil || f.Server == nil {
		return nil
	}

	if !f.Server.Frontend.Enabled {
		return nil
	}

	// Check LanguageResources directory
	if f.Server.Frontend.LanguageResources != "" {
		if _, err := os.Stat(f.Server.Frontend.LanguageResources); os.IsNotExist(err) {
			return fmt.Errorf("frontend language resources directory does not exist: %s", f.Server.Frontend.LanguageResources)
		}
	}

	// Check HTMLStaticContentPath directory
	if f.Server.Frontend.HTMLStaticContentPath != "" {
		if _, err := os.Stat(f.Server.Frontend.HTMLStaticContentPath); os.IsNotExist(err) {
			return fmt.Errorf("frontend HTML static content directory does not exist: %s", f.Server.Frontend.HTMLStaticContentPath)
		}
	}

	if err := f.Server.Frontend.SecurityHeaders.ValidateComposedValues(); err != nil {
		return err
	}

	return nil
}

// validate ensures that the FileSettings object is correctly configured by running a series of validation and default-setting functions.
// Returns an error if any validation function fails, otherwise returns nil.
func (f *FileSettings) validate() (err error) {
	validators := []func() error{
		f.validateNoticeIgnoreFields,
		f.validatePolicySoftAllowlists,
		f.validateBruteForce,
		f.validatePassDBBackends,
		f.validateAppPasswords,
		f.validateHTTPListeners,
		f.validateAddress,
		f.validateTLSSettings,
		f.validateRemoteAuthorityClients,
		f.validateRemoteBackends,
		f.validatePlugins,
		// Normalizes the scopes of Lua hooks before any check reads them through HostScopes.
		f.validateLuaHooks,
		f.validateGRPCAuthServer,
		f.validateMetricsEndpointAuth,
		f.validateBackchannelBasicAuth,
		f.validateHistory,
		f.validateEtcd,
		f.validateSecretsVault,
		f.validateManagedLists,
		f.validateManagedListReferences,
		f.validateOperationsDiagnostics,
		f.validateOpenAPIValidation,
		f.validateBackendHealthCheckTLSModes,

		// Without errors, but fixing things
		f.setDefaultInstanceName,
		f.setDefaultDNSTimeout,
		f.setDefaultPosCacheTTL,
		f.setDefaultNegCacheTTL,
		f.setDefaultMasterUserFormat,
		f.setDefaultHeaders,
		f.setDefaultMaxConcurrentRequests,
		f.setDefaultPasswordHistory,
		f.setDefaultLanguageResources,
		f.setDefaultHTMLStaticContentPath,
		f.setDefaultDefaultLanguage,
		f.setDefaultBackendServerSettings,
		f.setDefaultSecuritySettings,
		f.setDefaultFrontendSettings,
		f.setDefaultIDPSettings,
		f.validateIdentityProtocols,
		f.validateGlobalWebAuthnRelatedOrigins,
		f.warnIDPOIDCScopeFindings,
		f.validateIDPOIDCHostedResources,
		f.validateMCPServer,
		f.materializeTenants,
		f.validateListenerAddressCollisions,
		f.setDefaultTrustedProxies,
		f.validateSecurityTxt,
		f.validateFrontend,
	}

	for _, validatorFunc := range validators {
		if err = validatorFunc(); err != nil {
			return err
		}
	}

	f.checkResourceLimits()

	return nil
}

// validateGRPCAuthServer validates the gRPC authority listener and its pinned tenant. The tenant reference is
// checked even while the listener is disabled, so a typo surfaces before the listener is enabled.
func (f *FileSettings) validateGRPCAuthServer() error {
	if err := f.validateTenantReference(grpcAuthorityPath+".tenant", f.GetRuntimeGRPCAuthServer().GetPinnedTenant()); err != nil {
		return err
	}

	return ValidateGRPCAuthServerConfig(f)
}

// validateBackendHealthCheckTLSModes validates target-local TLS transport semantics.
func (f *FileSettings) validateBackendHealthCheckTLSModes() error {
	if f == nil {
		return nil
	}

	for index, server := range f.GetBackendServers() {
		if err := server.validateTLSMode(); err != nil {
			return fmt.Errorf("auth.services.backend_health_checks.targets[%d].tls_mode: %w", index, err)
		}
	}

	return nil
}

// validatePlugins validates native plugin loader configuration.
func (f *FileSettings) validatePlugins() error {
	if f == nil {
		return nil
	}

	if err := ValidatePlugins(f.Plugins); err != nil {
		return err
	}

	f.warnPluginPasswordCache()

	return nil
}

func (f *FileSettings) validateMetricsEndpointAuth() error {
	basic := f.GetServer().GetMetricsEndpointAuth().GetBasicAuth()
	if !basic.IsEnabled() {
		return nil
	}

	var problems []string
	if strings.TrimSpace(basic.GetUsername()) == "" {
		problems = append(problems, "observability.metrics.endpoint_auth.basic.username")
	}

	if basic.GetPassword().IsZero() {
		problems = append(problems, "observability.metrics.endpoint_auth.basic.password")
	}

	if len(problems) > 0 {
		return fmt.Errorf("%s are required when observability.metrics.endpoint_auth.basic.enabled=true", strings.Join(problems, " and "))
	}

	return nil
}

func (f *FileSettings) validateOpenAPIValidation() error {
	validation := f.GetServer().GetOpenAPIValidation()
	if validation == nil {
		return nil
	}

	if err := validateOpenAPIValidationMode(validation); err != nil {
		return err
	}

	return validateOpenAPIValidationOperations(validation)
}

func validateOpenAPIValidationMode(validation *OpenAPIValidation) error {
	if validation.Enforce && !validation.Enabled {
		return fmt.Errorf("runtime.servers.http.openapi_validation.enabled must be true when enforce=true")
	}

	if validation.Enabled && !validation.Enforce {
		return fmt.Errorf("runtime.servers.http.openapi_validation.enforce must be true when enabled=true; warn-only runtime validation is not supported")
	}

	if !validation.Enabled && len(validation.Operations) == 0 {
		return nil
	}

	if validation.Enabled && len(validation.Operations) == 0 {
		return fmt.Errorf("runtime.servers.http.openapi_validation.operations must contain at least one operation when enabled=true")
	}

	return nil
}

func validateOpenAPIValidationOperations(validation *OpenAPIValidation) error {
	seen := make(map[string]struct{}, len(validation.Operations))
	allowedOperations := AllowedOpenAPIValidationOperations()

	for _, operation := range validation.Operations {
		if strings.TrimSpace(operation) != operation || operation == "" {
			return fmt.Errorf("runtime.servers.http.openapi_validation.operations contains an empty or whitespace-padded operation")
		}

		if !IsOpenAPIValidationOperationAllowed(operation) {
			return fmt.Errorf("runtime.servers.http.openapi_validation.operations contains unsupported operation %q; allowed operations: %s", operation, strings.Join(allowedOperations, ", "))
		}

		if _, exists := seen[operation]; exists {
			return fmt.Errorf("runtime.servers.http.openapi_validation.operations contains duplicate operation %q", operation)
		}

		seen[operation] = struct{}{}
	}

	return nil
}

func (f *FileSettings) validateTLSSettings() error {
	server := f.GetServer()
	if err := ValidateTLSCipherSuites(
		"runtime.servers.http.tls.cipher_suites",
		server.GetTLS().GetMinTLSVersion(),
		server.GetTLS().GetCipherSuites(),
	); err != nil {
		return err
	}

	return ValidateTLSCipherSuites(
		"runtime.clients.http.tls.cipher_suites",
		server.GetHTTPClient().GetTLS().GetMinTLSVersion(),
		server.GetHTTPClient().GetTLS().GetCipherSuites(),
	)
}

func (f *FileSettings) validateRemoteAuthorityClients() error {
	if f == nil {
		return nil
	}

	for name, authority := range f.GetNauthilusAuthorityClients() {
		path := "runtime.clients.grpc.nauthilus_authorities." + name
		if authority == nil {
			return fmt.Errorf("%s is empty", path)
		}

		if strings.TrimSpace(authority.GetAddress()) == "" {
			return fmt.Errorf("%s.address is required", path)
		}

		if err := checkAddress(authority.GetAddress()); err != nil {
			return fmt.Errorf("%s.address: %w", path, err)
		}

		if err := validateRemoteAuthorityCallerAuth(path, authority.GetCallerAuth(), f.developerMode); err != nil {
			return err
		}

		if err := validateRemoteAuthorityTLS(path, authority); err != nil {
			return err
		}
	}

	return nil
}

// validateRemoteAuthorityCallerAuth validates one isolated candidate's caller credentials.
func validateRemoteAuthorityCallerAuth(
	path string,
	callerAuth *AuthorityCallerAuthSection,
	developerMode bool,
) error {
	if callerAuth == nil || !callerAuth.HasCallerAuth() {
		return fmt.Errorf("%s.caller_auth requires caller auth for authority RPCs", path)
	}

	if err := validateRemoteAuthorityBasicAuth(path, callerAuth); err != nil {
		return err
	}

	oidc := &callerAuth.OIDCBearer
	if err := validateRemoteAuthorityOIDC(path, oidc); err != nil {
		return err
	}

	if err := validateAuthorityBearerCredentialForms(path, oidc); err != nil {
		return err
	}

	if oidc.HasStaticToken() && !developerMode && !oidc.StaticTokenAllowed() {
		return fmt.Errorf(
			"%s.caller_auth.oidc_bearer.%s requires developer_mode=true or static_token_emergency_mode=true",
			path, credentialFieldName("static_token", oidc.StaticToken),
		)
	}

	return nil
}

// validateAuthorityBearerCredentialForms refuses a credential written both inline and as a file.
func validateAuthorityBearerCredentialForms(path string, oidc *AuthorityOIDCBearerSection) error {
	prefix := path + ".caller_auth.oidc_bearer."

	if err := validateSecretOrFile(prefix+"static_token", oidc.StaticToken, oidc.StaticTokenFile); err != nil {
		return err
	}

	return validateSecretOrFile(prefix+"client_private_key", oidc.ClientPrivateKey, oidc.ClientPrivateKeyFile)
}

// validateSecretOrFile refuses a secret field that is set together with its deprecated *_file variant.
func validateSecretOrFile(path string, inline secret.Value, file string) error {
	if !inline.IsZero() && strings.TrimSpace(file) != "" {
		return fmt.Errorf("%s and %s_file are exclusive; set one of them", path, path)
	}

	return nil
}

func validateRemoteAuthorityBasicAuth(path string, callerAuth *AuthorityCallerAuthSection) error {
	if callerAuth == nil || !callerAuth.BasicAuth.IsEnabled() {
		return nil
	}

	if strings.TrimSpace(callerAuth.BasicAuth.GetUsername()) == "" {
		return fmt.Errorf("%s.caller_auth.basic_auth.username is required when basic_auth is enabled", path)
	}

	if callerAuth.BasicAuth.GetPassword().IsZero() {
		return fmt.Errorf("%s.caller_auth.basic_auth.password is required when basic_auth is enabled", path)
	}

	return nil
}

func validateRemoteAuthorityOIDC(path string, oidc *AuthorityOIDCBearerSection) error {
	if oidc == nil || !oidc.IsEnabled() {
		return nil
	}

	if oidc.GetMode() != AuthorityClientCredentialsMode {
		return fmt.Errorf("%s.caller_auth.oidc_bearer.mode must be %s", path, AuthorityClientCredentialsMode)
	}

	if strings.TrimSpace(oidc.GetTokenEndpoint()) == "" {
		return fmt.Errorf("%s.caller_auth.oidc_bearer.token_endpoint is required", path)
	}

	if strings.TrimSpace(oidc.GetClientID()) == "" {
		return fmt.Errorf("%s.caller_auth.oidc_bearer.client_id is required", path)
	}

	return validateRemoteAuthorityOIDCMethod(path, oidc)
}

func validateRemoteAuthorityOIDCMethod(path string, oidc *AuthorityOIDCBearerSection) error {
	switch oidc.GetTokenEndpointAuthMethod() {
	case AuthorityClientSecretBasicAuth, AuthorityClientSecretPostAuth:
		if oidc.GetClientSecret().IsZero() {
			return fmt.Errorf("%s.caller_auth.oidc_bearer.client_secret is required for %s", path, oidc.GetTokenEndpointAuthMethod())
		}
	case AuthorityPrivateKeyJWTAuth:
		if !oidc.HasClientPrivateKey() {
			return fmt.Errorf("%s.caller_auth.oidc_bearer.client_private_key or client_private_key_file is required for %s", path, AuthorityPrivateKeyJWTAuth)
		}
	default:
		return fmt.Errorf("%s.caller_auth.oidc_bearer.token_endpoint_auth_method is required", path)
	}

	return nil
}

func validateRemoteAuthorityTLS(path string, authority *NauthilusAuthorityClientSection) error {
	if authority == nil {
		return nil
	}

	tlsConfig := authority.GetTLS()
	if !tlsConfig.IsEnabled() && !isLoopbackListenAddress(authority.GetAddress()) {
		return fmt.Errorf("%s.address %q requires TLS; plaintext authority gRPC is only allowed on loopback targets", path, authority.GetAddress())
	}

	if !tlsConfig.IsEnabled() {
		return nil
	}

	if tlsConfig.GetMinTLSVersion() != defaultTLSMinVersion && tlsConfig.GetMinTLSVersion() != TLSVersion13 {
		return fmt.Errorf("%s.tls.min_tls_version must be TLS1.2 or TLS1.3", path)
	}

	if !isLoopbackListenAddress(authority.GetAddress()) {
		if tlsConfig.CA == "" || tlsConfig.Cert == "" || tlsConfig.Key == "" {
			return fmt.Errorf("%s.tls requires mTLS ca, cert, and key for split-deployment authority targets", path)
		}
	}

	if (tlsConfig.Cert == "") != (tlsConfig.Key == "") {
		return fmt.Errorf("%s.tls.cert and %s.tls.key must be configured together", path, path)
	}

	return nil
}

func (f *FileSettings) validateRemoteBackends() error {
	if f == nil || f.Auth == nil {
		return nil
	}

	authorities := f.GetNauthilusAuthorityClients()
	for name, backend := range f.Auth.Backends.Remote {
		if err := validateRemoteBackendDefinition(name, backend, authorities); err != nil {
			return err
		}
	}

	return f.validateRemoteBackendOrder()
}

func validateRemoteBackendDefinition(
	name string,
	backend *RemoteBackendSection,
	authorities map[string]*NauthilusAuthorityClientSection,
) error {
	path := "auth.backends.remote." + name
	if backend == nil {
		return fmt.Errorf("%s is empty", path)
	}

	if backend.GetAuthority() == "" {
		return fmt.Errorf("%s.authority is required", path)
	}

	if _, ok := authorities[backend.GetAuthority()]; !ok {
		return fmt.Errorf("%s.authority references unknown authority %q", path, backend.GetAuthority())
	}

	if backend.GetMode() != RemoteBackendModeNauthilus {
		return fmt.Errorf("%s.mode must be %q", path, RemoteBackendModeNauthilus)
	}

	return validateRemoteBackendOperations(path, backend.GetAllowedOperations())
}

func validateRemoteBackendOperations(path string, operations []string) error {
	if len(operations) == 0 {
		return fmt.Errorf("%s.allowed_operations must contain at least one operation", path)
	}

	for index, operation := range operations {
		if _, ok := validRemoteBackendOperations[operation]; !ok {
			return fmt.Errorf("%s.allowed_operations[%d] contains unsupported operation %q", path, index, operation)
		}
	}

	return nil
}

func (f *FileSettings) validateRemoteBackendOrder() error {
	for _, backend := range f.GetServer().GetBackends() {
		if backend.Get() != definitions.BackendRemote {
			continue
		}

		name := backend.GetName()
		if definitions.IsDefaultBackendName(name) {
			name = RemoteBackendDefaultName
		}

		if _, ok := f.GetRemoteBackend(name); !ok {
			return fmt.Errorf("auth.backends.order references remote backend %q but auth.backends.remote.%s is missing", name, name)
		}
	}

	return nil
}

// RuntimeGRPCAuthServerProvider exposes the gRPC authority listener settings.
type RuntimeGRPCAuthServerProvider interface {
	GetRuntimeGRPCAuthServer() *RuntimeGRPCAuthServerSection
	GetServer() *ServerSection
}

// ValidateGRPCAuthServerConfig validates the gRPC authority listener and its
// shared backchannel caller authentication requirements.
func ValidateGRPCAuthServerConfig(provider RuntimeGRPCAuthServerProvider) error {
	if provider == nil {
		return nil
	}

	grpcAuth := provider.GetRuntimeGRPCAuthServer()
	if !grpcAuth.IsEnabled() {
		return nil
	}

	applyDefaultGRPCAuthAddress(grpcAuth)

	if err := validateGRPCAuthAddress(grpcAuth); err != nil {
		return err
	}

	if err := validateGRPCAuthBackchannelAuth(provider.GetServer()); err != nil {
		return err
	}

	if err := validateGRPCKeepAlive(grpcAuthorityKeepAlivePath, grpcAuth.GetKeepAlive()); err != nil {
		return err
	}

	return validateGRPCAuthTLS(grpcAuth)
}

const (
	grpcAuthorityPath          = "runtime.servers.grpc.authority"
	grpcAuthorityKeepAlivePath = grpcAuthorityPath + ".keep_alive"
)

// validateGRPCKeepAlive rejects negative connection lifetime settings and a
// grace period that cannot take effect because connection ageing is disabled.
func validateGRPCKeepAlive(path string, keepAlive *RuntimeGRPCKeepAliveSection) error {
	durations := []struct {
		value *time.Duration
		name  string
	}{
		{name: "max_connection_age", value: keepAlive.MaxConnectionAge},
		{name: "max_connection_age_grace", value: keepAlive.MaxConnectionAgeGrace},
		{name: "max_connection_idle", value: &keepAlive.MaxConnectionIdle},
		{name: "min_ping_interval", value: &keepAlive.MinPingInterval},
	}

	for _, duration := range durations {
		if duration.value != nil && *duration.value < 0 {
			return fmt.Errorf("%s.%s must not be negative", path, duration.name)
		}
	}

	grace := keepAlive.MaxConnectionAgeGrace
	if grace != nil && *grace > 0 && keepAlive.GetMaxConnectionAge() == 0 {
		return fmt.Errorf("%s.max_connection_age_grace requires %s.max_connection_age > 0", path, path)
	}

	return nil
}

// applyDefaultGRPCAuthAddress applies the default gRPC authority listen address.
func applyDefaultGRPCAuthAddress(grpcAuth *RuntimeGRPCAuthServerSection) {
	if grpcAuth.Address == "" {
		grpcAuth.Address = defaultGRPCAuthorityAddress
	}
}

// validateGRPCAuthAddress validates the gRPC authority listen address.
func validateGRPCAuthAddress(grpcAuth *RuntimeGRPCAuthServerSection) error {
	if err := checkAddress(grpcAuth.GetAddress()); err != nil {
		return fmt.Errorf("runtime.servers.grpc.authority.address: %w", err)
	}

	return nil
}

// validateGRPCAuthBackchannelAuth validates caller authentication for gRPC authority.
func validateGRPCAuthBackchannelAuth(server *ServerSection) error {
	if server == nil || (!server.GetBasicAuth().IsEnabled() && !server.GetOIDCAuth().IsEnabled()) {
		return fmt.Errorf("runtime.servers.grpc.authority.enabled requires auth.backchannel.basic_auth.enabled=true or auth.backchannel.oidc_bearer.enabled=true")
	}

	if server.GetBasicAuth().IsEnabled() {
		return validateGRPCAuthBasicAuth(server)
	}

	return nil
}

// validateGRPCAuthBasicAuth requires a usable backchannel Basic credential: the unrestricted pair or at least one
// scoped credential. Without scoped credentials it names the missing fields of the unrestricted pair.
func validateGRPCAuthBasicAuth(server *ServerSection) error {
	if basicAuth := server.GetBasicAuth(); basicAuth.HasUnrestrictedCredential() || len(basicAuth.GetUsers()) > 0 {
		return nil
	}

	var problems []string

	if strings.TrimSpace(server.GetBasicAuth().GetUsername()) == "" {
		problems = append(problems, "auth.backchannel.basic_auth.username")
	}

	if server.GetBasicAuth().GetPassword().IsZero() {
		problems = append(problems, "auth.backchannel.basic_auth.password")
	}

	if len(problems) > 0 {
		return fmt.Errorf("%s are required when runtime.servers.grpc.authority.enabled=true and auth.backchannel.basic_auth.enabled=true", strings.Join(problems, " and "))
	}

	return nil
}

// validateGRPCAuthTLS validates TLS requirements for gRPC authority.
func validateGRPCAuthTLS(grpcAuth *RuntimeGRPCAuthServerSection) error {
	tlsConfig := grpcAuth.GetTLS()
	if !tlsConfig.IsEnabled() && !isLoopbackListenAddress(grpcAuth.GetAddress()) {
		return fmt.Errorf("runtime.servers.grpc.authority.address %q requires TLS; plaintext gRPC is only allowed on loopback addresses", grpcAuth.GetAddress())
	}

	if tlsConfig.RequiresClientCert() && !tlsConfig.IsEnabled() {
		return fmt.Errorf("runtime.servers.grpc.authority.tls.require_client_cert requires runtime.servers.grpc.authority.tls.enabled=true")
	}

	if !tlsConfig.IsEnabled() {
		return nil
	}

	if tlsConfig.GetCert() == "" || tlsConfig.GetKey() == "" {
		return fmt.Errorf("runtime.servers.grpc.authority.tls.cert and runtime.servers.grpc.authority.tls.key are required when gRPC TLS is enabled")
	}

	if tlsConfig.GetMinTLSVersion() != "TLS1.2" && tlsConfig.GetMinTLSVersion() != TLSVersion13 {
		return fmt.Errorf("runtime.servers.grpc.authority.tls.min_tls_version must be TLS1.2 or TLS1.3")
	}

	if tlsConfig.RequiresClientCert() && tlsConfig.GetClientCA() == "" {
		return fmt.Errorf("runtime.servers.grpc.authority.tls.client_ca is required when require_client_cert is true")
	}

	return nil
}

func isLoopbackListenAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}

	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}

	return ip.IsLoopback()
}

func (f *FileSettings) validateSecurityTxt() error {
	if f == nil || f.Server == nil || !f.Server.SecurityTxt.IsEnabled() {
		return nil
	}

	securityTxt := f.Server.SecurityTxt
	if len(securityTxt.GetContacts()) == 0 {
		return fmt.Errorf("runtime.servers.http.security_txt.contacts must contain at least one URI when security_txt is enabled")
	}

	expires := strings.TrimSpace(securityTxt.GetExpires())

	expiresAfter := securityTxt.GetExpiresAfter()
	switch {
	case expiresAfter < 0:
		return fmt.Errorf("runtime.servers.http.security_txt.expires_after must be greater than zero")
	case expires != "" && expiresAfter != 0:
		return fmt.Errorf("runtime.servers.http.security_txt.expires and runtime.servers.http.security_txt.expires_after are mutually exclusive")
	case expires == "" && expiresAfter <= 0:
		return fmt.Errorf("runtime.servers.http.security_txt.expires or runtime.servers.http.security_txt.expires_after must be set when security_txt is enabled")
	case expiresAfter > 365*24*time.Hour:
		return fmt.Errorf("runtime.servers.http.security_txt.expires_after must be less than or equal to 8760h")
	}

	if expires != "" {
		return validateSecurityTxtStaticExpires(expires, securityTxt)
	}

	return validateSecurityTxtFields(securityTxt)
}

func validateSecurityTxtStaticExpires(expires string, securityTxt SecurityTxt) error {
	if _, err := time.Parse(time.RFC3339, expires); err != nil {
		return fmt.Errorf("runtime.servers.http.security_txt.expires must be an RFC3339 timestamp: %w", err)
	}

	return validateSecurityTxtFields(securityTxt)
}

func validateSecurityTxtFields(securityTxt SecurityTxt) error {
	if err := validateSecurityTxtURIs("contacts", securityTxt.GetContacts()); err != nil {
		return err
	}

	if err := validateSecurityTxtURIs("canonical", securityTxt.GetCanonical()); err != nil {
		return err
	}

	if err := validateSecurityTxtURIs("encryption", securityTxt.GetEncryption()); err != nil {
		return err
	}

	if err := validateSecurityTxtURIs("acknowledgments", securityTxt.GetAcknowledgments()); err != nil {
		return err
	}

	if err := validateSecurityTxtURIs("policy", securityTxt.GetPolicy()); err != nil {
		return err
	}

	if err := validateSecurityTxtURIs("hiring", securityTxt.GetHiring()); err != nil {
		return err
	}

	if err := validateSecurityTxtServedFile("encryption", securityTxt.GetEncryptionFile(), securityTxt.GetEncryptionURI()); err != nil {
		return err
	}

	if err := validateSecurityTxtServedFile("policy", securityTxt.GetPolicyFile(), securityTxt.GetPolicyURI()); err != nil {
		return err
	}

	if err := validateSecurityTxtServedRoutes(securityTxt); err != nil {
		return err
	}

	return nil
}

func validateSecurityTxtServedFile(field string, filePath string, publicURI string) error {
	filePath = strings.TrimSpace(filePath)

	publicURI = strings.TrimSpace(publicURI)
	if filePath == "" && publicURI == "" {
		return nil
	}

	if filePath == "" || publicURI == "" {
		return fmt.Errorf("runtime.servers.http.security_txt.%s_file and runtime.servers.http.security_txt.%s_uri must be configured together", field, field)
	}

	if err := validateSecurityTxtURIs(field+"_uri", []string{publicURI}); err != nil {
		return err
	}

	if info, err := os.Stat(filePath); err != nil {
		return fmt.Errorf("runtime.servers.http.security_txt.%s_file cannot be read: %w", field, err)
	} else if info.IsDir() {
		return fmt.Errorf("runtime.servers.http.security_txt.%s_file must be a file", field)
	}

	return nil
}

func validateSecurityTxtServedRoutes(securityTxt SecurityTxt) error {
	routes := make(map[string]string)

	if err := addSecurityTxtServedRoute(routes, "encryption", securityTxt.GetEncryptionURI()); err != nil {
		return err
	}

	if err := addSecurityTxtServedRoute(routes, "policy", securityTxt.GetPolicyURI()); err != nil {
		return err
	}

	return nil
}

func addSecurityTxtServedRoute(routes map[string]string, field string, publicURI string) error {
	publicURI = strings.TrimSpace(publicURI)
	if publicURI == "" {
		return nil
	}

	parsed, err := url.Parse(publicURI)
	if err != nil || parsed.Path == "" || !strings.HasPrefix(parsed.Path, "/") {
		return fmt.Errorf("runtime.servers.http.security_txt.%s_uri must contain an absolute path", field)
	}

	if parsed.Path == "/.well-known/security.txt" {
		return fmt.Errorf("runtime.servers.http.security_txt.%s_uri must not reuse /.well-known/security.txt", field)
	}

	if previous, found := routes[parsed.Path]; found {
		return fmt.Errorf("runtime.servers.http.security_txt.%s_uri route %q duplicates %s_uri", field, parsed.Path, previous)
	}

	routes[parsed.Path] = field

	return nil
}

func validateSecurityTxtURIs(field string, values []string) error {
	for index, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			return fmt.Errorf("runtime.servers.http.security_txt.%s[%d] must not be empty", field, index)
		}

		parsed, err := url.ParseRequestURI(trimmed)
		if err != nil || parsed.Scheme == "" {
			return fmt.Errorf("runtime.servers.http.security_txt.%s[%d] must be a URI", field, index)
		}

		if (parsed.Scheme == uriSchemeHTTP || parsed.Scheme == uriSchemeHTTPS) && parsed.Scheme != uriSchemeHTTPS {
			return fmt.Errorf("runtime.servers.http.security_txt.%s[%d] web URI must use https", field, index)
		}
	}

	return nil
}

// validateLuaHooks normalizes the scopes of every Lua hook and refuses alias locations that collide.
func (f *FileSettings) validateLuaHooks() error {
	if f == nil || !f.HaveLuaHooks() {
		return nil
	}

	if err := f.normalizeLuaHookScopes(); err != nil {
		return err
	}

	aliases := make(map[string]int)

	for idx, luaHook := range f.GetLua().GetHooks() {
		aliasLocation := strings.TrimSpace(luaHook.GetAliasLocation())
		if aliasLocation == "" {
			continue
		}

		canonicalLocation := definitions.CustomHookPathPrefix + strings.TrimLeft(luaHook.GetLocation(), "/")
		if aliasLocation == canonicalLocation {
			return fmt.Errorf("auth.controls.lua.hooks[%d].http_alias_location duplicates canonical hook location %q", idx, canonicalLocation)
		}

		if strings.HasPrefix(aliasLocation, definitions.CustomHookPathPrefix) {
			return fmt.Errorf("auth.controls.lua.hooks[%d].http_alias_location must not use reserved custom hook prefix %q", idx, definitions.CustomHookPathPrefix)
		}

		aliasKey := strings.ToUpper(luaHook.GetMethod()) + ":" + aliasLocation
		if previous, found := aliases[aliasKey]; found {
			return fmt.Errorf("auth.controls.lua.hooks[%d].http_alias_location duplicates auth.controls.lua.hooks[%d] for %s %q", idx, previous, luaHook.GetMethod(), aliasLocation)
		}

		aliases[aliasKey] = idx
	}

	return nil
}

// normalizeLuaHookScopes trims the scopes of every Lua hook and refuses one that is no scope token, with the
// rule plugin hooks follow. The hook then compares the same token the issuer hands out and the managed client
// rules know; an empty or malformed entry cannot leave a hook open by accident.
func (f *FileSettings) normalizeLuaHookScopes() error {
	hooks := f.GetLua().GetHooks()

	for index := range hooks {
		normalized, err := pluginapi.NormalizeHookRequiredScopes(hooks[index].Scopes)
		if err != nil {
			return fmt.Errorf("auth.controls.lua.hooks[%d].scopes: %w", index, err)
		}

		hooks[index].Scopes = normalized
	}

	return nil
}

func (f *FileSettings) checkResourceLimits() {
	maxConcurrent := int(f.GetServer().GetMaxConcurrentRequests())
	if maxConcurrent <= 0 {
		return
	}

	f.checkLDAPResourceLimits(maxConcurrent)
	warnSmallBackendPool("redis", f.GetServer().GetRedis().GetPoolSize(), maxConcurrent)
	f.checkRedisTimeoutLimits()
}

// checkLDAPResourceLimits warns about LDAP pools that are small for the request limit.
func (f *FileSettings) checkLDAPResourceLimits(maxConcurrent int) {
	if f.LDAP == nil {
		return
	}

	if cfg, ok := f.LDAP.GetConfig().(*LDAPConf); ok && cfg != nil {
		defaultLDAPPool := "ldap." + definitions.DefaultBackendName
		warnSmallBackendPool(defaultLDAPPool+".lookup", cfg.GetLookupPoolSize(), maxConcurrent)
		warnSmallBackendPool(defaultLDAPPool+".auth", cfg.GetAuthPoolSize(), maxConcurrent)
	}

	for name, cfg := range f.LDAP.GetOptionalLDAPPools() {
		if cfg != nil {
			warnSmallBackendPool("ldap."+name+".lookup", cfg.GetLookupPoolSize(), maxConcurrent)
			warnSmallBackendPool("ldap."+name+".auth", cfg.GetAuthPoolSize(), maxConcurrent)
		}
	}
}

// warnSmallBackendPool emits an operator warning for undersized backend pools.
func warnSmallBackendPool(name string, poolSize int, maxConcurrent int) {
	if poolSize <= 0 || poolSize >= maxConcurrent/20 || poolSize >= 50 {
		return
	}

	safeWarn(
		"msg", "backend pool size is very small compared to max_concurrent_requests",
		"pool", name,
		"size", poolSize,
		"max_concurrent", maxConcurrent,
		"recommendation", "increase pool size to avoid exhaustion under load",
	)
}

// checkRedisTimeoutLimits warns about Redis timeout settings that are too short.
func (f *FileSettings) checkRedisTimeoutLimits() {
	redisCfg := f.GetServer().GetRedis()
	if redisCfg.GetReadTimeout() < 200*time.Millisecond {
		safeWarn(
			"msg", "Redis read timeout is very short",
			"timeout", redisCfg.GetReadTimeout(),
			"recommendation", "increase read_timeout to avoid i/o timeouts under load",
		)
	}

	if redisCfg.GetWriteTimeout() < 200*time.Millisecond {
		safeWarn(
			"msg", "Redis write timeout is very short",
			"timeout", redisCfg.GetWriteTimeout(),
			"recommendation", "increase write_timeout to avoid i/o timeouts under load",
		)
	}

	if redisCfg.GetPoolTimeout() < 200*time.Millisecond {
		safeWarn(
			"msg", "Redis pool timeout is very short",
			"timeout", redisCfg.GetPoolTimeout(),
			"recommendation", "increase pool_timeout to avoid connection exhaustion errors under load",
		)
	}
}

// warnDeprecatedConfig logs deprecation warnings for all known deprecated config fields.
func (f *FileSettings) warnDeprecatedConfig() {
	if f == nil {
		return
	}

	// LDAP: pool_only (deprecated) → lookup_pool_only
	if f.LDAP != nil {
		if cfg, _ := f.LDAP.GetConfig().(*LDAPConf); cfg != nil {
			warnDeprecatedLDAP(definitions.DefaultBackendName, cfg)
		}

		for name, cfg := range f.LDAP.GetOptionalLDAPPools() {
			if cfg != nil {
				warnDeprecatedLDAP(name, cfg)
			}
		}
	}

	// Server-level deprecations
	srv := f.GetServer()
	if srv != nil {
		// Compression
		warnDeprecatedCompression("runtime.servers.http.compression", &srv.Compression)
		// Redis Cluster
		warnDeprecatedRedisCluster("storage.redis.cluster", &srv.Redis.Cluster)
		// Redis standalone replica
		warnDeprecatedRedisReplica("storage.redis.replica", &srv.Redis.Replica)
		// Dedup: distributed_enabled and in_process_enabled have been removed; warn if set
		warnDeprecatedDedup(&srv.Dedup)
		// Timings: singleflight_work has been removed; warn if set
		warnDeprecatedTimeout(&srv.Timeouts)
	}

	// RBL deprecations
	if rbl := f.GetRBLs(); rbl != nil {
		for i := range rbl.Lists {
			warnDeprecatedRBL(i, &rbl.Lists[i])
		}
	}

	// IDP remember_me_ttl moved from per-client/per-SP settings to a global IDP setting.
	warnDeprecatedIDPRememberMe(f.GetIDP())

	// Secret *_file keys: the reference syntax ${file:/path} replaces them.
	for _, warning := range f.deprecatedSecretFileWarnings() {
		safeWarn("msg", "deprecated configuration parameter", "warning", warning)
	}

	// Brute force: brute_force learning is retired because ban rejections are never counted.
	for _, warning := range f.GetBruteForce().retiredLearningWarnings() {
		safeWarn("msg", "deprecated configuration parameter", "warning", warning)
	}
}

// warnUnsupportedConfig logs warnings for unsupported configuration parameters.
func (f *FileSettings) warnUnsupportedConfig() {
	if f == nil {
		return
	}

	for _, warning := range f.GetIDP().warnUnsupported() {
		safeWarn("msg", "unsupported configuration parameter", "warning", warning)
	}
}

func isSupportedCustomScopeExtraKey(key string) bool {
	const localizedDescriptionPrefix = "description_"

	if !strings.HasPrefix(key, localizedDescriptionPrefix) {
		return false
	}

	locale := strings.TrimSpace(strings.TrimPrefix(key, localizedDescriptionPrefix))
	if locale == "" {
		return false
	}

	for _, char := range locale {
		if char >= 'a' && char <= 'z' {
			continue
		}

		if char >= 'A' && char <= 'Z' {
			continue
		}

		if char >= '0' && char <= '9' {
			continue
		}

		if char == '-' || char == '_' {
			continue
		}

		return false
	}

	return true
}

func isSupportedRootExtraKey(key string) bool {
	if isConfigExtensionKey(key) {
		return true
	}

	// Environment settings are provided via config/env.go and may appear in
	// merged Viper settings although they are intentionally not part of FileSettings.
	return key == "developer_mode"
}

func isConfigExtensionKey(key string) bool {
	if len(key) < 3 {
		return false
	}

	return (key[0] == 'x' || key[0] == 'X') && key[1] == '-'
}

// safeWarn logs a warning using go-kit logger when available; otherwise falls back to slog.
func safeWarn(keyvals ...any) {
	var msg string

	args := make([]any, 0, len(keyvals))
	for i := 0; i+1 < len(keyvals); i += 2 {
		k, ok := keyvals[i].(string)
		if !ok {
			continue
		}

		if strings.EqualFold(k, "msg") {
			if s, ok := keyvals[i+1].(string); ok {
				msg = s

				continue
			}
		}

		args = append(args, slog.Any(k, keyvals[i+1]))
	}

	if msg == "" {
		msg = "deprecated configuration"
	}

	slog.Warn(msg, args...)
}

// warnDeprecatedLDAP logs a warning if the 'pool_only' field in the LDAP configuration is used, as it is deprecated.
func warnDeprecatedLDAP(backend string, cfg *LDAPConf) {
	if cfg == nil {
		return
	}

	if cfg.PoolOnly {
		safeWarn(
			"component", "config",
			"backend", backend,
			"deprecated", "ldap.config.pool_only",
			"msg", "'pool_only' is deprecated – please migrate to 'lookup_pool_only'",
		)
	}
}

// warnDeprecatedCompression logs warnings for deprecated compression fields in the provided compression configuration.
// It checks if compression.level and compression.content_types are used and issues warnings advising updates.
// Parameter where specifies the configuration context location, and c is the Compression object to evaluate.
func warnDeprecatedCompression(where string, c *Compression) {
	if c == nil {
		return
	}

	if c.Level > 0 {
		safeWarn(
			"component", "config",
			"location", where,
			"deprecated", "compression.level",
			"msg", "'level' is deprecated – please use 'level_gzip'",
		)
	}

	if len(c.ContentTypes) > 0 {
		safeWarn(
			"component", "config",
			"location", where,
			"deprecated", "compression.content_types",
			"msg", "'content_types' is deprecated and has no effect",
		)
	}
}

// warnDeprecatedRedisCluster logs a warning if the Redis Cluster `read_only` field is used, as it is deprecated.
func warnDeprecatedRedisCluster(where string, c *Cluster) {
	if c == nil {
		return
	}

	if c.ReadOnly {
		safeWarn(
			"component", "config",
			"location", where,
			"deprecated", "redis.cluster.read_only",
			"msg", "'read_only' is deprecated – please use 'route_reads_to_replicas'",
		)
	}
}

// warnDeprecatedRedisReplica logs a deprecation warning if the "address" field is used instead of "addresses" in Redis replica configuration.
func warnDeprecatedRedisReplica(where string, r *Replica) {
	if r == nil {
		return
	}

	if r.Address != "" {
		safeWarn(
			"component", "config",
			"location", where,
			"deprecated", "redis.replica.address",
			"msg", "'address' is deprecated – please use 'addresses'",
		)
	}
}

// warnDeprecatedDedup warns if deprecated dedup configuration is present.
// Specifically, 'runtime.servers.http.dedup.distributed_enabled' has been removed and is ignored.
func warnDeprecatedDedup(d *Dedup) {
	if d == nil {
		return
	}

	if d.DistributedEnabled {
		safeWarn(
			"component", "config",
			"location", "runtime.servers.http.dedup",
			"deprecated", "dedup.distributed_enabled",
			"msg", "'runtime.servers.http.dedup.distributed_enabled' is deprecated and ignored – distributed dedup has been removed",
		)
	}

	if d.InProcessEnabled {
		safeWarn(
			"component", "config",
			"location", "runtime.servers.http.dedup",
			"deprecated", "dedup.in_process_enabled",
			"msg", "'runtime.servers.http.dedup.in_process_enabled' is deprecated and ignored – in-process dedup has been removed",
		)
	}
}

func warnDeprecatedRBL(index int, r *RBL) {
	if r == nil {
		return
	}

	if r.ReturnCode != "" {
		safeWarn(
			"component", "config",
			"list_index", index,
			"deprecated", "rbl.lists[].return_code",
			"msg", "'return_code' is deprecated – please use 'return_codes'",
		)
	}
}

func warnDeprecatedTimeout(t *Timeouts) {
	if t == nil {
		return
	}

	if t.SingleflightWork != time.Duration(0) {
		safeWarn(
			"component", "config",
			"location", "runtime.timeouts",
			"deprecated", "timeouts.singleflight_work",
			"msg", "'runtime.timeouts.singleflight_work' is deprecated and ignored – singleflight_work has been removed",
		)
	}
}

func warnDeprecatedIDPRememberMe(idpCfg *IDPSection) {
	if idpCfg == nil {
		return
	}

	globalSet := idpCfg.RememberMeTTL > 0

	msg := "'remember_me_ttl' is deprecated at client/service-provider level – please use 'identity.session.remember_me_ttl'"
	if globalSet {
		msg += " (legacy value is ignored because global identity.session.remember_me_ttl is set)"
	}

	for _, client := range idpCfg.OIDC.Clients {
		if client.RememberMeTTL <= 0 {
			continue
		}

		safeWarn(
			"component", "config",
			"location", "identity.oidc.clients",
			"client_id", client.ClientID,
			"deprecated", "identity.oidc.clients[].remember_me_ttl",
			"msg", msg,
		)
	}

	for _, sp := range idpCfg.SAML2.ServiceProviders {
		if sp.RememberMeTTL <= 0 {
			continue
		}

		safeWarn(
			"component", "config",
			"location", "identity.saml.service_providers",
			"entity_id", sp.EntityID,
			"deprecated", "identity.saml.service_providers[].remember_me_ttl",
			"msg", msg,
		)
	}
}

// HasRuntimeModule checks if the given runtimeModule exists in the LoadableConfig's RuntimeModules list
func (f *FileSettings) HasRuntimeModule(runtimeModule string) bool {
	if f == nil {
		return false
	}

	for _, item := range f.GetServer().RuntimeModules {
		if item.Get() == runtimeModule {
			return true
		}
	}

	return false
}

// ShouldRunControl checks if a given runtimeModule is enabled and should be executed in the current auth context (noAuth).
func (f *FileSettings) ShouldRunControl(runtimeModule string, noAuth bool) bool {
	if f == nil {
		return false
	}

	for _, item := range f.GetServer().RuntimeModules {
		if item.Get() == runtimeModule {
			return !noAuth
		}
	}

	return false
}

// processVerboseLevel parses the input, sets the verbosity level, and returns a Verbosity instance or an error.
func processVerboseLevel(input any) (any, error) {
	verbosity := Verbosity{}
	err := verbosity.Set(input.(string))

	return verbosity, err
}

// stringSettable is implemented by config types that can be initialized from a string.
type stringSettable interface {
	Set(string) error
}

// processStringSettableSlice is a generic helper that parses input (string, []string, or []any)
// into a typed slice of pointer elements, each initialized via its Set method.
func processStringSettableSlice[T stringSettable](input any, newFn func() T) (any, error) {
	var items []T

	add := func(data string) error {
		item := newFn()
		if err := item.Set(data); err != nil {
			return err
		}

		items = append(items, item)

		return nil
	}

	switch data := input.(type) {
	case string:
		if err := add(data); err != nil {
			return nil, err
		}
	case []string:
		for _, s := range data {
			if err := add(s); err != nil {
				return nil, err
			}
		}
	case []any:
		for _, v := range data {
			str, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("invalid value in array, expected string, got %T", v)
			}

			if err := add(str); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("invalid type %T, expected string or []string", data)
	}

	return items, nil
}

// processDebugModules processes the input to generate a slice of DbgModule pointers or returns an error for invalid inputs.
func processDebugModules(input any) (any, error) {
	return processStringSettableSlice(input, func() *DbgModule { return &DbgModule{} })
}

// processControls converts input values into a slice of Control pointers or returns an error for invalid input types or values.
func processControls(input any) (any, error) {
	return processStringSettableSlice(input, func() *Control { return &Control{} })
}

// processRuntimeModules converts input values into a slice of RuntimeModule pointers or returns an error for invalid input types or values.
func processRuntimeModules(input any) (any, error) {
	return processStringSettableSlice(input, func() *RuntimeModule { return &RuntimeModule{} })
}

// processServices converts input values into a slice of Service pointers or returns an error for invalid input types or values.
func processServices(input any) (any, error) {
	return processStringSettableSlice(input, func() *Service { return &Service{} })
}

// processProtocols processes the input to generate a slice of Protocol pointers or returns an error for invalid inputs.
// The input can be a string, a slice of strings, or a slice of any containing strings.
func processProtocols(input any) (any, error) {
	var protocols []*Protocol

	addProtocol := func(data string) {
		protocol := &Protocol{}

		protocol.Set(data)

		protocols = append(protocols, protocol)
	}

	switch data := input.(type) {
	case string:
		addProtocol(data)
	case []string:
		for _, protocol := range data {
			addProtocol(protocol)
		}
	case []any:
		for _, protocol := range data {
			str, ok := protocol.(string)
			if !ok {
				return nil, fmt.Errorf("invalid value in array, expected string, got %T", protocol)
			}

			addProtocol(str)
		}
	default:
		return nil, fmt.Errorf("invalid type %T, expected string or []string", data)
	}

	return protocols, nil
}

// processBackends processes the input to create and configure a list of Backend instances, returning them or an error.
func processBackends(input any) (any, error) {
	return processStringSettableSlice(input, func() *Backend { return &Backend{} })
}

// createDecoderOption returns a viper.DecoderConfigOption to configure a mapstructure decoder with custom DecodeHook functions.
// The DecodeHook functions handle conversions to specific types such as Verbosity, DbgModule, Control, Service, Protocol, and Backend.
func createDecoderOption() viper.DecoderConfigOption {
	return func(config *mapstructure.DecoderConfig) {
		config.DecodeHook = mapstructure.ComposeDecodeHookFunc(config.DecodeHook, projectDecodeHook())
	}
}

// projectDecodeHook converts decoded values into the project's own configuration types, such as secret.Value.
func projectDecodeHook() mapstructure.DecodeHookFunc {
	types := newDecoderHookTypes()

	return func(_ reflect.Type, to reflect.Type, data any) (any, error) {
		return types.decode(to, data)
	}
}

type decoderHookTypes struct {
	verbosityType               reflect.Type `mapstructure:"-"`
	debugModulesType            reflect.Type `mapstructure:"-"`
	runtimeModulesType          reflect.Type `mapstructure:"-"`
	controlsType                reflect.Type `mapstructure:"-"`
	servicesType                reflect.Type `mapstructure:"-"`
	protocolsType               reflect.Type `mapstructure:"-"`
	backendsType                reflect.Type `mapstructure:"-"`
	contentSecurityPolicyType   reflect.Type `mapstructure:"-"`
	permissionsPolicyType       reflect.Type `mapstructure:"-"`
	strictTransportSecurityType reflect.Type `mapstructure:"-"`
	softWhitelistType           reflect.Type `mapstructure:"-"`
	secretType                  reflect.Type `mapstructure:"-"`
}

// newDecoderHookTypes returns the target types handled by custom decode hooks.
func newDecoderHookTypes() decoderHookTypes {
	return decoderHookTypes{
		verbosityType:               reflect.TypeFor[Verbosity](),
		debugModulesType:            reflect.TypeFor[[]*DbgModule](),
		runtimeModulesType:          reflect.TypeFor[[]*RuntimeModule](),
		controlsType:                reflect.TypeFor[[]*Control](),
		servicesType:                reflect.TypeFor[[]*Service](),
		protocolsType:               reflect.TypeFor[[]*Protocol](),
		backendsType:                reflect.TypeFor[[]*Backend](),
		contentSecurityPolicyType:   reflect.TypeFor[ContentSecurityPolicyValue](),
		permissionsPolicyType:       reflect.TypeFor[PermissionsPolicyValue](),
		strictTransportSecurityType: reflect.TypeFor[StrictTransportSecurityValue](),
		softWhitelistType:           reflect.TypeFor[SoftWhitelist](),
		secretType:                  reflect.TypeFor[secret.Value](),
	}
}

// decode routes one custom mapstructure decode-hook conversion.
func (t decoderHookTypes) decode(to reflect.Type, data any) (any, error) {
	switch to {
	case t.verbosityType:
		return processVerboseLevel(data)
	case t.debugModulesType:
		return processDebugModules(data)
	case t.runtimeModulesType:
		return processRuntimeModules(data)
	case t.controlsType:
		return processControls(data)
	case t.servicesType:
		return processServices(data)
	case t.protocolsType:
		return processProtocols(data)
	case t.backendsType:
		return processBackends(data)
	case t.contentSecurityPolicyType:
		return processContentSecurityPolicyValue(data)
	case t.permissionsPolicyType:
		return processPermissionsPolicyValue(data)
	case t.strictTransportSecurityType:
		return processStrictTransportSecurityValue(data)
	case t.softWhitelistType:
		return decodeSoftWhitelist(data)
	case t.secretType:
		return decodeSecretValue(data)
	default:
		return data, nil
	}
}

// decodeSecretValue converts supported secret inputs into secret.Value.
func decodeSecretValue(data any) (any, error) {
	switch value := data.(type) {
	case string:
		return secret.New(value), nil
	case []byte:
		return secret.FromBytes(value), nil
	default:
		return data, nil
	}
}

// HandleFile applies the configuration settings loaded from the configuration file. It does sanity checks to make sure
// Nauthilus has a working configuration.
func (f *FileSettings) HandleFile() (err error) {
	return f.handleFile(viper.GetViper())
}

// handleFile decodes and validates settings from one explicit Viper owner.
func (f *FileSettings) handleFile(reader *viper.Viper) (err error) {
	if f == nil {
		return nil
	}

	if reader == nil {
		return fmt.Errorf("config reader is nil")
	}

	f.Mu.Lock()

	defer f.Mu.Unlock()

	f.rawSettings = reader.AllSettings()
	f.developerMode = reader.GetBool("developer_mode")

	policyConfig, err := preparePolicyConfiguration(f.rawSettings)
	if err != nil {
		return err
	}

	if err = f.unmarshalAndNormalize(reader); err != nil {
		return err
	}

	f.Policy = policyConfig

	if err = validateUnknownConfigSettings(f.rawSettings); err != nil {
		return err
	}

	validate, err := newConfigValidator()
	if err != nil {
		return err
	}

	if err = f.validateLoadedConfig(validate); err != nil {
		return err
	}

	// Strict mode refuses the candidate before any credential file is captured.
	if err = f.bindSecretSources(f.secretSources); err != nil {
		return err
	}

	artifacts, err := EnsureArtifactSnapshot(f)
	if err != nil {
		return err
	}

	if err = validateSealedOpaqueIdentifierKeys(f, artifacts); err != nil {
		artifacts.Release()

		return err
	}

	if err = validateSealedIdentityAuthorityArtifacts(f, artifacts); err != nil {
		artifacts.Release()

		return err
	}

	return nil
}

// preparePolicyConfiguration strictly decodes and normalizes the sole production policy root.
func preparePolicyConfiguration(settings map[string]any) (policyconfig.PolicyConfig, error) {
	document, err := decodePolicyConfiguration(settings)
	if err != nil {
		return policyconfig.PolicyConfig{}, err
	}

	document = policyconfig.Normalize(document)
	if err := policyconfig.Validate(document); err != nil {
		return policyconfig.PolicyConfig{}, err
	}

	return document.Policy, nil
}

// decodePolicyConfiguration rejects removed roots and strictly owns the unified policy subtree.
func decodePolicyConfiguration(settings map[string]any) (policyconfig.Document, error) {
	if hasLegacyAuthPolicy(settings) {
		return policyconfig.Document{}, NewValidationProblem(
			"auth.policy",
			"has been removed; use the top-level policy root",
		)
	}

	policySettings, exists, err := findSolePolicyRoot(settings)
	if err != nil {
		return policyconfig.Document{}, err
	}

	if err = rejectRemovedPolicyAliases(policySettings); err != nil {
		return policyconfig.Document{}, err
	}

	documentSettings := make(map[string]any, 1)
	if exists {
		documentSettings["policy"] = policySettings
	}

	return policyconfig.DecodeMapping(documentSettings)
}

// rejectRemovedPolicyAliases rejects value aliases that strict field decoding cannot identify.
func rejectRemovedPolicyAliases(policyRoot any) error {
	policySettings, ok := policyRoot.(map[string]any)
	if !ok {
		return nil
	}

	rawTargets, exists := configMapValue(policySettings, "targets")
	if !exists {
		return nil
	}

	switch targets := rawTargets.(type) {
	case []any:
		for index, rawTarget := range targets {
			if err := rejectRemovedTargetDefaultAlias(index, rawTarget); err != nil {
				return err
			}
		}
	case map[string]any:
		for rawIndex, rawTarget := range targets {
			index, err := strconv.Atoi(strings.TrimSpace(rawIndex))
			if err != nil || index < 0 {
				continue
			}

			if err = rejectRemovedTargetDefaultAlias(index, rawTarget); err != nil {
				return err
			}
		}
	}

	return nil
}

// rejectRemovedTargetDefaultAlias rejects the unqualified legacy builtin at one structured or dotted target index.
func rejectRemovedTargetDefaultAlias(index int, rawTarget any) error {
	target, ok := rawTarget.(map[string]any)
	if !ok {
		return nil
	}

	rawDefaultPolicy, exists := configMapValue(target, "default_policy")
	if !exists {
		return nil
	}

	defaultPolicy, ok := rawDefaultPolicy.(string)
	if !ok || strings.TrimSpace(defaultPolicy) != "standard_auth" {
		return nil
	}

	return NewValidationProblem(
		fmt.Sprintf("policy.targets[%d].default_policy", index),
		"has been removed; use the exact authn/standard_auth identity",
	)
}

// configMapValue resolves one case-insensitive config field without normalizing the source map.
func configMapValue(settings map[string]any, name string) (any, bool) {
	for rawKey, value := range settings {
		if strings.EqualFold(strings.TrimSpace(rawKey), name) {
			return value, true
		}
	}

	return nil, false
}

// findSolePolicyRoot resolves Viper's case-insensitive root without allowing normalized duplicates.
func findSolePolicyRoot(settings map[string]any) (any, bool, error) {
	var policySettings any

	found := false

	for rawKey, value := range settings {
		if !strings.EqualFold(strings.TrimSpace(rawKey), "policy") {
			continue
		}

		if found {
			return nil, false, NewValidationProblem(
				"policy",
				"must be declared exactly once after case normalization",
			)
		}

		policySettings = value
		found = true
	}

	return policySettings, found, nil
}

// hasLegacyAuthPolicy detects the removed nested authority before candidate decoding.
func hasLegacyAuthPolicy(settings map[string]any) bool {
	for rawKey, value := range settings {
		if isConfigPathOrDescendant(rawKey, "auth.policy") {
			return true
		}

		if !strings.EqualFold(strings.TrimSpace(rawKey), "auth") {
			continue
		}

		if containsLegacyPolicyAtAuthRoot(value) {
			return true
		}
	}

	return false
}

// containsLegacyPolicyAtAuthRoot inspects object or array-shaped auth roots without descending into unrelated fields.
func containsLegacyPolicyAtAuthRoot(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		for rawKey := range typed {
			if isConfigPathOrDescendant(rawKey, "policy") {
				return true
			}
		}
	case []any:
		for _, item := range typed {
			if containsLegacyPolicyAtAuthRoot(item) {
				return true
			}
		}
	}

	return false
}

// isConfigPathOrDescendant compares one case-insensitive dotted config path with its authority root.
func isConfigPathOrDescendant(rawPath string, root string) bool {
	path := strings.ToLower(strings.TrimSpace(rawPath))
	root = strings.ToLower(strings.TrimSpace(root))

	return path == root || strings.HasPrefix(path, root+".")
}

// unmarshalAndNormalize loads explicit settings and applies alias normalization.
func (f *FileSettings) unmarshalAndNormalize(reader *viper.Viper) error {
	if err := reader.UnmarshalExact(f, createDecoderOption()); err != nil {
		return formatDecodeErrors(err)
	}

	f.normalizePolicySoftAllowlists()
	f.normalizeStorage()
	f.materializeLegacySections()
	f.normalizeConfigAliases()

	return nil
}

// normalizeStorage canonicalizes storage settings before they are copied into the runtime server section.
func (f *FileSettings) normalizeStorage() {
	if f == nil || f.Storage == nil {
		return
	}

	f.Storage.Redis.normalizeEmptySentinels()
}

// normalizePolicySoftAllowlists canonicalizes declarative network allowlist entries.
func (f *FileSettings) normalizePolicySoftAllowlists() {
	if f == nil || f.Auth == nil {
		return
	}

	if bruteForce := f.Auth.Controls.BruteForce; bruteForce != nil {
		bruteForce.Allowlist.normalize()
	}

	if relayDomains := f.Auth.Controls.RelayDomains; relayDomains != nil {
		relayDomains.Allowlist.normalize()
	}

	if rbl := f.Auth.Controls.RBL; rbl != nil {
		rbl.Allowlist.normalize()
	}
}

// validateUnknownConfigSettings converts unknown config keys into validation problems.
func validateUnknownConfigSettings(settings map[string]any) error {
	unknown, err := unknownConfigParameters(settings)
	if err != nil {
		return err
	}

	if len(unknown) == 0 {
		return nil
	}

	problems := make([]Problem, 0, len(unknown))
	for _, path := range unknown {
		problems = append(problems, Problem{
			Kind:    configProblemUnknownKey,
			Path:    path,
			Message: "is not a supported configuration key",
		})
	}

	return formatConfigProblems(problems)
}

// newConfigValidator constructs the configured validator instance.
func newConfigValidator() (*validator.Validate, error) {
	validate := validator.New(validator.WithRequiredStructEnabled())
	validate.RegisterCustomTypeFunc(secretValueForValidation, secret.Value{}, &secret.Value{})

	registrations := []struct {
		tag string
		fn  validator.Func
	}{
		{"secret_required", secretRequired},
		{"secret_min", secretMin},
		{"secret_min_bytes", secretMinBytes},
		{"secret_excludesall", secretExcludesAll},
		{"secret_required_if_enabled", secretRequiredIfEnabled},
		{"validateAuthPoolRequired", validateAuthPoolRequired},
		{"validatDefaultBackendName", validatDefaultBackendName},
		{"alphanumsymbol", isAlphanumSymbol},
		{"scope_token", isScopeToken},
		{"oidc_claim_name", isOIDCClaimName},
		{"oidc_claim_type", isOIDCClaimType},
		{"response_message", isResponseMessage},
		{"master_user_format", isMasterUserFormat},
		{"hostname_rfc1123_with_opt_trailing_dot", hostnameRFC1123WithOptionalTrailingDot},
		{"managed_list_reference", isManagedListReference},
	}

	for _, registration := range registrations {
		if err := registerValidation(validate, registration.tag, registration.fn); err != nil {
			return nil, err
		}
	}

	return validate, nil
}

// secretValueForValidation exposes secret bytes to custom validation rules.
func secretValueForValidation(field reflect.Value) any {
	if !field.IsValid() {
		return nil
	}

	if field.Kind() == reflect.Pointer {
		if field.IsNil() {
			return ""
		}

		field = field.Elem()
	}

	secretValue, ok := field.Interface().(secret.Value)
	if !ok {
		return nil
	}

	var value []byte

	secretValue.WithBytes(func(s []byte) {
		if len(s) == 0 {
			return
		}

		value = bytes.Clone(s)
	})

	return string(value)
}

// validateLoadedConfig runs structural and semantic validation for loaded settings.
func (f *FileSettings) validateLoadedConfig(validate *validator.Validate) error {
	if err := validateConfigStruct(validate, f, ""); err != nil {
		return err
	}

	if err := f.validate(); err != nil {
		return err
	}

	f.warnDeprecatedConfig()
	f.warnUnsupportedConfig()
	f.warnInsecureVaultTransport()
	f.Other = nil

	return nil
}

// validateConfigStruct applies the validation tags of value and reports a failure with configuration paths; root
// names the validator namespace of value inside the document and stays empty for the document itself.
func validateConfigStruct(validate *validator.Validate, value any, root string) error {
	err := validate.Struct(value)
	if err == nil {
		return nil
	}

	if validationErrors, ok := stderrors.AsType[validator.ValidationErrors](err); ok {
		return formatValidationErrorsBelow(validationErrors, root)
	}

	return err
}

// registerValidation registers a named validator and adds context to setup errors.
func registerValidation(validate *validator.Validate, tag string, fn validator.Func) error {
	if err := validate.RegisterValidation(tag, fn); err != nil {
		return fmt.Errorf("register validator %q: %w", tag, err)
	}

	return nil
}

// validatePolicySoftAllowlists checks declarative network entries on each supported policy surface.
func (f *FileSettings) validatePolicySoftAllowlists() error {
	if f == nil || f.Auth == nil {
		return nil
	}

	if bruteForce := f.Auth.Controls.BruteForce; bruteForce != nil {
		if err := bruteForce.Allowlist.validate("auth.controls.brute_force.allowlist", true); err != nil {
			return err
		}
	}

	if relayDomains := f.Auth.Controls.RelayDomains; relayDomains != nil {
		if err := relayDomains.Allowlist.validate("auth.controls.relay_domains.allowlist", false); err != nil {
			return err
		}
	}

	if rbl := f.Auth.Controls.RBL; rbl != nil {
		if err := rbl.Allowlist.validate("auth.controls.rbl.allowlist", false); err != nil {
			return err
		}
	}

	return nil
}

// normalizeConfigAliases canonicalizes configuration aliases and derived values after unmarshalling.
func (f *FileSettings) normalizeConfigAliases() {
	if f == nil {
		return
	}

	if f.Server != nil {
		f.Server.normalizeConfiguredRuntimeModules()
	}

	f.normalizeBackendHealthCheckTargets()
}

// normalizeBackendHealthCheckTargets canonicalizes target-only health-check settings.
func (f *FileSettings) normalizeBackendHealthCheckTargets() {
	if f == nil {
		return
	}

	seen := make(map[*BackendServer]struct{})
	normalize := func(servers []*BackendServer) {
		for _, server := range servers {
			if server == nil {
				continue
			}

			if _, exists := seen[server]; exists {
				continue
			}

			server.normalizeAuthMechanism()
			server.normalizeTLSMode()
			seen[server] = struct{}{}
		}
	}

	if f.BackendServerMonitoring != nil {
		normalize(f.BackendServerMonitoring.BackendServers)
	}

	if f.Auth != nil && f.Auth.Services.BackendHealthChecks != nil {
		normalize(f.Auth.Services.BackendHealthChecks.Targets)
	}
}

// bindEnvs recursively binds struct fields to environment variables using Viper, constructing keys from struct tags or field names.
// i is the pointer to the struct to process, and parts is a slice of strings used to construct nested keys recursively.
// Returns an error if environment variable binding fails for any key.
func bindEnvs(i any, parts ...string) error {
	return bindEnvsWith(viper.GetViper(), i, parts...)
}

// bindEnvsWith recursively binds one configuration shape to an explicit Viper owner.
func bindEnvsWith(target *viper.Viper, i any, parts ...string) error {
	ifv := reflect.ValueOf(i)
	if ifv.Kind() == reflect.Pointer {
		ifv = ifv.Elem()
	}

	ift := ifv.Type()
	types := newEnvBindTypes()

	for i := range ift.NumField() {
		if err := bindEnvField(target, ifv.Field(i), ift.Field(i), parts, types); err != nil {
			return err
		}
	}

	return nil
}

type envBindTypes struct {
	secretType                  reflect.Type `mapstructure:"-"`
	secretPtrType               reflect.Type `mapstructure:"-"`
	contentSecurityPolicyType   reflect.Type `mapstructure:"-"`
	permissionsPolicyType       reflect.Type `mapstructure:"-"`
	strictTransportSecurityType reflect.Type `mapstructure:"-"`
}

// newEnvBindTypes returns special struct types that should bind as leaf values.
func newEnvBindTypes() envBindTypes {
	return envBindTypes{
		secretType:                  reflect.TypeFor[secret.Value](),
		secretPtrType:               reflect.TypeFor[*secret.Value](),
		contentSecurityPolicyType:   reflect.TypeFor[ContentSecurityPolicyValue](),
		permissionsPolicyType:       reflect.TypeFor[PermissionsPolicyValue](),
		strictTransportSecurityType: reflect.TypeFor[StrictTransportSecurityValue](),
	}
}

// bindEnvField binds environment variables for one struct field.
func bindEnvField(
	target *viper.Viper,
	value reflect.Value,
	field reflect.StructField,
	parts []string,
	types envBindTypes,
) error {
	tag, ok := envFieldTag(field)
	if !ok {
		return nil
	}

	nextParts := append(parts, tag)

	switch {
	case shouldRecurseEnvPointerStruct(value, field, types):
		if value.IsNil() {
			value.Set(reflect.New(field.Type.Elem()))
		}

		return bindEnvsWith(target, value.Interface(), nextParts...)
	case field.Type.Kind() == reflect.Map:
		return bindEnvMapField(target, field.Type, nextParts)
	case shouldRecurseEnvStruct(value, field, types):
		return bindEnvsWith(target, value.Addr().Interface(), nextParts...)
	default:
		return bindEnvKey(target, nextParts)
	}
}

// envFieldTag returns the mapstructure tag used for environment binding.
func envFieldTag(field reflect.StructField) (string, bool) {
	if !field.IsExported() {
		return "", false
	}

	tag := field.Tag.Get("mapstructure")
	if tag == "" {
		tag = field.Name
	}

	if tag == "-" {
		return "", false
	}

	return tag, true
}

// shouldRecurseEnvPointerStruct reports whether a pointer struct field should recurse.
func shouldRecurseEnvPointerStruct(value reflect.Value, field reflect.StructField, types envBindTypes) bool {
	return field.Type.Kind() == reflect.Pointer &&
		field.Type.Elem().Kind() == reflect.Struct &&
		!types.isLeafType(field.Type) &&
		value.CanSet()
}

// shouldRecurseEnvStruct reports whether a struct field should recurse.
func shouldRecurseEnvStruct(value reflect.Value, field reflect.StructField, types envBindTypes) bool {
	return value.Kind() == reflect.Struct && !types.isLeafType(field.Type)
}

// isLeafType reports whether a type should bind as a single environment value.
func (t envBindTypes) isLeafType(fieldType reflect.Type) bool {
	return fieldType == t.secretType ||
		fieldType == t.secretPtrType ||
		fieldType == t.contentSecurityPolicyType ||
		fieldType == t.permissionsPolicyType ||
		fieldType == t.strictTransportSecurityType
}

// bindEnvMapField binds a map field and any supported map element leaf paths.
func bindEnvMapField(target *viper.Viper, mapType reflect.Type, parts []string) error {
	if err := bindEnvKey(target, parts); err != nil {
		return err
	}

	return bindMapElementEnvs(target, mapType, parts...)
}

// bindEnvKey binds one dot-separated environment key.
func bindEnvKey(target *viper.Viper, parts []string) error {
	key := strings.Join(parts, ".")
	if err := target.BindEnv(key); err != nil {
		return fmt.Errorf("failed to bind %q: %w", key, err)
	}

	return nil
}

// bindMapElementEnvs binds discovered dynamic map element leaves.
func bindMapElementEnvs(target *viper.Viper, mapType reflect.Type, parts ...string) error {
	if mapType.Kind() != reflect.Map {
		return nil
	}

	elementType := dereferenceConfigType(mapType.Elem())
	if elementType == nil || elementType.Kind() != reflect.Struct {
		return nil
	}

	leafPaths := configLeafPathsForEnv(elementType)
	if len(leafPaths) == 0 {
		return nil
	}

	envPrefix := configEnvName(strings.Join(parts, "_")) + "_"
	for _, entry := range os.Environ() {
		if err := bindMapElementEnvEntry(target, entry, envPrefix, parts, leafPaths); err != nil {
			return err
		}
	}

	return nil
}

// bindMapElementEnvEntry binds one matching environment entry without exposing its value.
func bindMapElementEnvEntry(
	target *viper.Viper,
	entry string,
	envPrefix string,
	parts []string,
	leafPaths []string,
) error {
	envName, envValue, ok := strings.Cut(entry, "=")
	if !ok || !strings.HasPrefix(envName, envPrefix) {
		return nil
	}

	remainder := strings.TrimPrefix(envName, envPrefix)
	for _, leafPath := range leafPaths {
		bound, err := bindMapLeafEnv(target, remainder, envValue, parts, leafPath)
		if err != nil {
			return err
		}

		if bound {
			return nil
		}
	}

	return nil
}

// bindMapLeafEnv maps one dynamic environment suffix to its candidate key.
func bindMapLeafEnv(
	target *viper.Viper,
	remainder string,
	envValue string,
	parts []string,
	leafPath string,
) (bool, error) {
	leafEnv := strings.ToUpper(strings.ReplaceAll(leafPath, ".", "_"))
	if remainder == leafEnv || !strings.HasSuffix(remainder, "_"+leafEnv) {
		return false, nil
	}

	mapKeyEnv := strings.TrimSuffix(remainder, "_"+leafEnv)
	if mapKeyEnv == "" {
		return false, nil
	}

	mapKey := strings.ToLower(mapKeyEnv)
	configParts := append(append(parts, mapKey), strings.Split(leafPath, ".")...)

	configKey := strings.Join(configParts, ".")
	if err := target.BindEnv(configKey); err != nil {
		return false, fmt.Errorf("failed to bind %q: %w", configKey, err)
	}

	target.Set(configKey, envValue)

	return true, nil
}

func configLeafPathsForEnv(typ reflect.Type) []string {
	var paths []string
	collectConfigLeafPaths(typ, "", &paths, make(map[reflect.Type]struct{}))

	return paths
}

func collectConfigLeafPaths(typ reflect.Type, prefix string, paths *[]string, seen map[reflect.Type]struct{}) {
	typ = dereferenceConfigType(typ)
	if typ == nil {
		return
	}

	if appendConfigLeafPath(typ, prefix, paths) {
		return
	}

	if _, ok := seen[typ]; ok {
		if prefix != "" {
			*paths = append(*paths, prefix)
		}

		return
	}

	seen[typ] = struct{}{}
	defer delete(seen, typ)

	collectConfigStructLeafPaths(typ, prefix, paths, seen)
}

func appendConfigLeafPath(typ reflect.Type, prefix string, paths *[]string) bool {
	if isConfigScalarType(typ) || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Map {
		*paths = append(*paths, prefix)

		return true
	}

	if typ.Kind() != reflect.Struct {
		*paths = append(*paths, prefix)

		return true
	}

	return false
}

func collectConfigStructLeafPaths(typ reflect.Type, prefix string, paths *[]string, seen map[reflect.Type]struct{}) {
	for structField := range typ.Fields() {
		if !structField.IsExported() {
			continue
		}

		tagName, tagOptions, err := parseMapstructureTag(structField)
		if err != nil || tagName == "-" || slices.Contains(tagOptions, "remain") {
			continue
		}

		next := tagName
		if prefix != "" {
			next = prefix + "." + tagName
		}

		collectConfigLeafPaths(structField.Type, next, paths, seen)
	}
}

// PrepareFile decodes and validates a complete candidate without publishing ambient state.
func PrepareFile() (File, error) {
	reader := viper.New()
	setDefaultEnvVarsFor(reader)

	return prepareFileWithReader(reader)
}

// prepareFileWithReader decodes and validates one file using an explicit settings owner.
func prepareFileWithReader(reader *viper.Viper) (File, error) {
	mergedSettings, provenance, rootPath, err := loadMergedConfigSettings(ConfigFileType)
	if err != nil {
		return nil, err
	}

	if _, err = decodePolicyConfiguration(mergedSettings); err != nil {
		return nil, err
	}

	if err = applyMergedConfigSettingsTo(reader, mergedSettings, ConfigFileType, rootPath); err != nil {
		return nil, err
	}

	if err = bindEnvsWith(reader, &FileSettings{}); err != nil {
		return nil, err
	}

	candidate := &FileSettings{secretSources: provenance}
	if err = candidate.handleFile(reader); err != nil {
		return nil, err
	}

	return candidate, nil
}

// NewFile is the constructor for a ConfigFile object.
func NewFile() (newCfg File, err error) {
	newCfg, err = prepareFileWithReader(viper.GetViper())
	if err != nil {
		return nil, err
	}

	file.Store(newCfg)
	fileLoaded.Store(true)

	return newCfg, nil
}

// ReloadConfigFile supports only legacy pre-generation callers and rejects production rebinding.
func ReloadConfigFile() (err error) {
	if activeFileSourceBound.Load() {
		return ErrIndependentConfigPublication
	}

	newCfgReload, err := prepareFileWithReader(viper.GetViper())
	if err != nil {
		return err
	}

	// Replace existing configuration
	file.Store(newCfgReload)
	fileLoaded.Store(true)

	level.Info(log.Logger).Log(definitions.LogKeyMsg, "Reloading configuration file finished")

	return
}
