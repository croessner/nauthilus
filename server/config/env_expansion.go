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
	"os"
	"strings"

	"github.com/croessner/nauthilus/v4/server/config/secretref"
)

var nauthilusConfDir = "/etc/nauthilus"
var nauthilusPluginsDir = "/usr/local/share/nauthilus/lua-plugins.d"

var (
	errInvalidExpansionPlaceholder = errors.New("invalid environment placeholder syntax")
	errEmbeddedProviderReference   = errors.New("a provider reference must be the complete value of its field")
	errUnknownSecretProvider       = errors.New("unknown secret provider, supported are " + secretref.SchemeFile + ", " +
		secretref.SchemeVault + " and " + secretref.SchemeEnv)
	errProviderReferenceNotSecret = errors.New("a provider reference is accepted only by a secret field")
)

// ExpansionLookup resolves a config placeholder name to a value.
type ExpansionLookup interface {
	Lookup(name string) (string, bool)
}

// expansionPlaceholder is one parsed ${NAME}, ${env:NAME} or ${scheme:target} placeholder.
type expansionPlaceholder struct {
	scheme string `mapstructure:"-"`
	target string `mapstructure:"-"`
}

// isEnv reports whether the placeholder reads an environment variable.
func (p expansionPlaceholder) isEnv() bool {
	return p.scheme == secretref.SchemeEnv
}

// configValueExpander expands environment placeholders and secret references in config string values and
// records the origin of every secret-typed value.
type configValueExpander struct {
	lookup      ExpansionLookup               `mapstructure:"-"`
	providers   map[string]secretref.Provider `mapstructure:"-"`
	secretPaths map[string]struct{}           `mapstructure:"-"`
	provenance  *secretref.Provenance         `mapstructure:"-"`
	skipPath    string                        `mapstructure:"-"`
}

// closingProvider is a provider that holds a session for one load, such as a Vault token.
type closingProvider interface {
	Close()
}

// NewConfigValueExpander creates a config value expander with the built-in file and Vault providers.
func NewConfigValueExpander(lookup ExpansionLookup) ValueExpander {
	if lookup == nil {
		lookup = OSExpansionLookup{}
	}

	return &configValueExpander{
		lookup:    lookup,
		providers: map[string]secretref.Provider{secretref.SchemeFile: secretref.NewFileProvider()},
	}
}

// Expand walks the settings tree and expands string values in place.
func (e *configValueExpander) Expand(settings map[string]any) error {
	if e == nil || settings == nil {
		return nil
	}

	if e.lookup == nil {
		e.lookup = OSExpansionLookup{}
	}

	secretPaths, err := secretConfigPaths(settings)
	if err != nil {
		return err
	}

	e.secretPaths = secretPaths
	e.provenance = secretref.NewProvenance()
	e.skipPath = ""

	vault := &lazyVaultProvider{lookup: e.lookup}
	e.providers[secretref.SchemeVault] = vault

	defer func() {
		e.closeProviders()
		delete(e.providers, secretref.SchemeVault)
	}()

	if err = e.expandVaultSettings(settings, vault); err != nil {
		return err
	}

	return e.expandMap(settings, "")
}

// expandVaultSettings resolves the runtime.secrets.vault subtree before anything else and hands it to the Vault
// provider; the bootstrap rule keeps Vault references out of it. The main walk skips the subtree afterwards, so
// that no resolved value is expanded twice.
func (e *configValueExpander) expandVaultSettings(settings map[string]any, vault *lazyVaultProvider) error {
	subtree, present := vaultSettings(settings)
	if present {
		if err := e.expandMap(subtree, pathRuntimeSecretsVault); err != nil {
			return err
		}
	}

	vault.settings = subtree
	e.skipPath = pathRuntimeSecretsVault

	return nil
}

// closeProviders ends the session every provider of the load holds.
func (e *configValueExpander) closeProviders() {
	for _, provider := range e.providers {
		if closing, ok := provider.(closingProvider); ok {
			closing.Close()
		}
	}
}

// Provenance returns the origin of every non-empty secret-typed value of the last expanded tree.
func (e *configValueExpander) Provenance() *secretref.Provenance {
	if e == nil {
		return nil
	}

	return e.provenance
}

// expandMap expands every value of one object or map node.
func (e *configValueExpander) expandMap(settings map[string]any, path string) error {
	for key, value := range settings {
		valuePath := joinConfigPath(path, key)
		if valuePath == e.skipPath {
			continue
		}

		expanded, err := e.expandValue(value, valuePath)
		if err != nil {
			return err
		}

		settings[key] = expanded
	}

	return nil
}

// expandValue dispatches one tree value by its shape.
func (e *configValueExpander) expandValue(value any, path string) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		return typed, e.expandMap(typed, path)
	case []any:
		return e.expandAnySlice(typed, path)
	case []string:
		return e.expandStringSlice(typed, path)
	case string:
		return e.expandField(typed, path)
	default:
		return value, nil
	}
}

// expandAnySlice expands every element of a decoded list.
func (e *configValueExpander) expandAnySlice(values []any, path string) ([]any, error) {
	for index, value := range values {
		expanded, err := e.expandValue(value, indexConfigPath(path, index))
		if err != nil {
			return nil, err
		}

		values[index] = expanded
	}

	return values, nil
}

// expandStringSlice expands every element of a typed string list.
func (e *configValueExpander) expandStringSlice(values []string, path string) ([]string, error) {
	for index, value := range values {
		expanded, err := e.expandField(value, indexConfigPath(path, index))
		if err != nil {
			return nil, err
		}

		values[index] = expanded
	}

	return values, nil
}

// expandField expands one string field and records its origin when the field is secret-typed. A value that is
// exactly one reference is resolved whole; anything else is text with inline environment placeholders.
func (e *configValueExpander) expandField(value string, path string) (string, error) {
	_, secretField := e.secretPaths[path]

	resolved, source, err := e.expandWhole(value, path, secretField)
	if err != nil {
		return "", err
	}

	if source == nil {
		resolved, err = e.expandString(value, path)
		if err != nil {
			return "", err
		}

		source = &secretref.Source{Origin: secretref.OriginInline}
	}

	if secretField && resolved != "" && e.provenance != nil {
		e.provenance.Record(path, *source)
	}

	return resolved, nil
}

// expandWhole resolves a value that is exactly one placeholder. It returns a nil source when the value is
// anything else.
func (e *configValueExpander) expandWhole(value string, path string, secretField bool) (string, *secretref.Source, error) {
	placeholder, end, ok, err := parseExpansionPlaceholder(value, 0)
	if err != nil || !ok || end != len(value) {
		return "", nil, nil
	}

	if placeholder.isEnv() {
		resolved, err := e.lookupEnv(placeholder.target, path)
		if err != nil {
			return "", nil, err
		}

		return resolved, &secretref.Source{Origin: secretref.OriginEnv, Target: placeholder.target}, nil
	}

	provider, known := e.providers[placeholder.scheme]
	if !known {
		return "", nil, expansionError(path, errUnknownSecretProvider)
	}

	if !secretField {
		return "", nil, expansionError(path, errProviderReferenceNotSecret)
	}

	if provider.Origin().Networked() && isBootstrapSecretPath(path) {
		return "", nil, expansionError(path, errNetworkedProviderForBootstrap)
	}

	resolved, err := provider.Resolve(placeholder.target)
	if err != nil {
		return "", nil, expansionError(path, fmt.Errorf("%s reference: %w", placeholder.scheme, err))
	}

	return resolved, &secretref.Source{Origin: provider.Origin(), Target: placeholder.target}, nil
}

// expandString substitutes inline environment placeholders and refuses provider references, which must be the
// whole value.
func (e *configValueExpander) expandString(value string, path string) (string, error) {
	var expanded []byte

	literalStart := 0

	for index := 0; index < len(value); {
		if isEscapedExpansionPlaceholder(value, index) {
			_, end, _, _ := parseExpansionPlaceholder(value, index+1)
			expanded = appendExpandedSegment(expanded, value, literalStart, index)
			expanded = append(expanded, value[index+1:end]...)
			index = end
			literalStart = end

			continue
		}

		placeholder, end, ok, err := parseExpansionPlaceholder(value, index)
		if err != nil {
			return "", expansionError(path, fmt.Errorf(
				"%w, expected ${NAME} or ${env:NAME} with NAME matching [A-Za-z_][A-Za-z0-9_]*", err,
			))
		}

		if !ok {
			index++

			continue
		}

		if !placeholder.isEnv() {
			return "", expansionError(path, errEmbeddedProviderReference)
		}

		resolved, err := e.lookupEnv(placeholder.target, path)
		if err != nil {
			return "", err
		}

		expanded = appendExpandedSegment(expanded, value, literalStart, index)
		expanded = append(expanded, resolved...)
		index = end
		literalStart = end
	}

	if expanded == nil {
		return value, nil
	}

	expanded = append(expanded, value[literalStart:]...)

	return string(expanded), nil
}

// lookupEnv resolves one environment placeholder or reports the unset variable by name.
func (e *configValueExpander) lookupEnv(name string, path string) (string, error) {
	resolved, found := e.lookup.Lookup(name)
	if !found {
		return "", fmt.Errorf("expand config value at %s: environment variable %s is not set", path, name)
	}

	return resolved, nil
}

// expansionError prefixes an expansion failure with the configuration path; it never carries the value.
func expansionError(path string, err error) error {
	return fmt.Errorf("expand config value at %s: %w", path, err)
}

// appendExpandedSegment appends one literal segment, allocating the buffer on first use.
func appendExpandedSegment(buffer []byte, value string, start int, end int) []byte {
	if buffer == nil {
		buffer = make([]byte, 0, len(value))
	}

	return append(buffer, value[start:end]...)
}

// isEscapedExpansionPlaceholder reports whether "$$" at index escapes a well-formed placeholder.
func isEscapedExpansionPlaceholder(value string, index int) bool {
	if index+1 >= len(value) || value[index] != '$' || value[index+1] != '$' {
		return false
	}

	_, _, ok, err := parseExpansionPlaceholder(value, index+1)

	return err == nil && ok
}

// parseExpansionPlaceholder parses ${NAME}, ${env:NAME} or ${scheme:target} at index. It reports ok=false
// when no placeholder starts there and an error for a malformed one.
func parseExpansionPlaceholder(value string, index int) (expansionPlaceholder, int, bool, error) {
	if index+1 >= len(value) || value[index] != '$' || value[index+1] != '{' {
		return expansionPlaceholder{}, index, false, nil
	}

	nameStart := index + 2
	if nameStart >= len(value) || !isExpansionNameStart(value[nameStart]) {
		return expansionPlaceholder{}, index, false, errInvalidExpansionPlaceholder
	}

	nameEnd := nameStart + 1
	for nameEnd < len(value) && isExpansionNamePart(value[nameEnd]) {
		nameEnd++
	}

	if nameEnd < len(value) && value[nameEnd] == ':' {
		return parseProviderPlaceholder(value, index, value[nameStart:nameEnd], nameEnd+1)
	}

	if nameEnd >= len(value) || value[nameEnd] != '}' {
		return expansionPlaceholder{}, index, false, errInvalidExpansionPlaceholder
	}

	placeholder := expansionPlaceholder{scheme: secretref.SchemeEnv, target: value[nameStart:nameEnd]}

	return placeholder, nameEnd + 1, true, nil
}

// parseProviderPlaceholder parses the target of ${scheme:target}. An env target must be a variable name.
func parseProviderPlaceholder(value string, index int, scheme string, targetStart int) (expansionPlaceholder, int, bool, error) {
	targetLength := strings.IndexByte(value[targetStart:], '}')
	if targetLength <= 0 {
		return expansionPlaceholder{}, index, false, errInvalidExpansionPlaceholder
	}

	target := value[targetStart : targetStart+targetLength]
	if scheme == secretref.SchemeEnv && !isExpansionName(target) {
		return expansionPlaceholder{}, index, false, errInvalidExpansionPlaceholder
	}

	return expansionPlaceholder{scheme: scheme, target: target}, targetStart + targetLength + 1, true, nil
}

// isExpansionName reports whether name is a valid environment variable name.
func isExpansionName(name string) bool {
	if name == "" || !isExpansionNameStart(name[0]) {
		return false
	}

	for index := 1; index < len(name); index++ {
		if !isExpansionNamePart(name[index]) {
			return false
		}
	}

	return true
}

// isExpansionNameStart reports whether a byte may start a variable name.
func isExpansionNameStart(value byte) bool {
	return value == '_' || (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z')
}

// isExpansionNamePart reports whether a byte may continue a variable name.
func isExpansionNamePart(value byte) bool {
	return isExpansionNameStart(value) || (value >= '0' && value <= '9')
}

// OSExpansionLookup resolves placeholders from the OS environment and built-ins.
type OSExpansionLookup struct{}

// Lookup returns an OS environment value or a compiled built-in value.
func (OSExpansionLookup) Lookup(name string) (string, bool) {
	if value, ok := os.LookupEnv(name); ok {
		return value, true
	}

	switch name {
	case "NAUTHILUS_CONF_DIR":
		return nauthilusConfDir, true
	case "NAUTHILUS_PLUGINS_DIR":
		return nauthilusPluginsDir, true
	default:
		return "", false
	}
}
