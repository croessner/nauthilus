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
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
)

const (
	appPasswordsPath         = "auth.app_passwords"
	ldapSearchPath           = "auth.backends.ldap.search"
	defaultAppPasswordsLimit = 20
)

// appPasswordForbiddenProtocols never accept app passwords: browser logins must keep both factors, and the account
// listing carries no password.
var appPasswordForbiddenProtocols = []string{
	definitions.ProtoIDP,
	definitions.ProtoOIDC,
	definitions.ProtoSAML,
	definitions.ProtoAccountProvider,
}

// AppPasswordsSection configures random passwords for single devices next to the main password.
type AppPasswordsSection struct {
	Areas         []AppPasswordArea `mapstructure:"areas" validate:"omitempty,max=32,dive"`
	MaxLifetime   time.Duration     `mapstructure:"max_lifetime" validate:"omitempty,gte=1h"`
	MaxPerAccount int               `mapstructure:"max_per_account" validate:"omitempty,min=1,max=100"`
	Enabled       bool              `mapstructure:"enabled"`
}

// AppPasswordArea groups protocols under one name that users can choose without knowing protocol names.
type AppPasswordArea struct {
	Name      string   `mapstructure:"name" validate:"required,max=32,printascii,excludesall= "`
	Label     string   `mapstructure:"label" validate:"omitempty,max=64"`
	Protocols []string `mapstructure:"protocols" validate:"required,min=1,dive,printascii,excludesall= "`
}

// IsEnabled reports whether app passwords can be used and managed.
func (s *AppPasswordsSection) IsEnabled() bool {
	return s != nil && s.Enabled
}

// GetMaxPerAccount returns the number of app passwords one account may have.
func (s *AppPasswordsSection) GetMaxPerAccount() int {
	if s == nil || s.MaxPerAccount == 0 {
		return defaultAppPasswordsLimit
	}

	return s.MaxPerAccount
}

// GetMaxLifetime returns the longest allowed lifetime in whole seconds, the unit of a stored expiry; zero means that
// app passwords need no expiry.
func (s *AppPasswordsSection) GetMaxLifetime() time.Duration {
	if s == nil {
		return 0
	}

	return s.MaxLifetime.Truncate(time.Second)
}

// GetAreas returns the configured areas in display order.
func (s *AppPasswordsSection) GetAreas() []AppPasswordArea {
	if s == nil {
		return nil
	}

	return s.Areas
}

// HasArea reports whether an area with this name is configured.
func (s *AppPasswordsSection) HasArea(name string) bool {
	return slices.ContainsFunc(s.GetAreas(), func(area AppPasswordArea) bool { return area.Name == name })
}

// AllowsProtocol reports whether one of the named areas contains the protocol. Unknown areas grant nothing.
func (s *AppPasswordsSection) AllowsProtocol(areas []string, protocol string) bool {
	return protocol != "" && slices.ContainsFunc(s.GetAreas(), func(area AppPasswordArea) bool {
		return slices.Contains(areas, area.Name) && slices.Contains(area.Protocols, protocol)
	})
}

// GetLabel returns the text shown to users, falling back to the name.
func (a AppPasswordArea) GetLabel() string {
	if a.Label == "" {
		return a.Name
	}

	return a.Label
}

// validateAppPasswords checks the section itself and its connection to the LDAP searches.
func (f *FileSettings) validateAppPasswords() error {
	if f == nil || f.Server == nil {
		return nil
	}

	section := f.Server.GetAppPasswords()

	if err := section.validateAreas(); err != nil {
		return err
	}

	return f.validateAppPasswordLDAPSearches(section)
}

// validateAreas rejects ambiguous names and protocols that must not accept app passwords.
func (s *AppPasswordsSection) validateAreas() error {
	if s.IsEnabled() && len(s.GetAreas()) == 0 {
		return NewValidationProblem(appPasswordsPath+".areas", "at least one area is required")
	}

	seen := make(map[string]bool, len(s.GetAreas()))

	for index, area := range s.GetAreas() {
		path := fmt.Sprintf("%s.areas[%d]", appPasswordsPath, index)

		if seen[area.Name] {
			return NewValidationProblem(path+".name", fmt.Sprintf("duplicate area %q", area.Name))
		}

		seen[area.Name] = true

		for _, protocol := range area.Protocols {
			if slices.Contains(appPasswordForbiddenProtocols, protocol) {
				return NewValidationProblem(path+".protocols", fmt.Sprintf("protocol %q must not accept app passwords", protocol))
			}
		}
	}

	return nil
}

// validateAppPasswordLDAPSearches keeps stored records out of every other use of LDAP attributes and makes sure that
// logins and management work on the same attribute.
func (f *FileSettings) validateAppPasswordLDAPSearches(section *AppPasswordsSection) error {
	if f.GetLDAP() == nil {
		return nil
	}

	searches := f.GetLDAP().GetSearch()
	fields := appPasswordFields(searches)

	for index := range searches {
		path := fmt.Sprintf("%s[%d]", ldapSearchPath, index)

		if err := validateAppPasswordSearch(path, &searches[index], fields); err != nil {
			return err
		}
	}

	if !section.IsEnabled() {
		return nil
	}

	return f.validateAppPasswordAreaSearches(section)
}

// appPasswordFields collects the record attributes of all searches, because each one is secret in every search.
func appPasswordFields(searches []LDAPSearchProtocol) []string {
	fields := make([]string, 0, 1)

	for index := range searches {
		if field := searches[index].GetAppPasswordField(); field != "" {
			fields = append(fields, field)
		}
	}

	return fields
}

// validateAppPasswordSearch checks one search for a missing lock filter and for leaks of the record attribute.
func validateAppPasswordSearch(path string, search *LDAPSearchProtocol, fields []string) error {
	if search.GetAppPasswordField() != "" && strings.TrimSpace(search.AppPassword) == "" {
		return NewValidationProblem(path+".filter.app_password",
			"is required with mapping.app_password_field; it must refuse locked accounts")
	}

	for _, attribute := range search.publicAttributes() {
		if slices.ContainsFunc(fields, func(field string) bool { return sameLDAPAttribute(field, attribute) }) {
			return NewValidationProblem(path, fmt.Sprintf(
				"attribute %q stores app passwords and may only be used in mapping.app_password_field", attribute))
		}
	}

	return nil
}

// publicAttributes returns every attribute name whose values leave the LDAP backend as user attributes.
func (p *LDAPSearchProtocol) publicAttributes() []string {
	return slices.Concat(p.GetAllMappedFields(), p.Attributes, []string{p.Groups.Attribute, p.Groups.NameAttribute})
}

// sameLDAPAttribute compares attribute names as a directory does: without case and without options.
func sameLDAPAttribute(left string, right string) bool {
	leftName, _, _ := strings.Cut(left, ";")
	rightName, _, _ := strings.Cut(right, ";")

	return leftName != "" && strings.EqualFold(leftName, rightName)
}

// validateAppPasswordAreaSearches compares each search that serves an area with the management search of its pool.
func (f *FileSettings) validateAppPasswordAreaSearches(section *AppPasswordsSection) error {
	searches := f.GetLDAP().GetSearch()

	for index := range searches {
		search := &searches[index]
		protocol := section.firstAreaProtocol(search.GetProtocols())

		if protocol == "" {
			continue
		}

		path := fmt.Sprintf("%s[%d].mapping.app_password_field", ldapSearchPath, index)

		if search.GetAppPasswordField() == "" {
			safeWarn("msg", "App passwords do not work for a protocol of an area",
				"protocol", protocol, "missing", path)

			continue
		}

		management, err := f.GetLDAPSearchProtocol(definitions.ProtoIDP, search.GetPoolName())
		if err != nil {
			return err
		}

		if management == nil || !strings.EqualFold(management.GetAppPasswordField(), search.GetAppPasswordField()) {
			return NewValidationProblem(path, fmt.Sprintf(
				"the search for protocol %q in the same pool must use the same attribute", definitions.ProtoIDP))
		}
	}

	return nil
}

// firstAreaProtocol returns the first of the protocols that belongs to any area.
func (s *AppPasswordsSection) firstAreaProtocol(protocols []string) string {
	for _, area := range s.GetAreas() {
		for _, protocol := range protocols {
			if slices.Contains(area.Protocols, protocol) {
				return protocol
			}
		}
	}

	return ""
}
