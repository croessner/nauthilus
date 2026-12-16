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
	"maps"
	"slices"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/go-playground/validator/v10"
)

const (
	managedListsPath = "auth.controls.managed_lists."

	managedListsKeyDeletionGracePeriod = "deletion_grace_period"
	managedListsKeyMaxElements         = "max_elements"

	// managedListsDefaultMaxElements bounds the elements of one managed list unless the file names a bound.
	managedListsDefaultMaxElements = 10000
	// managedListsUpperMaxElements is the largest bound the file may name: a list record and its history entry
	// have to fit one value of the managed resource store. A list of long elements meets that limit earlier.
	managedListsUpperMaxElements = 20000
)

// ManagedListsConfig switches managed lists on. A managed list is a named list of strings, networks or domains
// that an operator writes through the management API; the policy, the brute-force allowlists and the relay
// domains reference it by name. Lists are global, like the controls that read them, so they belong to the
// default tenant.
type ManagedListsConfig struct {
	// DeletionGracePeriod is how long the name of a deleted list stays unusable.
	DeletionGracePeriod time.Duration `mapstructure:"deletion_grace_period"`
	// MaxElements bounds the elements of one list.
	MaxElements int  `mapstructure:"max_elements"`
	Enabled     bool `mapstructure:"enabled"`
}

// GetDeletionGracePeriod returns how long the name of a deleted list stays unusable.
func (c ManagedListsConfig) GetDeletionGracePeriod() time.Duration {
	return defaultDuration(c.DeletionGracePeriod, managedDefaultDeletionGracePeriod)
}

// GetMaxElements returns the bound of the elements of one list.
func (c ManagedListsConfig) GetMaxElements() int {
	if c.MaxElements <= 0 {
		return managedListsDefaultMaxElements
	}

	return c.MaxElements
}

// GetManagedLists returns the switch and the bounds of managed lists.
func (f *FileSettings) GetManagedLists() ManagedListsConfig {
	if f == nil || f.Auth == nil || f.Auth.Controls.ManagedLists == nil {
		return ManagedListsConfig{}
	}

	return *f.Auth.Controls.ManagedLists
}

// ValidManagedListReference reports whether a configured entry references a managed list by a name a list can
// have.
func ValidManagedListReference(entry string) bool {
	name, found := definitions.ManagedListReferenceName(entry)

	return found && definitions.ValidManagedListName(name)
}

// isManagedListReference is the validator of the managed_list_reference tag.
func isManagedListReference(fl validator.FieldLevel) bool {
	return ValidManagedListReference(fieldStringValue(fl.Field()))
}

// validateManagedListReferences refuses an auth control that references a managed list while managed lists are
// off: the reference would read an empty list for good.
func (f *FileSettings) validateManagedListReferences() error {
	if f == nil || f.Auth == nil || f.GetManagedLists().Enabled {
		return nil
	}

	references := f.ManagedListReferences()
	if len(references) == 0 {
		return nil
	}

	return NewValidationProblem(slices.Sorted(maps.Keys(references))[0],
		"references a managed list, but auth.controls.managed_lists is off")
}

// ManagedListReferences returns the names of the managed lists the auth controls reference, by the path of the
// configured entries that reference them, sorted and each once. A path without a reference is absent. The
// account allowlists share one path, so that no account name of the file leaves it.
func (f *FileSettings) ManagedListReferences() map[string][]string {
	references := make(map[string][]string)
	if f == nil || f.Auth == nil {
		return references
	}

	for path, entries := range f.managedListReferenceSites() {
		for _, entry := range entries {
			if name, found := definitions.ManagedListReferenceName(entry); found && !slices.Contains(references[path], name) {
				references[path] = append(references[path], name)
			}
		}

		slices.Sort(references[path])
	}

	return references
}

// managedListReferenceSites returns the configured entries that may reference a managed list, by path.
func (f *FileSettings) managedListReferenceSites() map[string][]string {
	sites := make(map[string][]string)
	controls := f.Auth.Controls

	if controls.BruteForce != nil {
		sites["auth.controls.brute_force.ip_allowlist"] = controls.BruteForce.IPAllowlist

		for _, entries := range controls.BruteForce.Allowlist {
			sites["auth.controls.brute_force.allowlist"] = append(sites["auth.controls.brute_force.allowlist"], entries...)
		}
	}

	if controls.RelayDomains != nil {
		sites["auth.controls.relay_domains.static"] = controls.RelayDomains.Static
	}

	return sites
}

// validateManagedLists checks the switch and the bounds of managed lists.
func (f *FileSettings) validateManagedLists() error {
	managed := f.GetManagedLists()
	if !managed.Enabled {
		return nil
	}

	if !f.GetEtcd().IsEnabled() {
		return NewValidationProblem(managedListsPath+"enabled", "needs the managed resource store: set storage.etcd.endpoints")
	}

	if managed.MaxElements < 0 || managed.MaxElements > managedListsUpperMaxElements {
		return NewValidationProblem(managedListsPath+managedListsKeyMaxElements, fmt.Sprintf("must be between 1 and %d", managedListsUpperMaxElements))
	}

	return validateManagedDeletionGrace(managedListsPath+managedListsKeyDeletionGracePeriod, managed.DeletionGracePeriod)
}
