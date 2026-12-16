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

package managedlist

import (
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

// Rules is what a managed list has to keep: the bounds of the configuration file. They are built once from the
// configuration the process started with and do not change while it runs. The file holds no lists, so no name
// is file-owned.
type Rules struct {
	grace       time.Duration
	maxElements int
}

var (
	_ managedresource.Rules[Resource, *List]   = (*Rules)(nil)
	_ managedresource.SuccessorRules[Resource] = (*Rules)(nil)
)

// NewRules returns the rules of the configuration, or nil when managed lists are off.
func NewRules(configured config.File) *Rules {
	settings, ok := configured.(interface {
		GetManagedLists() config.ManagedListsConfig
	})
	if !ok {
		return nil
	}

	managed := settings.GetManagedLists()
	if !managed.Enabled {
		return nil
	}

	return &Rules{grace: managed.GetDeletionGracePeriod(), maxElements: managed.GetMaxElements()}
}

// EnabledIn reports whether a configuration switches managed lists on.
func EnabledIn(configured config.File) bool {
	return NewRules(configured) != nil
}

// Tenant returns the tenant every list belongs to.
func (r *Rules) Tenant() string {
	return Tenant
}

// GracePeriod returns how long the name of a deleted list stays unusable.
func (r *Rules) GracePeriod() time.Duration {
	return r.grace
}

// FileOwned reports false: the file holds no lists.
func (r *Rules) FileOwned(string) bool {
	return false
}

// FileIDs returns nothing: the file holds no lists.
func (r *Rules) FileIDs() []string {
	return nil
}

// Build returns the list the consumers read for a valid record.
func (r *Rules) Build(name string, resource *Resource) *List {
	return newList(name, resource)
}

// CheckSuccessor refuses a successor of another type: a consumer that reads the list by its type would
// otherwise find it gone without a change of its own configuration.
func (r *Rules) CheckSuccessor(stored, successor *Resource) []managedresource.FieldError {
	if stored.Type == successor.Type {
		return nil
	}

	return []managedresource.FieldError{{Field: fieldType, Detail: "cannot change; delete the list and create it anew"}}
}

// RuleSet holds the rules of the tenant of lists when managed lists are on.
type RuleSet map[string]*Rules

// NewRuleSet returns the rules of a configuration.
func NewRuleSet(configured config.File) RuleSet {
	rules := NewRules(configured)
	if rules == nil {
		return RuleSet{}
	}

	return RuleSet{Tenant: rules}
}

// lifecycle returns the rules as the lifecycle of managed resources takes them.
func (s RuleSet) lifecycle() map[string]managedresource.Rules[Resource, *List] {
	return managedresource.LifecycleRules[Resource, *List](s)
}
