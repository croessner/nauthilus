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
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

const (
	// ImportListsField is where a document lists its lists.
	ImportListsField = KindPath

	// FieldName names the name of a list in requests, documents and their findings.
	FieldName = "name"

	// FieldElements names the elements of a list in requests, documents and their findings.
	FieldElements = "elements"

	// noun names one list in messages and audit lines.
	noun = "list"

	// Tenant is the tenant every list belongs to: lists are global, like the controls that read them.
	Tenant = config.DefaultTenantName
)

// names are the names of the kind of managed lists. A list name is no secret, so audit lines name a valid one.
var names = managedresource.Names{
	Kind:          KindPath,
	Noun:          noun,
	Trace:         "managedlist",
	Metric:        "managed_list",
	Item:          noun,
	Items:         KindPath,
	IDField:       FieldName,
	AuditField:    noun,
	ValidID:       definitions.ValidManagedListName,
	CountField:    KindPath,
	DocumentList:  ImportListsField,
	SchemaVersion: SchemaVersion,
}

// listSpec is what the lifecycle of managed resources knows of a list record. A list holds no credential.
type listSpec struct{}

var _ managedresource.Spec[Resource] = listSpec{}

// Names returns the names of the kind.
func (listSpec) Names() managedresource.Names {
	return names
}

// Lifecycle returns the lifecycle a list record embeds.
func (listSpec) Lifecycle(resource *Resource) *managedresource.Lifecycle {
	return &resource.Lifecycle
}

// Clone returns a copy of a list record that shares no slice with it.
func (listSpec) Clone(resource *Resource) Resource {
	return resource.clone()
}

// Settings returns a list record as it is: it holds nothing a view leaves out.
func (listSpec) Settings(resource *Resource) Resource {
	return resource.clone()
}

// HasCredential reports that a list holds no credential.
func (listSpec) HasCredential(*Resource) bool {
	return false
}

// Credential returns "": a list holds no credential a write could change.
func (listSpec) Credential(_, _ *Resource) managedresource.CredentialChange {
	return ""
}

// Describes reports whether a stored list is what the resource of a document asks for. The creation time is
// no part of a document, so it does not count.
func (listSpec) Describes(wanted, stored *Resource) bool {
	candidate := wanted.clone()
	candidate.CreatedAt = stored.CreatedAt

	return managedresource.EqualJSON(&candidate, stored)
}

// Restore returns the settings of an earlier version as the successor of a stored list.
func (listSpec) Restore(version, _ *Resource) (Resource, string, error) {
	return version.clone(), "", nil
}

// TooLarge returns the finding of a list the store cannot take.
func (listSpec) TooLarge() managedresource.FieldError {
	return managedresource.FieldError{Field: fieldElements, Detail: "the list is too large to store"}
}

// DocumentField names a field of a list as a document carries it: under the same name.
func (listSpec) DocumentField(field string) string {
	return field
}

// Name returns "": the identifier of a list is its name, the name the API uses.
func (listSpec) Name(*Resource) string {
	return ""
}

// ImportBoundFinding is the finding of a document that lists more lists than an import takes.
func ImportBoundFinding() managedresource.FieldError {
	return names.BoundFinding()
}

// ImportField names a field of one list of a document by its place, as the problem of a refused document does.
// An empty field names the list itself.
func ImportField(index int, field string) string {
	return names.DocumentField(index, field)
}
