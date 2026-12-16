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

package managedsp

import "github.com/croessner/nauthilus/v4/server/idp/managedresource"

const (
	// ImportServiceProvidersField is where a document lists its service providers, in the syntax of the
	// configuration file.
	ImportServiceProvidersField = "identity.saml.service_providers"

	// FieldEntityID names the entity ID in requests, documents and their findings.
	FieldEntityID = "entity_id"
)

// names are the names of the kind of managed SAML service providers. Audit lines name a service provider by
// its record identifier, the digest of its entity ID, so that no text a caller sent reaches a log line.
var names = managedresource.Names{
	Kind:          KindPath,
	Noun:          "SAML service provider",
	Trace:         "managedsp",
	Metric:        "managed_saml_service_provider",
	Item:          "service provider",
	Items:         "service providers",
	IDField:       FieldEntityID,
	AuditField:    "entity_key",
	CountField:    "service_providers",
	DocumentList:  ImportServiceProvidersField,
	SchemaVersion: SchemaVersion,
}

// spSpec is what the lifecycle of managed resources knows of a service provider record. A service provider
// holds no credential: its certificate is public.
type spSpec struct{}

var _ managedresource.Spec[Resource] = spSpec{}

// Names returns the names of the kind.
func (spSpec) Names() managedresource.Names {
	return names
}

// Lifecycle returns the lifecycle a service provider record embeds.
func (spSpec) Lifecycle(resource *Resource) *managedresource.Lifecycle {
	return &resource.Lifecycle
}

// Clone returns a copy of a service provider record that shares no list with it.
func (spSpec) Clone(resource *Resource) Resource {
	return resource.clone()
}

// Settings returns a service provider record as it is: it holds nothing a view leaves out.
func (spSpec) Settings(resource *Resource) Resource {
	return resource.clone()
}

// HasCredential reports that a service provider holds no credential.
func (spSpec) HasCredential(*Resource) bool {
	return false
}

// Credential returns "": a service provider holds no credential a write could change.
func (spSpec) Credential(_, _ *Resource) managedresource.CredentialChange {
	return ""
}

// Describes reports whether a stored service provider is what the resource of a document asks for. The
// creation time is no part of a document, so it does not count.
func (spSpec) Describes(wanted, stored *Resource) bool {
	candidate := wanted.clone()
	candidate.CreatedAt = stored.CreatedAt

	return managedresource.EqualJSON(&candidate, stored)
}

// Restore returns the settings of an earlier version as the successor of a stored service provider.
func (spSpec) Restore(version, _ *Resource) (Resource, string, error) {
	return version.clone(), "", nil
}

// TooLarge returns the finding of a service provider the store cannot take.
func (spSpec) TooLarge() managedresource.FieldError {
	return managedresource.FieldError{Field: fieldCert, Detail: "the service provider is too large to store"}
}

// DocumentField names a field of a service provider as a document carries it: under the same name.
func (spSpec) DocumentField(field string) string {
	return field
}

// Name returns the entity ID, which the API names a service provider by; its identifier is the digest of it.
func (spSpec) Name(resource *Resource) string {
	return resource.EntityID
}

// ImportBoundFinding is the finding of a document that lists more service providers than an import takes.
func ImportBoundFinding() managedresource.FieldError {
	return names.BoundFinding()
}

// ImportField names a field of one service provider of a document by its place, as the problem of a refused
// document does. An empty field names the service provider itself.
func ImportField(index int, field string) string {
	return names.DocumentField(index, field)
}
