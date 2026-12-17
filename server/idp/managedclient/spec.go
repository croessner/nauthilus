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

package managedclient

import (
	"fmt"
	"strings"

	"github.com/croessner/nauthilus/v4/server/idp/managedresource"
)

const (
	// operationSecret names the write that gives a client a new secret.
	operationSecret = "secret"

	// itemsClients names clients in the plural, in texts and as the count of an export.
	itemsClients = "clients"
)

// names are the names of the kind of managed OIDC clients.
var names = managedresource.Names{
	Kind:          KindPath,
	Noun:          "OIDC client",
	Trace:         "managedclient",
	Metric:        "managed_oidc_client",
	Item:          "client",
	Items:         itemsClients,
	IDField:       fieldClientID,
	AuditField:    fieldClientID,
	CountField:    itemsClients,
	DocumentList:  ImportClientsField,
	Operations:    []string{operationSecret},
	SchemaVersion: SchemaVersion,
	Credential:    true,
}

// clientSpec is what the lifecycle of managed resources knows of a client record: its secret digest is the
// credential that views and histories leave out.
type clientSpec struct{}

var _ managedresource.Spec[Resource] = clientSpec{}

// Names returns the names of the kind.
func (clientSpec) Names() managedresource.Names {
	return names
}

// Lifecycle returns the lifecycle a client record embeds.
func (clientSpec) Lifecycle(resource *Resource) *managedresource.Lifecycle {
	return &resource.Lifecycle
}

// Clone returns a copy of a client record that shares no list with it.
func (clientSpec) Clone(resource *Resource) Resource {
	return resource.clone()
}

// Settings returns a client record without the digest of its secret.
func (clientSpec) Settings(resource *Resource) Resource {
	settings := resource.clone()
	settings.ClientSecretDigest = ""

	return settings
}

// HasCredential reports whether a client record holds the digest of a secret.
func (clientSpec) HasCredential(resource *Resource) bool {
	return resource.ClientSecretDigest != ""
}

// Credential names what a write did to the secret of a client, from the digest it stores and the one the
// client held before.
func (clientSpec) Credential(written, previous *Resource) managedresource.CredentialChange {
	before := ""
	if previous != nil {
		before = previous.ClientSecretDigest
	}

	switch {
	case written.ClientSecretDigest == "":
		return SecretNone
	case sameDigest(written.ClientSecretDigest, before):
		return SecretKept
	}

	return SecretSet
}

// Describes reports whether a stored client is what the resource of a document asks for. The creation time is
// no part of a document, so it does not count, and a digest may be written in either case.
func (clientSpec) Describes(wanted, stored *Resource) bool {
	candidate := wanted.clone()
	candidate.CreatedAt = stored.CreatedAt

	if sameDigest(candidate.ClientSecretDigest, stored.ClientSecretDigest) {
		candidate.ClientSecretDigest = stored.ClientSecretDigest
	}

	return managedresource.EqualJSON(&candidate, stored)
}

// Restore returns the successor of a stored client that takes the settings of an earlier version, taken as a
// caller's input would be: the client keeps its secret and its creation time, a version without a secret drops
// the secret, and a version that needs one while the client holds none gets a generated one.
func (clientSpec) Restore(version, stored *Resource) (Resource, string, error) {
	requirePKCE := version.RequirePKCE

	return replacement(Input{RequirePKCE: &requirePKCE, Resource: *version}.resource(), "")(stored)
}

// TooLarge returns the finding of a client the store cannot take.
func (clientSpec) TooLarge() managedresource.FieldError {
	return managedresource.FieldError{Field: fieldRedirectURIs, Detail: "the client is too large to store"}
}

// DocumentField names a field of a client as a document carries it: what a client lacks or must not hold is
// its secret; in a document that is the digest.
func (clientSpec) DocumentField(field string) string {
	if field == fieldSecret {
		return fieldSecretDigest
	}

	return field
}

// Name returns "": the identifier of a client is its client ID, the name the API uses.
func (clientSpec) Name(*Resource) string {
	return ""
}

var _ managedresource.ClaimSpec[Resource] = clientSpec{}

// ClaimKind returns the kind segment of the claim records of resource indicators.
func (clientSpec) ClaimKind() string {
	return ResourceClaimsPath
}

// Claims returns the resource indicators a client owns.
func (clientSpec) Claims(resource *Resource) []string {
	if resource.TokenIntrospection == nil {
		return nil
	}

	return resource.TokenIntrospection.Resources
}

// ClaimField names the resource indicator at a position.
func (clientSpec) ClaimField(position int) string {
	return fmt.Sprintf("token_introspection.resources[%d]", position)
}

// sameDigest reports whether two digests are one: the hexadecimal digits may be written in either case.
func sameDigest(a, b string) bool {
	return strings.EqualFold(a, b)
}
