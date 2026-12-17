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

package managedresource

import (
	"time"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// Owner names who owns a resource: the configuration file or the managed resource store.
type Owner string

const (
	// OwnerFile owns the resources of the configuration file. A resource of the file wins over a managed
	// record with the same identifier.
	OwnerFile Owner = "file"

	// OwnerManaged owns the resources kept as managed resources.
	OwnerManaged Owner = "managed"
)

// CredentialChange says what a write did to a credential a record holds, such as the digest of a client
// secret. The history keeps no credential, only this.
type CredentialChange string

const (
	// CredentialSet reports that the write gave the resource a new credential.
	CredentialSet CredentialChange = "set"

	// CredentialKept reports that the resource kept the credential it held.
	CredentialKept CredentialChange = "kept"

	// CredentialNone reports that the resource holds no credential after the write.
	CredentialNone CredentialChange = "none"
)

// Lifecycle is what every record carries about its life: when it was created, and when it was deleted. A
// record with a deletion time is a tombstone. Record types embed it, so its fields are part of the stored JSON.
type Lifecycle struct {
	// CreatedAt is when the resource was created. It never changes afterwards: what was issued before it
	// belongs to an earlier resource under the identifier.
	CreatedAt time.Time `json:"created_at,omitzero"`
	// DeletedAt marks a tombstone: the resource was deleted then, and its identifier is not free yet.
	DeletedAt time.Time `json:"deleted_at,omitzero"`
}

// IsTombstone reports whether the record marks a deleted resource.
func (l *Lifecycle) IsTombstone() bool {
	return !l.DeletedAt.IsZero()
}

// wholeSecond returns a time in whole seconds of UTC. Stored times are held so, so that the size of a record
// does not follow the clock.
func wholeSecond(at time.Time) time.Time {
	return at.UTC().Truncate(time.Second)
}

// Names are the names of a kind in keys, logs, traces and metrics.
type Names struct {
	// Kind is the kind segment of the record keys, such as "oidc/clients".
	Kind string
	// Noun names one resource in log lines and metric help texts, such as "OIDC client".
	Noun string
	// Trace is the scope of the spans of the kind, such as "managedclient".
	Trace string
	// Metric is the prefix of the metrics of the kind, such as "managed_oidc_client": the gauges
	// <Metric>s and <Metric>_tombstones and the counter <Metric>_writes_total.
	Metric string
	// Item and Items name one resource and several in the details of a problem, such as "client" and
	// "clients".
	Item  string
	Items string
	// IDField names the identifier in requests, documents and their findings, such as "client_id".
	IDField string
	// AuditField names the record identifier in audit and log lines, such as "client_id". A kind whose key is
	// derived from its identifier names the key, so that no text a caller sent reaches a log line.
	AuditField string
	// ValidID, when set, admits only the identifiers the kind accepts beyond the form of a record key; an audit
	// line names any other one by a placeholder.
	ValidID func(id string) bool
	// CountField names the number of resources in the audit line of an export, such as "clients".
	CountField string
	// DocumentList is where a document of an export or an import lists the resources, in the syntax of the
	// configuration file, such as "identity.oidc.clients".
	DocumentList string
	// Operations are the operations of the kind beyond create, replace, delete, import and rollback, such as
	// "secret". A history entry may name them.
	Operations []string
	// SchemaVersion is the newest schema version of the records this instance writes and understands.
	SchemaVersion int
	// Credential says that records of the kind may hold a credential; their history entries then carry a
	// CredentialChange.
	Credential bool
}

// Key returns the record key of a resource of a tenant. tenant is the effective tenant name.
func (n Names) Key(tenant, id string) managedstore.Key {
	return managedstore.Key{Tenant: tenant, Kind: n.Kind, ID: id}
}

// Spec is what the lifecycle needs to know of a record type R. Its methods take no state of a tenant.
type Spec[R any] interface {
	// Names returns the names of the kind.
	Names() Names
	// Lifecycle returns the lifecycle a record embeds.
	Lifecycle(resource *R) *Lifecycle
	// Clone returns a copy of a record that shares no memory with it.
	Clone(resource *R) R
	// Settings returns a record as a view and a history entry show it: without the credential it holds.
	Settings(resource *R) R
	// HasCredential reports whether a record holds a credential.
	HasCredential(resource *R) bool
	// Credential returns what a write that stores a record did to the credential the record before it held;
	// previous is nil for a record that had none before it. A kind without credentials returns "".
	Credential(written, previous *R) CredentialChange
	// Describes reports whether a stored record is what a document asks for. The creation time is no part of
	// a document.
	Describes(wanted, stored *R) bool
	// Restore returns the successor of a stored record that takes the settings of an earlier version, as a
	// replace with those settings would build it, and a credential it generated, which is returned once.
	Restore(version, stored *R) (R, string, error)
	// TooLarge returns the finding of a record the store cannot take.
	TooLarge() FieldError
	// DocumentField names a field of a record as a document carries it, such as the digest of a secret in
	// place of the secret.
	DocumentField(field string) string
	// Name returns the name the API gives a record when its identifier is not that name, such as the entity ID
	// whose digest is the identifier. A kind whose identifier is the name returns "".
	Name(resource *R) string
}

// Rules is what a record of one tenant has to keep. They are built from the configuration the process started
// with and do not change while it runs.
type Rules[R, T any] interface {
	// Tenant returns the effective name of the tenant the rules belong to.
	Tenant() string
	// GracePeriod returns how long the identifier of a deleted resource stays unusable.
	GracePeriod() time.Duration
	// FileOwned reports whether a resource of the configuration file carries an identifier. The file wins.
	FileOwned(id string) bool
	// FileIDs returns the identifiers of the resources of the configuration file.
	FileIDs() []string
	// Check reports every rule a record breaks. The detail of a finding repeats no value of the record.
	Check(id string, resource *R) []FieldError
	// Build returns the object the protocol paths use for a valid record.
	Build(id string, resource *R) T
}

// SuccessorRules is what the rules of a kind add when a stored resource cannot become every valid resource, such
// as a list whose type is fixed when it is created: a replace, an import and a rollback hold the successor
// against the record it replaces. The detail of a finding repeats no value of either record.
type SuccessorRules[R any] interface {
	CheckSuccessor(stored, successor *R) []FieldError
}

// checkSuccessor returns what the rules find wrong with a resource as the successor of a stored one. The rules
// of a kind without successor rules find nothing.
func checkSuccessor[R, T any](rules Rules[R, T], stored, successor *R) []FieldError {
	if successorRules, ok := rules.(SuccessorRules[R]); ok {
		return successorRules.CheckSuccessor(stored, successor)
	}

	return nil
}

// Authority is what a caller may hand on to a resource it writes, such as the scopes of Nauthilus it holds
// itself.
type Authority interface {
	// MayGrant reports whether the caller may give a resource the scope.
	MayGrant(scope string) bool
}

// AuthorityRules is what the rules of a kind add when a resource can carry rights that only a caller who holds
// them may hand on. Every write that leaves a record with such a right is held to it, a delete is not. The
// detail of a finding repeats no value of the record.
type AuthorityRules[R any] interface {
	CheckAuthority(authority Authority, resource *R) []FieldError
}

// WriteRules is what the rules of a kind add when a write has to keep a rule that a stored record is not refused
// for: a rule that follows settings of the file which may change after the record was written. Such a record
// stays served, and the request path decides on its own. The detail of a finding repeats no value of the record.
type WriteRules[R any] interface {
	CheckWrite(id string, resource *R) []FieldError
}

// writeFindings returns every rule a resource that a write stores breaks: those of the record and those of the
// write.
func writeFindings[R, T any](rules Rules[R, T], id string, resource *R) []FieldError {
	found := rules.Check(id, resource)

	if writeRules, ok := rules.(WriteRules[R]); ok {
		found = append(found, writeRules.CheckWrite(id, resource)...)
	}

	return found
}

// authorityFindings returns the rights of a resource the caller may not hand on. A nil authority holds none.
// The rules of a kind without authority rules find nothing.
func authorityFindings[R, T any](rules Rules[R, T], authority Authority, resource *R) []FieldError {
	authorityRules, ok := rules.(AuthorityRules[R])
	if !ok {
		return nil
	}

	if authority == nil {
		authority = noAuthority{}
	}

	return authorityRules.CheckAuthority(authority, resource)
}

// noAuthority is the authority of a caller that may hand on nothing.
type noAuthority struct{}

// MayGrant reports that the caller may hand on no scope.
func (noAuthority) MayGrant(string) bool {
	return false
}

// TenantRule is the rules type of one kind for one tenant, such as a pointer to the rules of managed clients.
type TenantRule[R, T any] interface {
	comparable
	Rules[R, T]
}

// BuildRuleSet returns the rules of every tenant of a configuration that has a kind on, by effective tenant
// name. build returns the zero value for a tenant that has the kind off.
func BuildRuleSet[R, T any, P TenantRule[R, T]](configured config.File, build func(*config.Tenant) P) map[string]P {
	set := map[string]P{}

	var off P

	for _, tenant := range config.AllTenantsOf(configured) {
		if rules := build(tenant); rules != off {
			set[rules.Tenant()] = rules
		}
	}

	return set
}

// LifecycleRules returns a rule set as the lifecycle takes it. A tenant whose rules are the zero value stays
// out: as an interface a nil pointer would no longer compare equal to nil.
func LifecycleRules[R, T any, P TenantRule[R, T]](set map[string]P) map[string]Rules[R, T] {
	rules := make(map[string]Rules[R, T], len(set))

	var off P

	for tenant, tenantRules := range set {
		if tenantRules != off {
			rules[tenant] = tenantRules
		}
	}

	return rules
}

// Entry is what the copy of the store keeps for one record of a kind: the object the protocol paths use and
// the record it was built from. A tombstone has no object.
type Entry[R, T any] struct {
	Value     T
	Resource  R
	tombstone bool
}

// IsTombstone reports whether the entry marks a deleted resource.
func (e *Entry[R, T]) IsTombstone() bool {
	return e == nil || e.tombstone
}
