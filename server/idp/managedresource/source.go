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
	"encoding/json"
	"errors"
	"fmt"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// IndexSource supplies the copy of the store an instance holds, or nil while there is none.
type IndexSource func() *managedstore.Index

// Source answers for the managed resources of one kind and tenant from the copy of the store in memory. It
// never asks the store itself, so an outage of the store costs no request, and an identifier that is not its
// own costs a map lookup.
type Source[R, T any] struct {
	index  IndexSource
	names  Names
	tenant string
}

// NewSource returns the source of a tenant. tenant is the effective tenant name.
func NewSource[R, T any](names Names, tenant string, index IndexSource) *Source[R, T] {
	return &Source[R, T]{index: index, names: names, tenant: tenant}
}

// Tenant returns the effective name of the tenant of the source.
func (s *Source[R, T]) Tenant() string {
	return s.tenant
}

// Index returns the copy of the store, or nil while there is none.
func (s *Source[R, T]) Index() *managedstore.Index {
	return s.index()
}

// Lookup returns the entry of an identifier, which may be a tombstone.
func (s *Source[R, T]) Lookup(id string) (*Entry[R, T], bool) {
	entry, _, found := s.lookup(id)

	return entry, found
}

// Live returns the object of a resource that is not deleted.
func (s *Source[R, T]) Live(id string) (T, bool) {
	entry, found := s.Lookup(id)
	if !found || entry.IsTombstone() {
		var none T

		return none, false
	}

	return entry.Value, true
}

// lookup returns the entry of an identifier and the revision of its record.
func (s *Source[R, T]) lookup(id string) (*Entry[R, T], int64, bool) {
	index := s.index()
	if index == nil {
		return nil, 0, false
	}

	stored, found := index.Lookup(s.names.Key(s.tenant, id))
	if !found {
		return nil, 0, false
	}

	entry, ok := stored.Resource.(*Entry[R, T])

	return entry, stored.Revision, ok
}

// Each calls visit for every entry of the tenant in the order of the identifiers.
func (s *Source[R, T]) Each(visit func(id string, revision int64, entry *Entry[R, T])) {
	index := s.index()
	if index == nil {
		return
	}

	for _, stored := range index.List(s.tenant, s.names.Kind) {
		if entry, ok := stored.Resource.(*Entry[R, T]); ok {
			visit(stored.Key.ID, stored.Revision, entry)
		}
	}
}

// Kind is the resource kind of one record type. An instance registers it so that its copy of the store keeps
// the records of the kind, checked with the rules of the tenant each record belongs to.
type Kind[R, T any] struct {
	spec  Spec[R]
	rules map[string]Rules[R, T]
}

var _ managedstore.Kind = (*Kind[struct{}, struct{}])(nil)

// NewKind returns the kind over the rules of every tenant that has the kind on, by effective tenant name.
func NewKind[R, T any](spec Spec[R], rules map[string]Rules[R, T]) *Kind[R, T] {
	return &Kind[R, T]{spec: spec, rules: rules}
}

// Path returns the kind segment of the record keys.
func (k *Kind[R, T]) Path() string {
	return k.spec.Names().Kind
}

// SchemaVersion returns the newest schema version this instance understands.
func (k *Kind[R, T]) SchemaVersion() int {
	return k.spec.Names().SchemaVersion
}

// Decode checks one record and returns its *Entry. A record of a tenant that has the kind off is refused, and
// so is a record whose identifier a resource of the file holds: the file wins, and the record is reported as
// shadowed instead of failing the start. The reason of a refusal names a field and a rule and never a value of
// the record.
func (k *Kind[R, T]) Decode(key managedstore.Key, _ int, raw json.RawMessage) (any, error) {
	rules := k.rules[key.Tenant]
	if rules == nil {
		return nil, fmt.Errorf("managed %s are not enabled for the tenant of this record", k.spec.Names().Items)
	}

	var resource R
	if err := json.Unmarshal(raw, &resource); err != nil {
		return nil, decodeReason(err, k.spec.Names().Item)
	}

	if life := k.spec.Lifecycle(&resource); life.IsTombstone() {
		var tombstone R

		*k.spec.Lifecycle(&tombstone) = Lifecycle{DeletedAt: life.DeletedAt}

		return &Entry[R, T]{Resource: tombstone, tombstone: true}, nil
	}

	if err := checkRecord(k.spec, rules, key.ID, &resource); err != nil {
		return nil, err
	}

	return &Entry[R, T]{Value: rules.Build(key.ID, &resource), Resource: resource}, nil
}

// checkRecord applies the rules to a record of the store and returns its first finding as the reason the record
// is refused for.
func checkRecord[R, T any](spec Spec[R], rules Rules[R, T], id string, resource *R) error {
	if rules.FileOwned(id) {
		return fmt.Errorf("shadowed: a %s of the configuration file has this identifier, and the file wins", spec.Names().Item)
	}

	if spec.Lifecycle(resource).CreatedAt.IsZero() {
		return FieldError{Field: "created_at", Detail: "is missing"}
	}

	if found := rules.Check(id, resource); len(found) > 0 {
		return found[0]
	}

	return nil
}

// decodeReason names the field of a resource that has the wrong type. The error of the decoder is not passed
// on: only this form of it is known to repeat nothing of the record.
func decodeReason(err error, item string) error {
	var mismatch *json.UnmarshalTypeError
	if errors.As(err, &mismatch) && mismatch.Field != "" {
		return fmt.Errorf("%s: has the wrong type", mismatch.Field)
	}

	return fmt.Errorf("the resource is no %s record", item)
}
