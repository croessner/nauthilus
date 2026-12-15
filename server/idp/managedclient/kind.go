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
	"encoding/json"
	"errors"
	"fmt"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// Kind is the resource kind of managed OIDC clients. An instance registers it so that its copy of the store
// keeps the records of the kind, checked with the rules of the tenant each record belongs to.
type Kind struct {
	rules RuleSet
}

var _ managedstore.Kind = (*Kind)(nil)

// NewKind returns the kind over the rules of a configuration.
func NewKind(rules RuleSet) *Kind {
	return &Kind{rules: rules}
}

// Path returns the kind segment of the record keys.
func (k *Kind) Path() string {
	return KindPath
}

// SchemaVersion returns the newest schema version this instance understands.
func (k *Kind) SchemaVersion() int {
	return SchemaVersion
}

// Decode checks one record and returns its *Entry. A record of a tenant that has managed clients off is
// refused, and so is a record whose identifier a client of the file holds: the file wins, and the record is
// reported as shadowed instead of failing the start. The reason of a refusal names a field and a rule and
// never a value of the record.
func (k *Kind) Decode(key managedstore.Key, _ int, raw json.RawMessage) (any, error) {
	rules := k.rules[key.Tenant]
	if rules == nil {
		return nil, errors.New("managed clients are not enabled for the tenant of this record")
	}

	var resource Resource
	if err := json.Unmarshal(raw, &resource); err != nil {
		return nil, decodeReason(err)
	}

	if resource.IsTombstone() {
		return &Entry{Resource: Resource{DeletedAt: resource.DeletedAt}}, nil
	}

	if err := rules.checkRecord(key, &resource); err != nil {
		return nil, err
	}

	return &Entry{Client: rules.Client(key.ID, &resource), Resource: resource}, nil
}

// decodeReason names the field of a resource that has the wrong type. The error of the decoder is not passed
// on: only this form of it is known to repeat nothing of the record.
func decodeReason(err error) error {
	var mismatch *json.UnmarshalTypeError
	if errors.As(err, &mismatch) && mismatch.Field != "" {
		return fmt.Errorf("%s: has the wrong type", mismatch.Field)
	}

	return errors.New("the resource is no client record")
}
