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

package core

import (
	"errors"
	"slices"

	"github.com/croessner/nauthilus/v4/server/apppassword"
)

var (
	// ErrAppPasswordsUnsupported marks a backend that cannot store app passwords.
	ErrAppPasswordsUnsupported = errors.New("backend does not support app passwords")

	// ErrAppPasswordAccountUnknown marks a change for an account that the backend does not find.
	ErrAppPasswordAccountUnknown = errors.New("account not found")

	// ErrAppPasswordAccountAmbiguous marks a name that does not lead to exactly one account.
	ErrAppPasswordAccountAmbiguous = errors.New("name does not lead to exactly one account")
)

// AppPasswordSubject names the account whose app passwords a backend reads or changes.
type AppPasswordSubject struct {
	// Username is the login name of the request.
	Username string

	// Account is the canonical account name that the backend reported.
	Account string

	// UniqueUserID binds a change to one identity where the backend knows such an ID.
	UniqueUserID string

	// Login marks a password check. A backend then returns records only if the account may log in.
	Login bool
}

// AppPasswordSelection names the records to delete. The zero value selects nothing.
type AppPasswordSelection struct {
	ID  string
	All bool
}

// Filter returns the serialized records that the selection covers.
func (s AppPasswordSelection) Filter(records []string) []string {
	return slices.DeleteFunc(slices.Clone(records), func(serialized string) bool {
		return !s.selectsSerialized(serialized)
	})
}

// selectsSerialized also covers records of an unknown version when everything is deleted.
func (s AppPasswordSelection) selectsSerialized(serialized string) bool {
	if s.All {
		return true
	}

	record, err := apppassword.ParseRecord(serialized)

	return err == nil && s.ID != "" && s.ID == record.ID
}

// AppPasswordStore is implemented by backends that can store app password records. A backend treats records as opaque
// values; form, hash and all checks belong to the core.
type AppPasswordStore interface {
	// ListAppPasswords returns the serialized records of the account.
	ListAppPasswords(auth *AuthState, subject AppPasswordSubject) ([]string, error)

	// AddAppPassword stores one record. Storing a record that already exists succeeds without a change.
	AddAppPassword(auth *AuthState, subject AppPasswordSubject, record apppassword.Record) error

	// DeleteAppPasswords removes the selected records and returns their number.
	DeleteAppPasswords(auth *AuthState, subject AppPasswordSubject, selection AppPasswordSelection) (int, error)
}

// appPasswordLookup is implemented by backends that read account and records together, because a separate account
// lookup would lose information that only the password check has.
type appPasswordLookup interface {
	lookupAppPasswords(auth *AuthState) (*PassDBResult, []string, error)
}
