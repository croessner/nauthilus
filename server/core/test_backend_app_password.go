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
	"cmp"
	"slices"

	"github.com/croessner/nauthilus/v4/server/apppassword"
)

var _ AppPasswordStore = (*testBackendManagerImpl)(nil)

// appPasswordUsername prefers the canonical account; the in-memory backend uses the login name as account.
func (tm *testBackendManagerImpl) appPasswordUsername(subject AppPasswordSubject) string {
	return cmp.Or(subject.Account, subject.Username)
}

// ListAppPasswords returns the records of the account.
func (tm *testBackendManagerImpl) ListAppPasswords(_ *AuthState, subject AppPasswordSubject) ([]string, error) {
	user, ok := tm.store.getUser(tm.backendName, tm.appPasswordUsername(subject))
	if !ok {
		return nil, nil
	}

	return user.AppPasswords, nil
}

// AddAppPassword stores one record in memory.
func (tm *testBackendManagerImpl) AddAppPassword(_ *AuthState, subject AppPasswordSubject, record apppassword.Record) error {
	serialized, err := record.Encode()
	if err != nil {
		return err
	}

	tm.store.withUser(tm.deps.Cfg, tm.backendName, tm.appPasswordUsername(subject), "", func(user *testBackendUser) {
		if !slices.Contains(user.AppPasswords, serialized) {
			user.AppPasswords = append(user.AppPasswords, serialized)
		}
	})

	return nil
}

// DeleteAppPasswords removes the selected records from memory.
func (tm *testBackendManagerImpl) DeleteAppPasswords(_ *AuthState, subject AppPasswordSubject, selection AppPasswordSelection) (int, error) {
	username, deleted := tm.appPasswordUsername(subject), 0

	if _, ok := tm.store.getUser(tm.backendName, username); !ok {
		return 0, nil
	}

	tm.store.withUser(tm.deps.Cfg, tm.backendName, username, "", func(user *testBackendUser) {
		stored := len(user.AppPasswords)
		user.AppPasswords = slices.DeleteFunc(user.AppPasswords, selection.selectsSerialized)
		deleted = stored - len(user.AppPasswords)
	})

	return deleted, nil
}
