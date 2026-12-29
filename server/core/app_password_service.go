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
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	// AppPasswordActorUser marks changes that the account owner makes on the self-service page.
	AppPasswordActorUser = "user"

	// AppPasswordActorAdministrator marks changes over the management API.
	AppPasswordActorAdministrator = "administrator"

	// AppPasswordActorEdge marks changes that an edge requests from its authority.
	AppPasswordActorEdge = "edge"

	// appPasswordClockTolerance accepts records of an edge whose clock is slightly ahead.
	appPasswordClockTolerance = 5 * time.Minute

	logKeyAppPasswordActor  = "app_password_actor"
	logKeyAppPasswordChange = "app_password_change"
	logKeyAppPasswordCount  = "app_password_count"
)

var (
	// ErrAppPasswordsDisabled marks a request while the feature is switched off.
	ErrAppPasswordsDisabled = errors.New("app passwords are disabled")

	// ErrAppPasswordLimit marks an account that already has the maximum number of app passwords.
	ErrAppPasswordLimit = errors.New("account has the maximum number of app passwords")

	// ErrAppPasswordArea marks a missing, unknown or repeated area.
	ErrAppPasswordArea = errors.New("invalid app password area")

	// ErrAppPasswordExpiry marks an expiry in the past or beyond the configured maximum lifetime.
	ErrAppPasswordExpiry = errors.New("invalid app password expiry")
)

// AppPasswordRequest contains the choices for a new app password.
type AppPasswordRequest struct {
	// Expires is the end of validity; the zero value means the longest validity the configuration allows.
	Expires time.Time
	Name    string
	Areas   []string
}

// NewAppPassword is the result of a creation. The password exists only here and is never stored.
type NewAppPassword struct {
	Password secret.Value
	Record   apppassword.Record
}

// AppPasswordManager lists, creates and deletes the app passwords of one account. Page, management API and authority
// all use it, so limits and checks are the same everywhere.
type AppPasswordManager struct {
	auth    *AuthState
	store   AppPasswordStore
	section *config.AppPasswordsSection
	now     func() time.Time
	subject AppPasswordSubject
	actor   string
}

// NewAppPasswordManager binds management to one account of one backend. The auth state must belong to a completed
// lookup of that account.
func NewAppPasswordManager(auth *AuthState, backend BackendManager, subject AppPasswordSubject, actor string) (*AppPasswordManager, error) {
	section := auth.Cfg().GetServer().GetAppPasswords()
	if !section.IsEnabled() {
		return nil, ErrAppPasswordsDisabled
	}

	store, ok := backend.(AppPasswordStore)
	if !ok {
		return nil, ErrAppPasswordsUnsupported
	}

	subject.Login = false

	return &AppPasswordManager{
		auth: auth, store: store, section: section, now: time.Now, subject: subject, actor: actor,
	}, nil
}

// List returns the usable records, oldest first.
func (m *AppPasswordManager) List() ([]apppassword.Record, error) {
	serialized, err := m.store.ListAppPasswords(m.auth, m.subject)
	if err != nil {
		return nil, err
	}

	records := m.auth.parseAppPasswordRecords(serialized)

	slices.SortFunc(records, func(left, right apppassword.Record) int {
		return cmp.Or(cmp.Compare(left.Created, right.Created), strings.Compare(left.ID, right.ID))
	})

	return records, nil
}

// SerializedRecords returns the stored records unchanged, for transport to an edge.
func (m *AppPasswordManager) SerializedRecords() ([]string, error) {
	return m.store.ListAppPasswords(m.auth, m.subject)
}

// Create generates a password and stores its record.
func (m *AppPasswordManager) Create(request AppPasswordRequest) (NewAppPassword, error) {
	now := m.now()

	if !request.Expires.IsZero() && !request.Expires.After(now) {
		return NewAppPassword{}, ErrAppPasswordExpiry
	}

	if maximum := m.section.GetMaxLifetime(); request.Expires.IsZero() && maximum > 0 {
		request.Expires = now.Add(maximum)
	}

	if err := m.checkAreas(request.Areas); err != nil {
		return NewAppPassword{}, err
	}

	password, err := apppassword.Generate()
	if err != nil {
		return NewAppPassword{}, err
	}

	record, err := apppassword.NewRecord(password, apppassword.Draft{
		Name: request.Name, Areas: request.Areas, Created: now, Expires: request.Expires,
	})
	if err != nil {
		return NewAppPassword{}, err
	}

	if err = m.Store(record); err != nil {
		return NewAppPassword{}, err
	}

	return NewAppPassword{Password: password, Record: record}, nil
}

// Store checks a finished record against the configuration and stores it. Storing the same record again succeeds.
func (m *AppPasswordManager) Store(record apppassword.Record) error {
	if err := m.checkRecord(record); err != nil {
		return err
	}

	serialized, err := record.Encode()
	if err != nil {
		return err
	}

	stored, err := m.store.ListAppPasswords(m.auth, m.subject)
	if err != nil {
		return err
	}

	if slices.Contains(stored, serialized) {
		return nil
	}

	// Records that nobody can use or see do not count, otherwise the owner could not make room.
	if len(m.auth.parseAppPasswordRecords(stored)) >= m.section.GetMaxPerAccount() {
		return ErrAppPasswordLimit
	}

	err = m.store.AddAppPassword(m.auth, m.subject, record)
	m.logChange("create", record.ID, 1, err)

	return err
}

// Delete removes the selected records and returns their number.
func (m *AppPasswordManager) Delete(selection AppPasswordSelection) (int, error) {
	deleted, err := m.store.DeleteAppPasswords(m.auth, m.subject, selection)
	m.logChange("delete", selection.ID, deleted, err)

	return deleted, err
}

// checkRecord applies the configured limits to a record, also to one that an edge created.
func (m *AppPasswordManager) checkRecord(record apppassword.Record) error {
	if err := record.Validate(); err != nil {
		return err
	}

	if err := m.checkAreas(record.Areas); err != nil {
		return err
	}

	if time.Unix(record.Created, 0).After(m.now().Add(appPasswordClockTolerance)) || record.IsExpired(m.now()) {
		return ErrAppPasswordExpiry
	}

	maximum := int64(m.section.GetMaxLifetime() / time.Second)
	if maximum > 0 && (record.Expires == 0 || record.Expires-record.Created > maximum) {
		return ErrAppPasswordExpiry
	}

	return nil
}

// checkAreas accepts at least one area, each of them configured and named once.
func (m *AppPasswordManager) checkAreas(areas []string) error {
	if len(areas) == 0 {
		return fmt.Errorf("%w: none chosen", ErrAppPasswordArea)
	}

	for index, area := range areas {
		if !m.section.HasArea(area) || slices.Contains(areas[:index], area) {
			return ErrAppPasswordArea
		}
	}

	return nil
}

// logChange records who changed which app password; neither password nor hash appear.
func (m *AppPasswordManager) logChange(change string, recordID string, count int, err error) {
	logger := level.Info(m.auth.Logger())
	message := "App passwords changed"

	if err != nil {
		logger = level.Error(m.auth.Logger())
		message = "App passwords could not be changed"
	}

	fields := []any{
		definitions.LogKeyGUID, m.auth.Runtime.GUID,
		definitions.LogKeyMsg, message,
		definitions.LogKeyUsername, cmp.Or(m.subject.Account, m.subject.Username),
		logKeyAppPasswordChange, change,
		logKeyAppPasswordActor, m.actor,
		logKeyAppPasswordCount, count,
	}

	if recordID != "" {
		fields = append(fields, logKeyAppPasswordID, recordID)
	}

	if err != nil {
		fields = append(fields, definitions.LogKeyError, err)
	}

	logger.Log(fields...)
}
