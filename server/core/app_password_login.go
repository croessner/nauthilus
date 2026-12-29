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
	"time"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/secret"
	"github.com/croessner/nauthilus/v4/server/stats"
)

const (
	passwordKindApp  = "app"
	passwordKindMain = "main"

	logKeyPasswordKind      = "password_kind"
	logKeyAppPasswordID     = "app_password_id"
	logKeyAppPasswordReason = "app_password_reason"
)

// The refusal reasons go to the log only; a client always sees an ordinary failed login.
const (
	appPasswordRefusedBrowser     = "browser_login"
	appPasswordRefusedMasterUser  = "master_user"
	appPasswordRefusedUnknownUser = "unknown_user"
	appPasswordRefusedNoMatch     = "no_match"
	appPasswordRefusedExpired     = "expired"
	appPasswordRefusedArea        = "area"
)

// appPasswordState describes the app password check of one request.
type appPasswordState struct {
	// probe is an app password whose use for the protocol an identity lookup shall find out.
	probe secret.Value
	// probeSettled notes that a backend knows the account of the probe, but not for this app password. A login would
	// ask no other backend after it.
	probeSettled bool

	recordID string
	refusal  string

	// lookup marks the account lookup of the check; no identity cache may answer it.
	lookup bool
}

// probesAppPassword reports whether this identity lookup asks if an app password is good for its protocol.
func (a *AuthState) probesAppPassword() bool {
	return a != nil && a.Request.NoAuth && apppassword.HasForm(a.Runtime.appPassword.probe)
}

// submitsAppPassword reports whether this login carries a password with the form of an app password. It depends on the
// form alone, so the caches stay out of the way even where the feature is switched off.
func (a *AuthState) submitsAppPassword() bool {
	return a != nil && !a.Request.NoAuth && apppassword.HasForm(a.Request.Password)
}

// passwordKind names the kind of the submitted password for the log and the metric.
func (a *AuthState) passwordKind() string {
	if a.submitsAppPassword() {
		return passwordKindApp
	}

	return passwordKindMain
}

// appPasswordRefusal returns why this login must not use an app password, or an empty string.
func (a *AuthState) appPasswordRefusal() string {
	if a.IsMasterUser() || a.masterUserIdentity().active {
		return appPasswordRefusedMasterUser
	}

	if a.Request.Service == definitions.ServIDP || a.Runtime.IDPContext != nil {
		return appPasswordRefusedBrowser
	}

	switch a.Request.Protocol.Get() {
	case definitions.ProtoIDP, definitions.ProtoOIDC, definitions.ProtoSAML:
		return appPasswordRefusedBrowser
	default:
		return ""
	}
}

// refuseAppPassword remembers the reason for the final log line. A later backend may still decide otherwise.
func (a *AuthState) refuseAppPassword(reason string) {
	a.Runtime.appPassword.refusal = reason
}

// finishPasswordCheck counts one finished password check and describes an app password in the final log line. Requests
// without a password check are not counted.
func (a *AuthState) finishPasswordCheck(result definitions.AuthResult) {
	if a == nil || a.Request.NoAuth || a.Request.ListAccounts {
		return
	}

	a.logAppPassword()

	outcome := "tempfail"

	switch result {
	case definitions.AuthResultOK:
		outcome = "ok"
	case definitions.AuthResultFail, definitions.AuthResultEmptyUsername, definitions.AuthResultEmptyPassword:
		outcome = string(AuthDecisionFail)
	default:
	}

	stats.GetMetrics().GetPasswordChecksTotal().WithLabelValues(a.passwordKind(), outcome).Inc()
}

// logAppPassword adds kind, record and refusal reason to the final log line, never the password or its hash.
func (a *AuthState) logAppPassword() {
	if !a.submitsAppPassword() {
		return
	}

	logs := append(a.Runtime.AdditionalLogs, logKeyPasswordKind, passwordKindApp)

	if id := a.Runtime.appPassword.recordID; id != "" {
		logs = append(logs, logKeyAppPasswordID, id)
	}

	if reason := a.Runtime.appPassword.refusal; reason != "" {
		logs = append(logs, logKeyAppPasswordReason, reason)
	}

	a.Runtime.AdditionalLogs = logs
}

// withoutPasswordCache returns the plan without the Redis password cache and everything that would write to it.
func (p backendExecutionPlan) withoutPasswordCache() backendExecutionPlan {
	plan := backendExecutionPlan{positions: make(map[definitions.Backend]int, len(p.positions))}

	for backend, position := range p.positions {
		if backend != definitions.BackendCache {
			plan.positions[backend] = position
		}
	}

	for _, entry := range p.passDBs {
		if entry.backend != definitions.BackendCache {
			plan.passDBs = append(plan.passDBs, entry)
		}
	}

	return plan
}

// withAppPasswordProbe makes every backend find only accounts that may use the app password for the protocol of the
// request. A remote backend cannot answer that and finds nobody.
func (p backendExecutionPlan) withAppPasswordProbe() backendExecutionPlan {
	entries := make([]*PassDBMap, 0, len(p.passDBs))

	for _, entry := range p.passDBs {
		check := appPasswordCheck{backend: entry.backend, name: entry.name}
		entries = append(entries, &PassDBMap{backend: entry.backend, name: entry.name, fn: check.probe})
	}

	p.passDBs = entries

	return p
}

// withAppPasswordChecks replaces the password check of every local backend. A remote backend keeps its own, because
// the authority behind it runs this step itself.
func (p backendExecutionPlan) withAppPasswordChecks() backendExecutionPlan {
	entries := make([]*PassDBMap, 0, len(p.passDBs))

	for _, entry := range p.passDBs {
		if entry.backend == definitions.BackendRemote {
			entries = append(entries, entry)

			continue
		}

		check := appPasswordCheck{backend: entry.backend, name: entry.name}
		entries = append(entries, &PassDBMap{backend: entry.backend, name: entry.name, fn: check.passDB})
	}

	p.passDBs = entries

	return p
}

// appPasswordCheck verifies app passwords against the records of one backend instance.
type appPasswordCheck struct {
	name    string
	backend definitions.Backend
}

// passDB finds the account without a password and authenticates it only through a matching record.
func (c appPasswordCheck) passDB(auth *AuthState) (*PassDBResult, error) {
	password := auth.Request.Password

	result, records, err := c.lookup(auth)
	if err != nil || result == nil {
		return result, err
	}

	// Backends answer "authenticated" for every user they find when no password is checked. Taking that over would
	// open every account to anyone who can compute a well-formed app password.
	result.Authenticated = false

	if !result.UserFound {
		auth.refuseAppPassword(appPasswordRefusedUnknownUser)

		return result, nil
	}

	result.Authenticated = auth.matchAppPassword(password, records)

	return result, nil
}

// probe finds the account of a lookup only if the app password is good for it.
func (c appPasswordCheck) probe(auth *AuthState) (*PassDBResult, error) {
	if c.backend == definitions.BackendRemote || auth.Runtime.appPassword.probeSettled {
		return GetPassDBResultFromPool(), nil
	}

	result, records, err := c.lookup(auth)
	if err != nil || result == nil {
		return result, err
	}

	if result.UserFound && !auth.matchAppPassword(auth.Runtime.appPassword.probe, records) {
		PutPassDBResultToPool(result)

		auth.Runtime.appPassword.probeSettled = true

		return GetPassDBResultFromPool(), nil
	}

	return result, nil
}

// lookup asks the backend for the account and its records. The password is out of its reach for this time only; the
// original values are back before the result enters the pipeline.
func (c appPasswordCheck) lookup(auth *AuthState) (*PassDBResult, []string, error) {
	restore := auth.beginAppPasswordLookup()
	defer restore()

	manager := auth.GetBackendManager(c.backend, c.name)
	if manager == nil {
		return nil, nil, ErrAppPasswordsUnsupported
	}

	if combined, ok := manager.(appPasswordLookup); ok {
		return combined.lookupAppPasswords(auth)
	}

	result, err := manager.PassDB(auth)
	if err != nil || result == nil || !result.UserFound {
		return result, nil, err
	}

	store, ok := manager.(AppPasswordStore)
	if !ok {
		return result, nil, nil
	}

	records, err := store.ListAppPasswords(auth, AppPasswordSubject{
		Username:     auth.Request.Username,
		Account:      passDBResultAccount(result),
		UniqueUserID: getSingleStringAttribute(result.Attributes, result.UniqueUserIDField),
		Login:        true,
	})
	if errors.Is(err, ErrAppPasswordsUnsupported) {
		// The user exists, but no app password can: a wrong password, not an outage.
		return result, nil, nil
	}

	if err != nil {
		PutPassDBResultToPool(result)

		return nil, nil, err
	}

	return result, records, nil
}

// beginAppPasswordLookup hides the password and switches the request to an account lookup until restore is called.
func (a *AuthState) beginAppPasswordLookup() (restore func()) {
	password, noAuth := a.Request.Password, a.Request.NoAuth

	a.Request.Password = secret.Value{}
	a.Request.NoAuth = true
	a.Runtime.appPassword.lookup = true

	return func() {
		a.Request.Password = password
		a.Request.NoAuth = noAuth
		a.Runtime.appPassword.lookup = false
	}
}

// passDBResultAccount returns the account name of a found user.
func passDBResultAccount(result *PassDBResult) string {
	if result.Account != "" {
		return result.Account
	}

	return getSingleStringAttribute(result.Attributes, result.AccountField)
}

// matchAppPassword searches the record of the password and checks its expiry and areas.
func (a *AuthState) matchAppPassword(password secret.Value, serialized []string) bool {
	records := a.parseAppPasswordRecords(serialized)

	index := slices.IndexFunc(records, func(record apppassword.Record) bool { return record.Matches(password) })
	if index < 0 {
		a.refuseAppPassword(appPasswordRefusedNoMatch)

		return false
	}

	record := records[index]
	a.Runtime.appPassword.recordID = record.ID

	if record.IsExpired(time.Now()) {
		a.refuseAppPassword(appPasswordRefusedExpired)

		return false
	}

	if !a.Cfg().GetServer().GetAppPasswords().AllowsProtocol(record.Areas, a.Request.Protocol.Get()) {
		a.refuseAppPassword(appPasswordRefusedArea)

		return false
	}

	a.refuseAppPassword("")

	return true
}

// parseAppPasswordRecords drops records this release cannot use; they grant nothing.
func (a *AuthState) parseAppPasswordRecords(serialized []string) []apppassword.Record {
	records := make([]apppassword.Record, 0, len(serialized))

	for _, value := range serialized {
		record, err := apppassword.ParseRecord(value)
		if err != nil {
			level.Warn(a.Logger()).Log(
				definitions.LogKeyGUID, a.Runtime.GUID,
				definitions.LogKeyMsg, "Ignoring an unusable app password record",
				definitions.LogKeyError, err,
			)

			continue
		}

		records = append(records, record)
	}

	return records
}

// appPasswordPlan adapts the configured plan to a password with the form of an app password. It returns false when the
// login was refused and already has its result.
func (e *authnCandidateExecution) appPasswordPlan(plan backendExecutionPlan) (backendExecutionPlan, bool) {
	plan = plan.withoutPasswordCache()

	if !e.auth.Cfg().GetServer().GetAppPasswords().IsEnabled() {
		return plan, true
	}

	if reason := e.auth.appPasswordRefusal(); reason != "" {
		e.auth.refuseAppPassword(reason)
		e.installVerifiedBackendResult(plan, GetPassDBResultFromPool(), "")

		return plan, false
	}

	return plan.withAppPasswordChecks(), true
}
