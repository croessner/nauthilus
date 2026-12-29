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
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/policy"
	"github.com/croessner/nauthilus/v4/server/secret"
)

const (
	appPasswordTestLogin = "phone-owner"
	appPasswordTestMain  = "main-password"
)

var errAppPasswordTestOutage = errors.New("backend outage")

// appPasswordFakeBackend is a backend that, like a careless script, authenticates every user it finds.
type appPasswordFakeBackend struct {
	BackendManager
	listErr  error
	records  []string
	sawNoSec bool
}

// PassDB authenticates everyone and remembers whether the password was hidden from it.
func (b *appPasswordFakeBackend) PassDB(auth *AuthState) (*PassDBResult, error) {
	b.sawNoSec = auth.Request.NoAuth && auth.Request.Password.IsZero()

	result := GetPassDBResultFromPool()
	result.UserFound = true
	result.Authenticated = true
	result.Backend = definitions.BackendPlugin
	result.AccountField = "uid"
	result.Account = auth.Request.Username
	result.Attributes = bktype.AttributeMapping{"uid": {auth.Request.Username}}

	return result, nil
}

// appPasswordFakeStore adds record storage to the careless backend.
type appPasswordFakeStore struct{ *appPasswordFakeBackend }

// ListAppPasswords returns the prepared records or outage.
func (b appPasswordFakeStore) ListAppPasswords(*AuthState, AppPasswordSubject) ([]string, error) {
	return b.records, b.listErr
}

// AddAppPassword is not used by logins.
func (b appPasswordFakeStore) AddAppPassword(*AuthState, AppPasswordSubject, apppassword.Record) error {
	return nil
}

// DeleteAppPasswords is not used by logins.
func (b appPasswordFakeStore) DeleteAppPasswords(*AuthState, AppPasswordSubject, AppPasswordSelection) (int, error) {
	return 0, nil
}

// appPasswordWorld runs logins against the in-memory backend or a fake one, with all caches switched on.
type appPasswordWorld struct {
	*bruteForceEventWorld
	cache *PositiveBackendAuthenticationCache
	fake  BackendManager
	fakes map[string]BackendManager // by name, instead of fake
}

// backend returns the fake backend of a name.
func (w *appPasswordWorld) backend(name string, _ AuthDeps) BackendManager {
	if w.fakes != nil {
		return w.fakes[name]
	}

	return w.fake
}

// newAppPasswordWorld enables the feature with one mail area and a cache in front of the backend.
func newAppPasswordWorld(t *testing.T, backends ...string) *appPasswordWorld {
	t.Helper()

	world := &appPasswordWorld{
		bruteForceEventWorld: newBruteForceEventWorld(t),
		cache:                NewPositiveBackendAuthenticationCache(time.Now),
	}
	world.cfg.Server.AppPasswords = config.AppPasswordsSection{
		Enabled: true,
		Areas:   []config.AppPasswordArea{{Name: "mail", Protocols: []string{definitions.ProtoIMAP}}},
	}

	for _, name := range backends {
		backend := &config.Backend{}
		if err := backend.Set(name); err != nil {
			t.Fatal(err)
		}

		world.cfg.Server.Backends = append(world.cfg.Server.Backends, backend)
	}

	return world
}

// attempt prepares one login; change adjusts the request before the password check runs.
func (w *appPasswordWorld) attempt(t *testing.T, password secret.Value, change func(*AuthState)) *authnCandidateExecution {
	t.Helper()

	auth, ctx := w.request(t, appPasswordTestLogin, "", "", "198.51.100.7")
	auth.Request.Password = password
	auth.deps.BackendAuthenticationCache = w.cache
	auth.deps.PluginBackendFactory = w.backend

	if change != nil {
		change(auth)
	}

	execution := &authnCandidateExecution{auth: auth, ginCtx: ctx, operation: policy.OperationAuthenticate}
	if _, err := execution.prepareBuiltinBackendProvider(); err != nil {
		t.Fatal(err)
	}

	if auth.Request.NoAuth || auth.Request.Password.Len() != password.Len() {
		t.Fatal("the password check did not restore the request")
	}

	return execution
}

// login returns only the verdict of one login.
func (w *appPasswordWorld) login(t *testing.T, password secret.Value) definitions.AuthResult {
	t.Helper()

	return w.attempt(t, password, nil).authResult
}

// newTestAppPassword creates a password and its serialized record.
func newTestAppPassword(t *testing.T, draft apppassword.Draft) (secret.Value, apppassword.Record, string) {
	t.Helper()

	password, err := apppassword.Generate()
	if err != nil {
		t.Fatal(err)
	}

	draft.Name = "Phone"
	draft.Created = time.Now()

	if draft.Areas == nil {
		draft.Areas = []string{"mail"}
	}

	record, err := apppassword.NewRecord(password, draft)
	if err != nil {
		t.Fatal(err)
	}

	serialized, err := record.Encode()
	if err != nil {
		t.Fatal(err)
	}

	return password, record, serialized
}

// requireResult compares one verdict.
func requireResult(t *testing.T, step string, got definitions.AuthResult, want definitions.AuthResult) {
	t.Helper()

	if got != want {
		t.Fatalf("%s: result = %v, want %v", step, got, want)
	}
}

// TestAppPasswordsWorkNextToTheMainPassword uses two devices and the main password in turn and then revokes one device.
func TestAppPasswordsWorkNextToTheMainPassword(t *testing.T) {
	world := newAppPasswordWorld(t, "cache", "test(app-password-parallel)")
	manager := NewTestBackendManager("app-password-parallel", AuthDeps{Cfg: world.cfg}).(AppPasswordStore)
	subject := AppPasswordSubject{Username: appPasswordTestLogin}
	mainPassword := secret.New(appPasswordTestMain)

	phone, phoneRecord, _ := newTestAppPassword(t, apppassword.Draft{})
	tablet, tabletRecord, _ := newTestAppPassword(t, apppassword.Draft{})

	requireResult(t, "main password", world.login(t, mainPassword), definitions.AuthResultOK)

	for _, record := range []apppassword.Record{phoneRecord, tabletRecord, phoneRecord} {
		if err := manager.AddAppPassword(nil, subject, record); err != nil {
			t.Fatal(err)
		}
	}

	for range 2 {
		requireResult(t, "phone", world.login(t, phone), definitions.AuthResultOK)
		requireResult(t, "tablet", world.login(t, tablet), definitions.AuthResultOK)
		requireResult(t, "main password", world.login(t, mainPassword), definitions.AuthResultOK)
	}

	if plan := world.attempt(t, phone, nil).backendPlan; plan.hasPositivePasswordCache || len(plan.passDBs) != 1 {
		t.Fatalf("the plan for an app password has %d entries, password cache %v", len(plan.passDBs), plan.hasPositivePasswordCache)
	}

	if deleted, err := manager.DeleteAppPasswords(nil, subject, AppPasswordSelection{ID: phoneRecord.ID}); err != nil || deleted != 1 {
		t.Fatalf("deleted = %d, error = %v", deleted, err)
	}

	requireResult(t, "revoked phone", world.login(t, phone), definitions.AuthResultFail)
	requireResult(t, "tablet", world.login(t, tablet), definitions.AuthResultOK)
	requireResult(t, "main password", world.login(t, mainPassword), definitions.AuthResultOK)
}

// TestUnknownAppPasswordNeverAuthenticates covers backends that authenticate every lookup without a password.
func TestUnknownAppPasswordNeverAuthenticates(t *testing.T) {
	unknown, _, _ := newTestAppPassword(t, apppassword.Draft{})
	_, _, other := newTestAppPassword(t, apppassword.Draft{})

	t.Run("test backend", func(t *testing.T) {
		world := newAppPasswordWorld(t, "cache", "test(app-password-unknown)")
		requireResult(t, "unknown password", world.login(t, unknown), definitions.AuthResultFail)
		requireResult(t, "main password", world.login(t, secret.New(appPasswordTestMain)), definitions.AuthResultOK)
	})

	for name, build := range map[string]func(*appPasswordFakeBackend) BackendManager{
		"backend without storage": func(fake *appPasswordFakeBackend) BackendManager { return fake },
		"script without the functions": func(fake *appPasswordFakeBackend) BackendManager {
			fake.listErr = ErrAppPasswordsUnsupported

			return appPasswordFakeStore{fake}
		},
		"backend with storage": func(fake *appPasswordFakeBackend) BackendManager {
			fake.records = []string{other, "not a record"}

			return appPasswordFakeStore{fake}
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &appPasswordFakeBackend{}
			world := newAppPasswordWorld(t, "plugin(host.fake)")
			world.fake = build(fake)

			requireResult(t, "unknown password", world.login(t, unknown), definitions.AuthResultFail)

			if !fake.sawNoSec {
				t.Fatal("the backend saw the app password")
			}
		})
	}
}

// TestAppPasswordChecks covers area, expiry and outage of a stored password.
func TestAppPasswordChecks(t *testing.T) {
	valid, _, validRecord := newTestAppPassword(t, apppassword.Draft{})
	expired, _, expiredRecord := newTestAppPassword(t, apppassword.Draft{Expires: time.Now().Add(-time.Minute)})
	foreign, _, foreignRecord := newTestAppPassword(t, apppassword.Draft{Areas: []string{"calendar"}})

	setProtocol := func(protocol string) func(*AuthState) {
		return func(auth *AuthState) { auth.Request.Protocol = config.NewProtocol(protocol) }
	}

	for name, test := range map[string]struct {
		change   func(*AuthState)
		listErr  error
		reason   string
		password secret.Value
		want     definitions.AuthResult
	}{
		"valid":                 {password: valid, want: definitions.AuthResultOK},
		"expired":               {password: expired, want: definitions.AuthResultFail, reason: appPasswordRefusedExpired},
		"unknown area":          {password: foreign, want: definitions.AuthResultFail, reason: appPasswordRefusedArea},
		"protocol outside area": {password: valid, change: setProtocol("smtp"), want: definitions.AuthResultFail, reason: appPasswordRefusedArea},
		"outage":                {password: valid, listErr: errAppPasswordTestOutage, want: definitions.AuthResultTempFail},
		"browser protocol":      {password: valid, change: setProtocol(definitions.ProtoOIDC), want: definitions.AuthResultFail, reason: appPasswordRefusedBrowser},
		"browser service": {password: valid, want: definitions.AuthResultFail, reason: appPasswordRefusedBrowser,
			change: func(auth *AuthState) { auth.Request.Service = definitions.ServIDP }},
	} {
		t.Run(name, func(t *testing.T) {
			world := newAppPasswordWorld(t, "plugin(host.fake)")
			world.fake = appPasswordFakeStore{&appPasswordFakeBackend{
				records: []string{validRecord, expiredRecord, foreignRecord}, listErr: test.listErr,
			}}

			execution := world.attempt(t, test.password, test.change)
			requireResult(t, name, execution.authResult, test.want)

			logs := execution.auth.Runtime.AdditionalLogs
			if !slices.Contains(logs, any(passwordKindApp)) {
				t.Fatalf("log fields = %v, want the password kind", logs)
			}

			if test.reason != "" && !slices.Contains(logs, any(test.reason)) {
				t.Fatalf("log fields = %v, want reason %q", logs, test.reason)
			}

			if test.want == definitions.AuthResultOK && slices.Contains(logs, any(logKeyAppPasswordReason)) {
				t.Fatalf("a successful login logs a refusal: %v", logs)
			}
		})
	}
}

// TestAppPasswordRefusesMasterUser keeps a stored password from opening another account.
func TestAppPasswordRefusesMasterUser(t *testing.T) {
	password, _, record := newTestAppPassword(t, apppassword.Draft{})
	world := newAppPasswordWorld(t, "plugin(host.fake)")
	world.fake = appPasswordFakeStore{&appPasswordFakeBackend{records: []string{record}}}
	world.cfg.Server.MasterUser = config.MasterUser{Enabled: true, UserFormat: config.DefaultMasterUserFormat}

	execution := world.attempt(t, password, func(auth *AuthState) { auth.Request.Username = "victim*" + appPasswordTestLogin })
	requireResult(t, "master user", execution.authResult, definitions.AuthResultFail)
}

// TestMainPasswordUsesTheLocalCache shows that the caches of the test world work, so that their absence means something.
func TestMainPasswordUsesTheLocalCache(t *testing.T) {
	world := newAppPasswordWorld(t, "test(app-password-control)")
	password := secret.New(appPasswordTestMain)

	requireResult(t, "first login", world.login(t, password), definitions.AuthResultOK)

	if execution := world.attempt(t, password, nil); !execution.backendCached {
		t.Fatal("the process-local cache did not answer")
	}
}

// TestAppPasswordFormSkipsCachesWithFeatureOff keeps a forwarded app password out of the caches of an old-style edge.
func TestAppPasswordFormSkipsCachesWithFeatureOff(t *testing.T) {
	world := newAppPasswordWorld(t, "cache", "test(app-password-off)")
	world.cfg.Server.AppPasswords = config.AppPasswordsSection{}

	password, _, _ := newTestAppPassword(t, apppassword.Draft{})

	execution := world.attempt(t, password, nil)
	requireResult(t, "treated as a main password", execution.authResult, definitions.AuthResultOK)

	if slices.ContainsFunc(execution.backendPlan.passDBs, func(entry *PassDBMap) bool { return entry.backend == definitions.BackendCache }) ||
		execution.backendPlan.hasPositivePasswordCache {
		t.Fatal("the password cache takes part")
	}

	if execution = world.attempt(t, password, nil); execution.backendCached {
		t.Fatal("the process-local cache answered")
	}
}

// appPasswordDirectory answers LDAP searches of a tree in which a catch-all filter matches two entries.
type appPasswordDirectory struct {
	field  string
	record string
	bases  []string
	locked bool
}

// Push answers the user search with merged entries and a base search with one entry.
func (d *appPasswordDirectory) Push(request *bktype.LDAPRequest, _ int) {
	d.bases = append(d.bases, request.BaseDN)

	owner, stranger := "uid=owner,dc=example,dc=test", "uid=stranger,dc=example,dc=test"

	switch {
	case request.BaseDN == "dc=example,dc=test":
		request.LDAPReplyChan <- &bktype.LDAPReply{Result: bktype.AttributeMapping{
			definitions.DistinguishedName: {owner, stranger}, "uid": {"stranger", "owner"},
		}}
	case request.BaseDN == owner && request.Scope.String() == "base" && request.Filter == "(enabled=TRUE)" && !d.locked:
		request.LDAPReplyChan <- &bktype.LDAPReply{Result: bktype.AttributeMapping{
			definitions.DistinguishedName: {owner}, "uid": {"owner"}, d.field: {d.record},
		}}
	default:
		request.LDAPReplyChan <- &bktype.LDAPReply{Result: bktype.AttributeMapping{}}
	}
}

// appPasswordNoBind fails the test when an app password reaches an LDAP bind.
type appPasswordNoBind struct{ t *testing.T }

// Push reports the unexpected bind.
func (q appPasswordNoBind) Push(request *bktype.LDAPAuthRequest, _ int) {
	q.t.Error("an app password reached an LDAP bind")

	request.LDAPReplyChan <- &bktype.LDAPReply{Err: errAppPasswordTestOutage}
}

// TestAppPasswordLDAPLogin reads records and identity from exactly one entry and honors the lock filter.
func TestAppPasswordLDAPLogin(t *testing.T) {
	const field = "nauthilusAppPassword"

	password, _, record := newTestAppPassword(t, apppassword.Draft{})
	unknown, _, _ := newTestAppPassword(t, apppassword.Draft{})

	for name, test := range map[string]struct {
		password secret.Value
		locked   bool
		unmapped bool
		want     definitions.AuthResult
	}{
		"valid":              {password: password, want: definitions.AuthResultOK},
		"unknown password":   {password: unknown, want: definitions.AuthResultFail},
		"locked account":     {password: password, locked: true, want: definitions.AuthResultFail},
		"search not enabled": {password: password, unmapped: true, want: definitions.AuthResultFail},
	} {
		t.Run(name, func(t *testing.T) {
			world := newAppPasswordWorld(t, "ldap")
			search := config.LDAPSearchProtocol{
				Protocols: []string{definitions.ProtoIMAP}, CacheName: "mail", BaseDN: "dc=example,dc=test", Scope: "sub",
				LDAPFilter:           config.LDAPFilter{User: "(uid=%s)", AppPassword: "(enabled=TRUE)"},
				LDAPAttributeMapping: config.LDAPAttributeMapping{AccountField: "uid", AppPasswordField: field},
				Attributes:           []string{"uid"},
			}

			if test.unmapped {
				search.AppPasswordField = ""
			}

			world.cfg.LDAP = &config.LDAPSection{Config: &config.LDAPConf{}, Search: []config.LDAPSearchProtocol{search}}
			directory := &appPasswordDirectory{field: field, record: record, locked: test.locked}

			execution := world.attempt(t, test.password, func(auth *AuthState) {
				auth.deps.LDAPQueue = directory
				auth.deps.LDAPAuthQueue = appPasswordNoBind{t}
			})
			requireResult(t, name, execution.authResult, test.want)

			if strings.Contains(execution.backendResult.String(), field) {
				t.Fatal("records reached the backend result")
			}

			if _, found := execution.auth.GetAttribute(field); found {
				t.Fatal("records reached the user attributes")
			}

			if test.want == definitions.AuthResultOK && execution.backendAccount != "owner" {
				t.Fatalf("account = %q, want the entry that was read by name", execution.backendAccount)
			}
		})
	}
}
