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
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/backend/priorityqueue"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	servererrors "github.com/croessner/nauthilus/v4/server/errors"
	"github.com/croessner/nauthilus/v4/server/lualib"
	"github.com/croessner/nauthilus/v4/server/secret"

	"github.com/go-ldap/ldap/v3"
)

const (
	appPasswordTestField       = "nauthilusAppPassword"
	appPasswordTestObjectClass = "nauthilusAppPasswordAccount"
	appPasswordTestBase        = "dc=example,dc=test"
	appPasswordTestOwnerDN     = "uid=owner,dc=example,dc=test"
	appPasswordTestStrangerDN  = "uid=stranger,dc=example,dc=test"
)

// appPasswordTree is a small directory whose user filter matches all of its entries.
type appPasswordTree struct {
	entries  map[string]map[string][]string
	raced    func()
	modifies int
}

// Push answers a search below the base with merged values, a base search with one entry, and applies changes by name.
func (d *appPasswordTree) Push(request *bktype.LDAPRequest, _ int) {
	if request.Command == definitions.LDAPModify {
		request.LDAPReplyChan <- &bktype.LDAPReply{Err: d.modify(request)}

		return
	}

	result := bktype.AttributeMapping{}

	for name, entry := range d.entries {
		if request.BaseDN != appPasswordTestBase && request.BaseDN != name {
			continue
		}

		result[definitions.DistinguishedName] = append(result[definitions.DistinguishedName], name)

		for _, attribute := range request.SearchAttributes {
			for _, value := range entry[attribute] {
				result[attribute] = append(result[attribute], value)
			}
		}
	}

	request.LDAPReplyChan <- &bktype.LDAPReply{Result: result}
}

// modify behaves like a directory: adding an existing value or deleting a missing one fails.
func (d *appPasswordTree) modify(request *bktype.LDAPRequest) error {
	d.modifies++

	if d.raced != nil {
		d.raced()
		d.raced = nil
	}

	entry := d.entries[request.ModifyDN]

	for attribute, values := range request.ModifyAttributes {
		for _, value := range values {
			exists := slices.Contains(entry[attribute], value)

			switch {
			case request.SubCommand == definitions.LDAPModifyAdd && exists:
				return ldap.NewError(ldap.LDAPResultAttributeOrValueExists, errors.New("exists"))
			case request.SubCommand == definitions.LDAPModifyAdd:
				entry[attribute] = append(entry[attribute], value)
			case !exists:
				return ldap.NewError(ldap.LDAPResultNoSuchAttribute, errors.New("missing"))
			default:
				entry[attribute] = slices.DeleteFunc(entry[attribute], func(stored string) bool { return stored == value })
			}
		}
	}

	return nil
}

// newAppPasswordLDAPStore configures the identity provider search and two entries that one filter matches.
func newAppPasswordLDAPStore(t *testing.T) (*ldapManagerImpl, *AuthState, *appPasswordTree) {
	t.Helper()

	world := newAppPasswordWorld(t)
	world.cfg.LDAP = &config.LDAPSection{Config: &config.LDAPConf{}, Search: []config.LDAPSearchProtocol{{
		Protocols: []string{definitions.ProtoIDP}, CacheName: "idp", BaseDN: appPasswordTestBase, Scope: "sub",
		LDAPFilter: config.LDAPFilter{User: "(uid=%s)"},
		LDAPAttributeMapping: config.LDAPAttributeMapping{
			AccountField: "uid", UniqueUserIDField: "uid",
			AppPasswordField: appPasswordTestField, AppPasswordObjectClass: appPasswordTestObjectClass,
		},
		Attributes: []string{"uid"},
	}}}

	tree := &appPasswordTree{entries: map[string]map[string][]string{
		appPasswordTestOwnerDN:    {"uid": {"owner"}, "objectClass": {"account"}},
		appPasswordTestStrangerDN: {"uid": {"stranger"}, "objectClass": {"account"}},
	}}
	auth, _ := world.request(t, "owner@example.test", "", "", "198.51.100.7")
	auth.deps.LDAPQueue = tree

	return NewLDAPManager(definitions.DefaultBackendName, auth.deps).(*ldapManagerImpl), auth, tree
}

// requireDeleted deletes the selection and compares the number of removed records.
func requireDeleted(t *testing.T, store AppPasswordStore, auth *AuthState, subject AppPasswordSubject, selection AppPasswordSelection, want int) {
	t.Helper()

	if deleted, err := store.DeleteAppPasswords(auth, subject, selection); err != nil || deleted != want {
		t.Fatalf("delete %+v = %d, %v; want %d", selection, deleted, err, want)
	}
}

// requireAdded stores the records one after the other.
func requireAdded(t *testing.T, store AppPasswordStore, auth *AuthState, subject AppPasswordSubject, records ...apppassword.Record) {
	t.Helper()

	for _, record := range records {
		if err := store.AddAppPassword(auth, subject, record); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLDAPAppPasswordStore changes only the entry of the account, although the filter matches another one, too.
func TestLDAPAppPasswordStore(t *testing.T) {
	store, auth, tree := newAppPasswordLDAPStore(t)
	owner := AppPasswordSubject{Username: "owner@example.test", UniqueUserID: "owner"}
	_, phone, phoneSerialized := newTestAppPassword(t, apppassword.Draft{})
	_, tablet, _ := newTestAppPassword(t, apppassword.Draft{})

	requireAdded(t, store, auth, owner, phone, tablet, phone)

	if tree.modifies != 2 {
		t.Fatalf("changes = %d, want none for the repeated record", tree.modifies)
	}

	entry := tree.entries[appPasswordTestOwnerDN]
	if !slices.Equal(entry["objectClass"], []string{"account", appPasswordTestObjectClass}) || len(entry[appPasswordTestField]) != 2 {
		t.Fatalf("entry = %v", entry)
	}

	if stranger := tree.entries[appPasswordTestStrangerDN]; len(stranger[appPasswordTestField]) != 0 || len(stranger["objectClass"]) != 1 {
		t.Fatalf("the other entry changed: %v", stranger)
	}

	records, err := store.ListAppPasswords(auth, owner)
	if err != nil || len(records) != 2 || records[0] != phoneSerialized {
		t.Fatalf("list = %v, %v", records, err)
	}

	requireDeleted(t, store, auth, owner, AppPasswordSelection{ID: phone.ID}, 1)
	requireDeleted(t, store, auth, owner, AppPasswordSelection{ID: phone.ID}, 0)
	requireDeleted(t, store, auth, owner, AppPasswordSelection{All: true}, 1)
}

// TestLDAPAppPasswordStoreRefusesUnclearAccounts covers names that do not lead to exactly one entry.
func TestLDAPAppPasswordStoreRefusesUnclearAccounts(t *testing.T) {
	store, auth, tree := newAppPasswordLDAPStore(t)
	_, record, _ := newTestAppPassword(t, apppassword.Draft{})

	for id, want := range map[string]error{"": ErrAppPasswordAccountAmbiguous, "nobody": ErrAppPasswordAccountUnknown} {
		if err := store.AddAppPassword(auth, AppPasswordSubject{Username: "x", UniqueUserID: id}, record); !errors.Is(err, want) {
			t.Fatalf("unique ID %q: error = %v, want %v", id, err, want)
		}
	}

	clear(tree.entries)

	if _, err := store.ListAppPasswords(auth, AppPasswordSubject{Username: "x"}); !errors.Is(err, ErrAppPasswordAccountUnknown) {
		t.Fatalf("no entry: error = %v", err)
	}

	store.deps.Cfg.GetLDAP().Search[0].AppPasswordField = ""

	if _, err := store.ListAppPasswords(auth, AppPasswordSubject{Username: "x"}); !errors.Is(err, ErrAppPasswordsUnsupported) {
		t.Fatalf("no mapping: error = %v", err)
	}
}

// TestLDAPAppPasswordDeleteRepeatsAfterConcurrentChange deletes the rest when somebody else removes one record.
func TestLDAPAppPasswordDeleteRepeatsAfterConcurrentChange(t *testing.T) {
	store, auth, tree := newAppPasswordLDAPStore(t)
	_, _, first := newTestAppPassword(t, apppassword.Draft{})
	_, _, second := newTestAppPassword(t, apppassword.Draft{})
	entry := tree.entries[appPasswordTestOwnerDN]
	entry[appPasswordTestField] = []string{first, second}
	tree.raced = func() { entry[appPasswordTestField] = []string{second} }

	deleted, err := store.DeleteAppPasswords(auth, AppPasswordSubject{Username: "x", UniqueUserID: "owner"}, AppPasswordSelection{All: true})
	if err != nil || deleted != 1 || len(entry[appPasswordTestField]) != 0 {
		t.Fatalf("delete = %d, %v; left %v", deleted, err, entry[appPasswordTestField])
	}
}

// TestLDAPAppPasswordAddRepeatsAfterConcurrentChange covers the same record and another first record at the same time.
func TestLDAPAppPasswordAddRepeatsAfterConcurrentChange(t *testing.T) {
	_, record, serialized := newTestAppPassword(t, apppassword.Draft{})
	_, _, other := newTestAppPassword(t, apppassword.Draft{})

	for name, stored := range map[string]string{"same record": serialized, "other record": other} {
		store, auth, tree := newAppPasswordLDAPStore(t)
		entry := tree.entries[appPasswordTestOwnerDN]
		tree.raced = func() {
			entry[appPasswordTestField] = []string{stored}
			entry["objectClass"] = append(entry["objectClass"], appPasswordTestObjectClass)
		}

		if err := store.AddAppPassword(auth, AppPasswordSubject{Username: "x", UniqueUserID: "owner"}, record); err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if !slices.Contains(entry[appPasswordTestField], stored) || !slices.Contains(entry[appPasswordTestField], serialized) {
			t.Fatalf("%s: stored %v", name, entry[appPasswordTestField])
		}
	}
}

// answerLuaAppPasswordCommands plays the Lua worker for the given number of commands.
func answerLuaAppPasswordCommands(count int, answer func(*bktype.LuaRequest) *lualib.LuaBackendResult) <-chan []definitions.LuaCommand {
	done := make(chan []definitions.LuaCommand, 1)

	go func() {
		commands := make([]definitions.LuaCommand, 0, count)

		for range count {
			request := priorityqueue.LuaQueue.Pop("app-password")
			commands = append(commands, request.Command)

			request.LuaReplyChan <- answer(request)
		}

		done <- commands
	}()

	return done
}

// TestLuaAppPasswordStore checks commands and request fields of the Lua backend.
func TestLuaAppPasswordStore(t *testing.T) {
	world := newAppPasswordWorld(t)
	auth, _ := world.request(t, "owner", "", "", "198.51.100.7")
	_, record, serialized := newTestAppPassword(t, apppassword.Draft{})
	store := NewLuaManager("app-password", auth.deps).(*luaManagerImpl)
	subject := AppPasswordSubject{Username: "owner", Account: "owner-account", UniqueUserID: "unique-1", Login: true}

	priorityqueue.LuaQueue.AddBackendName("app-password")

	done := answerLuaAppPasswordCommands(4, func(request *bktype.LuaRequest) *lualib.LuaBackendResult {
		common := request.CommonRequest

		got := AppPasswordSubject{
			Username: common.Username, Account: common.Account, UniqueUserID: common.UniqueUserID, Login: common.AppPasswordLogin,
		}
		if got != subject || (request.Command != definitions.LuaCommandGetAppPasswords && common.AppPassword != serialized) {
			t.Errorf("request = %+v", common)
		}

		return &lualib.LuaBackendResult{AppPasswords: []string{serialized}}
	})

	if records, err := store.ListAppPasswords(auth, subject); err != nil || !slices.Equal(records, []string{serialized}) {
		t.Fatalf("list = %v, %v", records, err)
	}

	requireAdded(t, store, auth, subject, record)
	requireDeleted(t, store, auth, subject, AppPasswordSelection{ID: record.ID}, 1)

	want := []definitions.LuaCommand{
		definitions.LuaCommandGetAppPasswords, definitions.LuaCommandAddAppPassword,
		definitions.LuaCommandGetAppPasswords, definitions.LuaCommandDeleteAppPassword,
	}
	if commands := <-done; !slices.Equal(commands, want) {
		t.Fatalf("commands = %v, want %v", commands, want)
	}

	answerLuaAppPasswordCommands(1, func(*bktype.LuaRequest) *lualib.LuaBackendResult {
		return &lualib.LuaBackendResult{Err: servererrors.ErrBackendLuaFunctionMissing.WithDetail("name")}
	})

	if _, err := store.ListAppPasswords(auth, subject); !errors.Is(err, ErrAppPasswordsUnsupported) {
		t.Fatalf("missing function: error = %v", err)
	}
}

// newTestAppPasswordManager manages two passwords of at most one hour in the named in-memory backend.
func newTestAppPasswordManager(t *testing.T, name string) (*AppPasswordManager, *appPasswordWorld) {
	t.Helper()

	world := newAppPasswordWorld(t, "test("+name+")")
	world.cfg.Server.AppPasswords.MaxPerAccount = 2
	world.cfg.Server.AppPasswords.MaxLifetime = time.Hour

	auth, _ := world.request(t, appPasswordTestLogin, "", "", "198.51.100.7")

	manager, err := NewAppPasswordManager(
		auth, NewTestBackendManager(name, auth.deps), AppPasswordSubject{Username: appPasswordTestLogin, Login: true}, AppPasswordActorUser,
	)
	if err != nil {
		t.Fatal(err)
	}

	return manager, world
}

// TestAppPasswordManagerRefusesInvalidRequests checks name, areas and expiry.
func TestAppPasswordManagerRefusesInvalidRequests(t *testing.T) {
	manager, _ := newTestAppPasswordManager(t, "app-password-refusals")

	for name, test := range map[string]struct {
		want    error
		request AppPasswordRequest
	}{
		"no area":       {request: AppPasswordRequest{Name: "Phone"}, want: ErrAppPasswordArea},
		"unknown area":  {request: AppPasswordRequest{Name: "Phone", Areas: []string{"files"}}, want: ErrAppPasswordArea},
		"repeated area": {request: AppPasswordRequest{Name: "Phone", Areas: []string{"mail", "mail"}}, want: ErrAppPasswordArea},
		"no name":       {request: AppPasswordRequest{Name: " ", Areas: []string{"mail"}}, want: apppassword.ErrInvalidName},
		"past":          {request: AppPasswordRequest{Name: "Phone", Areas: []string{"mail"}, Expires: time.Now().Add(-time.Second)}, want: ErrAppPasswordExpiry},
		"too long":      {request: AppPasswordRequest{Name: "Phone", Areas: []string{"mail"}, Expires: time.Now().Add(2 * time.Hour)}, want: ErrAppPasswordExpiry},
	} {
		if _, err := manager.Create(test.request); !errors.Is(err, test.want) {
			t.Fatalf("%s: error = %v, want %v", name, err, test.want)
		}
	}
}

// TestAppPasswordLimitIgnoresUnusableRecords lets an owner create a password although unreadable records are stored.
func TestAppPasswordLimitIgnoresUnusableRecords(t *testing.T) {
	store, auth, tree := newAppPasswordLDAPStore(t)
	auth.Cfg().GetServer().AppPasswords.MaxPerAccount = 1
	tree.entries[appPasswordTestOwnerDN][appPasswordTestField] = []string{"broken", `{"v":2}`}

	manager, err := NewAppPasswordManager(auth, store, AppPasswordSubject{Username: "x", UniqueUserID: "owner"}, AppPasswordActorUser)
	if err != nil {
		t.Fatal(err)
	}

	if _, err = manager.Create(AppPasswordRequest{Name: "Phone", Areas: []string{"mail"}}); err != nil {
		t.Fatalf("create next to unusable records: %v", err)
	}

	if _, err = manager.Create(AppPasswordRequest{Name: "Tablet", Areas: []string{"mail"}}); !errors.Is(err, ErrAppPasswordLimit) {
		t.Fatalf("second password: error = %v, want the limit", err)
	}
}

// TestAppPasswordManager creates, lists and deletes within the configured limits.
func TestAppPasswordManager(t *testing.T) {
	manager, world := newTestAppPasswordManager(t, "app-password-manager")

	requireResult(t, "main password", world.login(t, secret.New(appPasswordTestMain)), definitions.AuthResultOK)

	created, err := manager.Create(AppPasswordRequest{Name: " Phone ", Areas: []string{"mail"}})
	if err != nil || created.Record.Name != "Phone" || created.Record.Expires != created.Record.Created+3600 {
		t.Fatalf("create = %+v, %v; want the maximum lifetime", created.Record, err)
	}

	requireResult(t, "new password", world.login(t, created.Password), definitions.AuthResultOK)

	if _, err = manager.Create(AppPasswordRequest{Name: "Tablet", Areas: []string{"mail"}}); err != nil {
		t.Fatal(err)
	}

	if _, err = manager.Create(AppPasswordRequest{Name: "Laptop", Areas: []string{"mail"}}); !errors.Is(err, ErrAppPasswordLimit) {
		t.Fatalf("third password: error = %v", err)
	}

	if records, listErr := manager.List(); listErr != nil || len(records) != 2 {
		t.Fatalf("list = %v, %v", records, listErr)
	}

	if deleted, deleteErr := manager.Delete(AppPasswordSelection{}); deleteErr != nil || deleted != 0 {
		t.Fatalf("an empty selection deleted %d, %v", deleted, deleteErr)
	}

	if deleted, deleteErr := manager.Delete(AppPasswordSelection{All: true}); deleteErr != nil || deleted != 2 {
		t.Fatalf("delete all = %d, %v", deleted, deleteErr)
	}

	requireResult(t, "deleted password", world.login(t, created.Password), definitions.AuthResultFail)
}

// TestNewAppPasswordManagerNeedsFeatureAndStore refuses management where it cannot work.
func TestNewAppPasswordManagerNeedsFeatureAndStore(t *testing.T) {
	world := newAppPasswordWorld(t)
	auth, _ := world.request(t, "owner", "", "", "198.51.100.7")

	if _, err := NewAppPasswordManager(auth, &appPasswordFakeBackend{}, AppPasswordSubject{}, AppPasswordActorUser); !errors.Is(err, ErrAppPasswordsUnsupported) {
		t.Fatalf("backend without storage: %v", err)
	}

	world.cfg.Server.AppPasswords.Enabled = false

	if _, err := NewAppPasswordManager(auth, appPasswordFakeStore{&appPasswordFakeBackend{}}, AppPasswordSubject{}, AppPasswordActorUser); !errors.Is(err, ErrAppPasswordsDisabled) {
		t.Fatalf("feature off: %v", err)
	}
}
