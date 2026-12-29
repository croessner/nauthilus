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
	"context"
	"slices"
	"strings"

	"github.com/croessner/nauthilus/v4/server/apppassword"
	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"
	"github.com/croessner/nauthilus/v4/server/util"
)

const (
	ldapAnyEntryFilter = "(objectClass=*)"

	// ldapAppPasswordMaxCandidates bounds the entries that are compared with the unique user ID.
	ldapAppPasswordMaxCandidates = 10

	// ldapAppPasswordAttempts bounds the repetitions when somebody else changes the entry at the same time.
	ldapAppPasswordAttempts = 3
)

var _ AppPasswordStore = (*ldapManagerImpl)(nil)

// ldapAppPasswordEntry is the one directory entry of an account, as read for management.
type ldapAppPasswordEntry struct {
	protocol          *config.LDAPSearchProtocol
	distinguishedName string
	records           []string
	hasObjectClass    bool
}

// ldapAppPasswordAccess reads and changes the entry of one account for management.
type ldapAppPasswordAccess struct {
	manager *ldapManagerImpl
	auth    *AuthState
	search  ldapSearchConfig
	subject AppPasswordSubject
}

// newLDAPAppPasswordAccess uses the search of the identity provider, independent of the protocol of the request.
func (lm *ldapManagerImpl) newLDAPAppPasswordAccess(auth *AuthState, subject AppPasswordSubject) (*ldapAppPasswordAccess, error) {
	search, err := lm.loadSearchConfig(nil, definitions.ProtoIDP, ldapSearchConfigOptions{
		filterGetter:          (*config.LDAPSearchProtocol).GetUserFilter,
		requireProtocol:       true,
		missingProtocolDetail: "Missing LDAP search protocol for app passwords; protocol=%s",
	})
	if err != nil {
		return nil, err
	}

	if search.protocol.GetAppPasswordField() == "" {
		return nil, ErrAppPasswordsUnsupported
	}

	return &ldapAppPasswordAccess{manager: lm, auth: auth, search: search, subject: subject}, nil
}

// ListAppPasswords returns the records of exactly one entry.
func (lm *ldapManagerImpl) ListAppPasswords(auth *AuthState, subject AppPasswordSubject) ([]string, error) {
	access, err := lm.newLDAPAppPasswordAccess(auth, subject)
	if err != nil {
		return nil, err
	}

	entry, err := access.resolve()
	if err != nil {
		return nil, err
	}

	return entry.records, nil
}

// AddAppPassword adds one value and, if needed, the object class in the same change.
func (lm *ldapManagerImpl) AddAppPassword(auth *AuthState, subject AppPasswordSubject, record apppassword.Record) error {
	serialized, err := record.Encode()
	if err != nil {
		return err
	}

	access, err := lm.newLDAPAppPasswordAccess(auth, subject)
	if err != nil {
		return err
	}

	for attempt := 1; ; attempt++ {
		err = access.addRecord(serialized)
		if !isAttributeOrValueExistsError(err) || attempt == ldapAppPasswordAttempts {
			return err
		}
	}
}

// addRecord reads the entry and adds what is missing in one change.
func (a *ldapAppPasswordAccess) addRecord(serialized string) error {
	entry, err := a.resolve()
	if err != nil || slices.Contains(entry.records, serialized) {
		return err
	}

	attributes := bktype.LDAPModifyAttributes{entry.protocol.GetAppPasswordField(): {serialized}}
	if !entry.hasObjectClass {
		attributes[ldapAttributeObjectClass] = []string{entry.protocol.GetAppPasswordObjectClass()}
	}

	return a.modify(entry, definitions.LDAPModifyAdd, attributes)
}

// DeleteAppPasswords removes the exact stored values, so changes to other records do not conflict.
func (lm *ldapManagerImpl) DeleteAppPasswords(auth *AuthState, subject AppPasswordSubject, selection AppPasswordSelection) (int, error) {
	access, err := lm.newLDAPAppPasswordAccess(auth, subject)
	if err != nil {
		return 0, err
	}

	for attempt := 1; ; attempt++ {
		deleted, err := access.deleteSelected(selection)
		if !isNoSuchAttributeError(err) || attempt == ldapAppPasswordAttempts {
			return deleted, err
		}
	}
}

// deleteSelected reads the entry and removes the selected values in one change.
func (a *ldapAppPasswordAccess) deleteSelected(selection AppPasswordSelection) (int, error) {
	entry, err := a.resolve()
	if err != nil {
		return 0, err
	}

	selected := selection.Filter(entry.records)
	if len(selected) == 0 {
		return 0, nil
	}

	err = a.modify(entry, definitions.LDAPModifyDelete, bktype.LDAPModifyAttributes{entry.protocol.GetAppPasswordField(): selected})
	if err != nil {
		return 0, err
	}

	return len(selected), nil
}

// resolve finds the one entry of the account. A filter can match several entries, for example a catch-all address; the
// unique user ID then decides, and without one the name is refused.
func (a *ldapAppPasswordAccess) resolve() (*ldapAppPasswordEntry, error) {
	names, err := a.distinguishedNames()
	if err != nil {
		return nil, err
	}

	identified := a.subject.UniqueUserID != "" && a.search.protocol.GetUniqueUserIDField() != ""

	switch {
	case len(names) == 0:
		return nil, ErrAppPasswordAccountUnknown
	case len(names) > 1 && (!identified || len(names) > ldapAppPasswordMaxCandidates):
		return nil, ErrAppPasswordAccountAmbiguous
	}

	var match *ldapAppPasswordEntry

	for _, name := range names {
		entry, matched, err := a.read(name, identified)
		if err != nil {
			return nil, err
		}

		if !matched {
			continue
		}

		if match != nil {
			return nil, ErrAppPasswordAccountAmbiguous
		}

		match = entry
	}

	if match == nil {
		return nil, ErrAppPasswordAccountUnknown
	}

	return match, nil
}

// distinguishedNames runs the user search of the identity provider.
func (a *ldapAppPasswordAccess) distinguishedNames() ([]string, error) {
	reply := a.runSearch(a.search.baseDN, a.search.scope, a.search.filter, []string{definitions.DistinguishedName})
	if reply.Err != nil {
		return nil, reply.Err
	}

	return ldapStringValues(reply.Result[definitions.DistinguishedName]), nil
}

// read loads one entry by name and compares its unique user ID if the subject has one.
func (a *ldapAppPasswordAccess) read(distinguishedName string, identified bool) (*ldapAppPasswordEntry, bool, error) {
	scope := &config.LDAPScope{}
	if err := scope.Set(ldapBaseScope); err != nil {
		return nil, false, err
	}

	protocol := a.search.protocol
	field, identifier := protocol.GetAppPasswordField(), protocol.GetUniqueUserIDField()

	attributes := []string{field, ldapAttributeObjectClass}
	if identified {
		attributes = append(attributes, identifier)
	}

	reply := a.runSearch(distinguishedName, scope, ldapAnyEntryFilter, attributes)
	if reply.Err != nil {
		return nil, false, reply.Err
	}

	if len(reply.Result[definitions.DistinguishedName]) != 1 ||
		(identified && !slices.Equal(ldapStringValues(reply.Result[identifier]), []string{a.subject.UniqueUserID})) {
		return nil, false, nil
	}

	objectClass := protocol.GetAppPasswordObjectClass()

	return &ldapAppPasswordEntry{
		protocol:          protocol,
		distinguishedName: distinguishedName,
		records:           ldapStringValues(reply.Result[field]),
		hasObjectClass: objectClass == "" || slices.ContainsFunc(ldapStringValues(reply.Result[ldapAttributeObjectClass]),
			func(name string) bool { return strings.EqualFold(name, objectClass) }),
	}, true, nil
}

// runSearch submits one search for the account; the entry is always read from the directory, never from a cache.
func (a *ldapAppPasswordAccess) runSearch(baseDN string, scope *config.LDAPScope, filter string, attributes []string) *bktype.LDAPReply {
	ctx, cancel := context.WithTimeout(a.auth.Ctx(), a.manager.effectiveCfg().GetServer().GetTimeouts().GetLDAPSearch())
	defer cancel()

	return a.run(ctx, "ldap.app_password.manage.search", &bktype.LDAPRequest{
		Command:          definitions.LDAPSearch,
		Filter:           filter,
		BaseDN:           baseDN,
		SearchAttributes: attributes,
		Scope:            *scope,
	})
}

// modify changes the resolved entry by name.
func (a *ldapAppPasswordAccess) modify(
	entry *ldapAppPasswordEntry,
	operation definitions.LDAPSubCommand,
	attributes bktype.LDAPModifyAttributes,
) error {
	ctx, cancel := a.manager.ldapModifyContext()
	defer cancel()

	return a.run(ctx, "ldap.app_password.manage.modify", &bktype.LDAPRequest{
		Command:          definitions.LDAPModify,
		SubCommand:       operation,
		ModifyDN:         entry.distinguishedName,
		Filter:           a.search.filter,
		BaseDN:           a.search.baseDN,
		Scope:            *a.search.scope,
		ModifyAttributes: attributes,
	}).Err
}

// run completes the request with the account of the subject and waits for the answer.
func (a *ldapAppPasswordAccess) run(ctx context.Context, name string, request *bktype.LDAPRequest) *bktype.LDAPReply {
	replies := make(chan *bktype.LDAPReply, 1)

	request.GUID = a.auth.Runtime.GUID
	request.PoolName = a.manager.poolName
	request.LDAPReplyChan = replies
	request.HTTPClientContext = ctx
	request.MacroSource = &util.MacroSource{
		Username: a.subject.Username,
		Account:  a.subject.Account,
		Tenant:   a.auth.TenantName(),
		Protocol: *config.NewProtocol(definitions.ProtoIDP),
	}

	a.manager.ldapQueue().Push(request, a.manager.requestPriority(a.auth))

	return waitLDAPReply(ctx, monittrace.New("nauthilus/ldap"), name, replies)
}
