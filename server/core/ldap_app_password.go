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

	"github.com/croessner/nauthilus/v4/server/backend/bktype"
	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	monittrace "github.com/croessner/nauthilus/v4/server/monitoring/trace"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const ldapBaseScope = "base"

var _ appPasswordLookup = (*ldapManagerImpl)(nil)

// lookupAppPasswords finds the entry with the user filter and then reads exactly this entry with the lock filter. The
// second answer alone yields identity and records, because the first one merges all entries a filter matches.
func (lm *ldapManagerImpl) lookupAppPasswords(auth *AuthState) (*PassDBResult, []string, error) {
	tr := monittrace.New("nauthilus/ldap")

	ctx, span := tr.Start(auth.Ctx(), "ldap.app_password.lookup",
		attribute.String("pool_name", lm.poolName),
		attribute.String("protocol", auth.Request.Protocol.Get()),
	)
	defer span.End()

	result := GetPassDBResultFromPool()

	plan, distinguishedNames, err := lm.findAppPasswordEntry(ctx, auth, tr, span)
	if err != nil || len(distinguishedNames) == 0 {
		return result, nil, err
	}

	defer plan.cancelSearch()

	records, matched, err := lm.readAppPasswordEntry(auth, tr, span, result, plan, distinguishedNames[definitions.LDAPSingleValue])
	if err != nil {
		return result, nil, err
	}

	if !matched {
		// The entry exists, but the lock filter refuses it or no record attribute is configured.
		result.UserFound = true
		result.Backend = definitions.BackendLDAP
		result.BackendName = lm.poolName
	}

	return result, records, nil
}

// findAppPasswordEntry runs the user search of the protocol and returns the matching names in directory order.
func (lm *ldapManagerImpl) findAppPasswordEntry(
	ctx context.Context,
	auth *AuthState,
	tr monittrace.Tracer,
	span trace.Span,
) (ldapPassDBSearchPlan, []string, error) {
	replies := make(chan *bktype.LDAPReply, 1)

	plan, ok, err := lm.prepareLDAPPassDBSearch(ctx, auth, tr, span, replies)
	if err != nil || !ok {
		return plan, nil, err
	}

	reply := waitLDAPReply(plan.searchCtx, tr, "ldap.app_password.search.wait", replies)
	if reply.Err != nil {
		plan.cancelSearch()

		return plan, nil, recordLDAPReplyError(span, reply.Err)
	}

	names := ldapStringValues(reply.Result[definitions.DistinguishedName])
	if len(names) == 0 {
		plan.cancelSearch()
	}

	return plan, names, nil
}

// readAppPasswordEntry reads one entry by name. It reports false if the entry does not match the lock filter.
func (lm *ldapManagerImpl) readAppPasswordEntry(
	auth *AuthState,
	tr monittrace.Tracer,
	span trace.Span,
	result *PassDBResult,
	plan ldapPassDBSearchPlan,
	distinguishedName string,
) ([]string, bool, error) {
	field := plan.protocol.GetAppPasswordField()
	if field == "" || plan.protocol.AppPassword == "" {
		return nil, false, nil
	}

	scope := &config.LDAPScope{}
	if err := scope.Set(ldapBaseScope); err != nil {
		return nil, false, err
	}

	ctx, cancel := context.WithTimeout(auth.Ctx(), lm.effectiveCfg().GetServer().GetTimeouts().GetLDAPSearch())
	defer cancel()

	plan.baseDN = distinguishedName
	plan.scope = scope
	plan.filter = plan.protocol.AppPassword
	plan.attributes = append(slices.Clone(plan.attributes), field)

	replies := make(chan *bktype.LDAPReply, 1)
	lm.ldapQueue().Push(lm.newLDAPPassDBSearchRequest(ctx, auth, plan, replies), lm.requestPriority(auth))

	reply := waitLDAPReply(ctx, tr, "ldap.app_password.entry.wait", replies)
	if reply.Err != nil {
		return nil, false, recordLDAPReplyError(span, reply.Err)
	}

	// The records leave the answer before anything else reads it; from here on it is an ordinary identity.
	records := ldapStringValues(reply.Result[field])
	delete(reply.Result, field)

	_, found, err := lm.applyLDAPPassDBSearchReply(auth, span, result, plan, reply)
	if err != nil || !found {
		return nil, false, err
	}

	return records, true, nil
}

// ldapStringValues returns the text values of an LDAP attribute.
func ldapStringValues(values []any) []string {
	texts := make([]string, 0, len(values))

	for _, value := range values {
		if text, ok := value.(string); ok {
			texts = append(texts, text)
		}
	}

	return texts
}
