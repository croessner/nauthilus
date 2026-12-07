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

	"github.com/croessner/nauthilus/v4/server/bruteforce"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/gin-gonic/gin"
)

// bruteForceAffinity returns the account-affinity component of this request.
func (a *AuthState) bruteForceAffinity() *bruteforce.Affinity {
	return bruteforce.NewAffinity(a.Cfg(), a.Logger(), a.Redis())
}

// bruteForceAffinityLogin identifies the typed login of this request for affinity lookups.
func (a *AuthState) bruteForceAffinityLogin() bruteforce.AffinityLogin {
	return bruteforce.AffinityLogin{
		Username: a.Request.Username, Protocol: a.Request.Protocol.Get(), OIDCCID: a.accountMappingScope(),
		Tenant: a.TenantName(),
	}
}

// bruteForceAffinityApplies reports whether the pass-through is enabled and this request can take part in it: a
// password login of a regular user. Master-user, no-auth, and list-accounts requests never do.
func (a *AuthState) bruteForceAffinityApplies() bool {
	if !a.Cfg().GetBruteForce().IsAffinityEnabled() {
		return false
	}

	return !a.Request.NoAuth && !a.Request.ListAccounts && !a.Runtime.MasterUserMode &&
		a.Request.Username != "" && !a.Request.Password.IsZero()
}

// bruteForcePendingEnforcement keeps the evaluated ban hit of a request whose account affinity waits for its facts,
// so the affinity gate can still enforce it with the bucket manager that found it.
type bruteForcePendingEnforcement struct {
	bm   bruteforce.BucketManager
	eval bruteForceRuleEvaluation
}

// resolveBruteForceAffinity decides the account affinity of a request that hit an active ban and reports whether the
// ban is not enforced now: the login passes by a known network, or its enforcement waits for the facts the affinity
// gate checks. Every other outcome counts its verdict here.
func (a *AuthState) resolveBruteForceAffinity(ctx *gin.Context, bm bruteforce.BucketManager, eval bruteForceRuleEvaluation) bool {
	if !a.bruteForceAffinityApplies() {
		return false
	}

	admission := a.bruteForceAffinity().Admit(ctx.Request.Context(), a.bruteForceAffinityLogin(), a.Request.ClientIP,
		a.Request.Password)
	a.Runtime.BruteForceAffinity = admission.Verdict

	if admission.Admitted {
		a.passBruteForceBan(admission, bruteForceAffinityKeyNetwork, eval)

		return true
	}

	if admission.Verdict == bruteforce.AffinityVerdictNoAffinity && a.deferBruteForceEnforcement(ctx, bm, eval) {
		return true
	}

	bruteforce.ObserveAffinityDecision(admission.Verdict)

	return false
}

// bruteForceAffinityKeyNetwork names a pass-through by a known network in logs.
const bruteForceAffinityKeyNetwork = "network"

// bruteForceAffinityVerdictPending is the logged affinity state of a request that waits for the affinity gate.
const bruteForceAffinityVerdictPending = "pending"

// passBruteForceBan lets an admitted login through the active ban to its credential check. The request then skips
// every ban-hit side effect; its verdict settles the reserved budget (see settleBruteForceRequest).
func (a *AuthState) passBruteForceBan(admission bruteforce.AffinityAdmission, key string, eval bruteForceRuleEvaluation) {
	a.Runtime.BruteForceAffinity = admission.Verdict
	a.Runtime.BruteForcePassThrough = true
	a.Runtime.bruteForceAffinityAdmission = admission

	bruteforce.ObserveAffinityDecision(admission.Verdict)

	banNetwork := ""
	if eval.network != nil && eval.network.IP != nil {
		banNetwork = eval.network.String()
	}

	level.Info(a.Logger()).Log(
		definitions.LogKeyGUID, a.Runtime.GUID,
		definitions.LogKeyMsg, "Known login affinity; credentials are verified despite the active ban",
		"ban_network", banNetwork,
		"affinity_key", key,
	)
}

// deferBruteForceEnforcement keeps the ban hit of a login without a known network but with known fact values for the
// affinity gate and reports whether it did. The request is not rejected at pre_auth; the gate admits it by a known fact
// value or enforces the ban. A store error enforces the ban now.
func (a *AuthState) deferBruteForceEnforcement(ctx *gin.Context, bm bruteforce.BucketManager, eval bruteForceRuleEvaluation) bool {
	if len(a.Cfg().GetBruteForce().GetAffinityFacts()) == 0 {
		return false
	}

	known, err := a.bruteForceAffinity().HasKnownFacts(ctx.Request.Context(), a.bruteForceAffinityLogin())
	if err != nil {
		level.Warn(a.Logger()).Log(
			definitions.LogKeyGUID, a.Runtime.GUID,
			definitions.LogKeyMsg, "Account-affinity fact lookup failed; the ban is enforced",
			definitions.LogKeyError, err,
		)

		return false
	}

	if !known {
		return false
	}

	a.Runtime.BruteForceAffinity = bruteForceAffinityVerdictPending
	a.Runtime.bruteForcePending = &bruteForcePendingEnforcement{bm: bm, eval: eval}

	return true
}

// takeBruteForcePending returns and clears the ban hit that waits for the affinity gate, or nil.
func (a *AuthState) takeBruteForcePending() *bruteForcePendingEnforcement {
	pending := a.Runtime.bruteForcePending
	a.Runtime.bruteForcePending = nil

	return pending
}

// admitBruteForceFacts runs the fact admission of a pending ban hit and reports whether the login passes the ban. It
// counts the request's final affinity verdict.
func (a *AuthState) admitBruteForceFacts(ctx context.Context, eval bruteForceRuleEvaluation, values []bruteforce.AffinityFactValue) bool {
	admission := a.bruteForceAffinity().AdmitFacts(ctx, a.bruteForceAffinityLogin(), a.Request.Password, values)
	if !admission.Admitted {
		a.Runtime.BruteForceAffinity = admission.Verdict
		bruteforce.ObserveAffinityDecision(admission.Verdict)

		return false
	}

	a.passBruteForceBan(admission, bruteForceAffinityKeyFacts, eval)

	return true
}

// bruteForceAffinityKeyFacts names a pass-through by a known fact value in logs.
const bruteForceAffinityKeyFacts = "fact"

// recordBruteForceAffinity remembers the client network and the usable fact values after a verified password success.
func (a *AuthState) recordBruteForceAffinity(ctx context.Context, values []bruteforce.AffinityFactValue) {
	if !a.bruteForceAffinityApplies() {
		return
	}

	affinity := a.bruteForceAffinity()
	login := a.bruteForceAffinityLogin()

	affinity.RecordSuccess(ctx, login, a.Request.ClientIP)
	affinity.RecordFacts(ctx, login, values)
}
