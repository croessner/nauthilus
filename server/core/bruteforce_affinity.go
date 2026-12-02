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
		Username: a.Request.Username, Protocol: a.Request.Protocol.Get(), OIDCCID: a.Request.OIDCCID,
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

// admitBruteForcePassThrough lets a login with a known network through an active ban to its credential check and
// reports whether it did. The request then skips every ban-hit side effect; its verdict settles the reserved budget
// (see settleBruteForceRequest).
func (a *AuthState) admitBruteForcePassThrough(ctx *gin.Context, eval bruteForceRuleEvaluation) bool {
	if !a.bruteForceAffinityApplies() {
		return false
	}

	banNetwork := ""
	if eval.network != nil && eval.network.IP != nil {
		banNetwork = eval.network.String()
	}

	admission := a.bruteForceAffinity().Admit(ctx.Request.Context(), a.bruteForceAffinityLogin(), a.Request.ClientIP,
		a.Request.Password)
	a.Runtime.BruteForceAffinity = admission.Verdict

	if !admission.Admitted {
		return false
	}

	a.Runtime.BruteForcePassThrough = true
	a.Runtime.bruteForceAffinityAdmission = admission

	level.Info(a.Logger()).Log(
		definitions.LogKeyGUID, a.Runtime.GUID,
		definitions.LogKeyMsg, "Known network of the login; credentials are verified despite the active ban",
		"ban_network", banNetwork,
	)

	return true
}

// recordBruteForceAffinity remembers the client network after a verified password success.
func (a *AuthState) recordBruteForceAffinity(ctx context.Context) {
	if !a.bruteForceAffinityApplies() {
		return
	}

	a.bruteForceAffinity().RecordSuccess(ctx, a.bruteForceAffinityLogin(), a.Request.ClientIP)
}
