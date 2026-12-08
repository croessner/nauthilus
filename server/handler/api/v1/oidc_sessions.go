// Copyright (C) 2025 Christian Rößner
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

package v1

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/handler/deps"
	"github.com/croessner/nauthilus/v4/server/idp"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

// OIDCSessionStore is the narrow session-management storage contract used by the management API boundary. Each
// operation acts on the named tenant, or on every tenant for an empty name, and reports an unknown tenant with
// idp.ErrUnknownTokenTenant.
type OIDCSessionStore interface {
	ListTenantUserSessions(ctx context.Context, tenant string, userID string) (map[string]idp.TenantOIDCSession, error)
	DeleteTenantUserSession(ctx context.Context, tenant string, userID string, managementID string) error
	FlushTenantUserTokens(ctx context.Context, tenant string, userID string) error
}

// OIDCSessionsAPI handles backchannel API requests for OIDC sessions.
type OIDCSessionsAPI struct {
	deps    *deps.Deps
	storage OIDCSessionStore
}

// NewOIDCSessionsAPI creates a new OIDCSessionsAPI.
func NewOIDCSessionsAPI(d *deps.Deps, storage OIDCSessionStore) *OIDCSessionsAPI {
	return &OIDCSessionsAPI{
		deps:    d,
		storage: storage,
	}
}

// Register registers the API routes. Listing sessions needs a security read scope, deleting them a security
// write scope.
func (a *OIDCSessionsAPI) Register(router gin.IRouter) {
	v1 := router.Group("/oidc")
	read := oidcbearer.RequireAnyScope(definitions.SecurityReadScopes()...)
	write := oidcbearer.RequireAnyScope(definitions.SecurityWriteScopes()...)

	v1.GET("/sessions/:user_id", read, a.ListSessions)
	v1.DELETE("/sessions/:user_id", write, a.DeleteAllSessions)
	v1.DELETE("/sessions/:user_id/:token", write, a.DeleteSession)
}

// tenantOf returns the tenant restriction of a session request: the tenant query parameter, or the tenant of a pinned
// listener, which ignores the parameter.
func (a *OIDCSessionsAPI) tenantOf(ctx *gin.Context) string {
	return tenancy.AdminTenant(ctx, a.deps.Cfg, ctx.Query(apiQueryTenant))
}

// ListSessions returns all active OIDC sessions for a user.
func (a *OIDCSessionsAPI) ListSessions(ctx *gin.Context) {
	userID := ctx.Param("user_id")
	if userID == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{apiResponseKeyError: apiResponseUserIDRequired})
		return
	}

	if !a.requireStorage(ctx) {
		return
	}

	sessions, err := a.storage.ListTenantUserSessions(ctx.Request.Context(), a.tenantOf(ctx), userID)
	if err != nil {
		respondOIDCSessionStorageError(ctx, err)

		return
	}

	ctx.JSON(http.StatusOK, newOIDCSessionListResponse(sessions))
}

// DeleteAllSessions deletes all OIDC sessions for a user.
func (a *OIDCSessionsAPI) DeleteAllSessions(ctx *gin.Context) {
	userID := ctx.Param("user_id")
	if userID == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{apiResponseKeyError: apiResponseUserIDRequired})
		return
	}

	if !a.requireStorage(ctx) {
		return
	}

	if err := a.storage.FlushTenantUserTokens(ctx.Request.Context(), a.tenantOf(ctx), userID); err != nil {
		respondOIDCSessionStorageError(ctx, err)

		return
	}

	ctx.Status(http.StatusNoContent)
}

// DeleteSession deletes a specific OIDC session for a user.
func (a *OIDCSessionsAPI) DeleteSession(ctx *gin.Context) {
	userID := ctx.Param("user_id")
	if userID == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{apiResponseKeyError: apiResponseUserIDRequired})
		return
	}

	token := ctx.Param("token")
	if token == "" {
		ctx.JSON(http.StatusBadRequest, gin.H{apiResponseKeyError: "token is required"})
		return
	}

	if !a.requireStorage(ctx) {
		return
	}

	if err := a.storage.DeleteTenantUserSession(ctx.Request.Context(), a.tenantOf(ctx), userID, token); err != nil {
		respondOIDCSessionStorageError(ctx, err)

		return
	}

	ctx.Status(http.StatusNoContent)
}

type oidcSessionListResponse struct {
	Sessions []oidcSessionSummary `json:"sessions"`
}

type oidcSessionSummary struct {
	ID           string    `json:"id"`
	Tenant       string    `json:"tenant"`
	ClientID     string    `json:"client_id"`
	UserID       string    `json:"user_id"`
	Username     string    `json:"username,omitempty"`
	DisplayName  string    `json:"display_name,omitempty"`
	RedirectURI  string    `json:"redirect_uri,omitempty"`
	MFAMethod    string    `json:"mfa_method,omitempty"`
	Scopes       []string  `json:"scopes,omitempty"`
	AuthTime     time.Time `json:"auth_time"`
	MFACompleted bool      `json:"mfa_completed,omitempty"`
}

// respondOIDCSessionStorageError maps a storage error to its status: an unknown tenant is the caller's mistake, a
// missing session is not found, anything else is a server error.
func respondOIDCSessionStorageError(ctx *gin.Context, err error) {
	switch {
	case errors.Is(err, idp.ErrUnknownTokenTenant):
		ctx.JSON(http.StatusBadRequest, gin.H{apiResponseKeyError: err.Error()})
	case errors.Is(err, redis.Nil):
		ctx.JSON(http.StatusNotFound, gin.H{apiResponseKeyError: "session not found"})
	default:
		ctx.JSON(http.StatusInternalServerError, gin.H{apiResponseKeyError: err.Error()})
	}
}

// requireStorage aborts management requests when no token storage is available.
func (a *OIDCSessionsAPI) requireStorage(ctx *gin.Context) bool {
	if a.storage != nil {
		return true
	}

	ctx.JSON(http.StatusInternalServerError, gin.H{apiResponseKeyError: "OIDC token storage is unavailable"})

	return false
}

// newOIDCSessionListResponse builds a token-safe response from stored sessions.
func newOIDCSessionListResponse(sessions map[string]idp.TenantOIDCSession) oidcSessionListResponse {
	items := make([]oidcSessionSummary, 0, len(sessions))

	for token, stored := range sessions {
		if stored.Session == nil {
			continue
		}

		items = append(items, newOIDCSessionSummary(token, stored))
	}

	sort.Slice(items, func(i, j int) bool {
		return items[i].ID < items[j].ID
	})

	return oidcSessionListResponse{Sessions: items}
}

// newOIDCSessionSummary copies non-secret session metadata and the owning tenant into the API DTO.
func newOIDCSessionSummary(token string, stored idp.TenantOIDCSession) oidcSessionSummary {
	session := stored.Session

	return oidcSessionSummary{
		ID:           token,
		Tenant:       stored.Tenant,
		ClientID:     session.ClientID,
		UserID:       session.UserID,
		Username:     session.Username,
		DisplayName:  session.DisplayName,
		Scopes:       append([]string(nil), session.Scopes...),
		RedirectURI:  session.RedirectURI,
		AuthTime:     session.AuthTime,
		MFACompleted: session.MFACompleted,
		MFAMethod:    session.MFAMethod,
	}
}
