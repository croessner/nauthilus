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

package v1

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/croessner/nauthilus/v4/server/app/reloadfx"
	"github.com/croessner/nauthilus/v4/server/definitions"
	mdauth "github.com/croessner/nauthilus/v4/server/middleware/auth"
	"github.com/croessner/nauthilus/v4/server/middleware/oidcbearer"
	"github.com/croessner/nauthilus/v4/server/tenancy"
	"github.com/gin-gonic/gin"
)

// ConfigController is the narrow configuration control contract used by the management API boundary.
type ConfigController interface {
	ReloadWithReport(ctx context.Context) reloadfx.Report
	Validate(ctx context.Context) reloadfx.Report
	LastReload() (reloadfx.Report, bool)
	Generation() uint64
}

// ConfigAPI handles backchannel API requests for the configuration state of this process. It returns no
// configuration content.
type ConfigAPI struct {
	controller ConfigController
	logger     *slog.Logger
}

// NewConfigAPI creates a ConfigAPI. A nil controller keeps the routes registered and answers them as unavailable.
func NewConfigAPI(controller ConfigController, logger *slog.Logger) *ConfigAPI {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	return &ConfigAPI{controller: controller, logger: logger}
}

// Register registers the API routes. Reading the status needs a configuration read or write scope; validating
// and reloading need a configuration write scope, because both make the process read and check the document.
func (a *ConfigAPI) Register(router gin.IRouter) {
	group := router.Group("/config")
	read := oidcbearer.RequireAnyScope(definitions.ConfigReadScopes()...)
	write := oidcbearer.RequireAnyScope(definitions.ConfigWriteScopes()...)

	group.GET("/status", read, a.requireProcessControl, a.Status)
	group.POST("/validate", write, a.requireProcessControl, a.Validate)
	group.POST("/reload", write, a.requireProcessControl, a.Reload)
}

// requireProcessControl aborts requests that this entry point cannot serve: the configuration belongs to the
// whole process, so an entry point that belongs to one tenant refuses it, whether its listener is pinned or the
// Host dispatcher selected the tenant, and a process without a controller has none.
func (a *ConfigAPI) requireProcessControl(ctx *gin.Context) {
	if scope, ok := tenancy.ScopeFrom(ctx.Request.Context()); ok {
		if _, bound := scope.BoundTenant(); bound {
			ctx.AbortWithStatusJSON(http.StatusForbidden, gin.H{apiResponseKeyError: apiResponseConfigTenantBound})

			return
		}
	}

	if a.controller == nil {
		ctx.AbortWithStatusJSON(
			http.StatusServiceUnavailable, gin.H{apiResponseKeyError: apiResponseConfigControlUnavailable},
		)

		return
	}

	ctx.Next()
}

// Status returns the active configuration generation and the result of the last reload of this process. The
// reasons of that result are error text that names the document, its keys, and what plugins and components
// said; only a caller that may reload, and would get them from a reload anyway, reads them here.
func (a *ConfigAPI) Status(ctx *gin.Context) {
	response := configStatusResponse{Generation: a.controller.Generation()}

	if report, ok := a.controller.LastReload(); ok {
		last := newConfigReportResponse(report)
		if !mdauth.CallerFromContext(ctx).Grants(definitions.ConfigWriteScopes()...) {
			last.Errors = nil
		}

		response.LastReload = &last
	}

	ctx.JSON(http.StatusOK, response)
}

// Validate checks the on-disk configuration document without publishing it.
func (a *ConfigAPI) Validate(ctx *gin.Context) {
	a.logRequest(ctx, "configuration validation requested through the management API")
	respondConfigReport(ctx, a.controller.Validate(ctx.Request.Context()))
}

// Reload performs the operation of the reload signal. The reload is detached from the request, so that a
// caller that disconnects cannot stop it between its commit and the components that apply it.
func (a *ConfigAPI) Reload(ctx *gin.Context) {
	a.logRequest(ctx, "configuration reload requested through the management API")
	respondConfigReport(ctx, a.controller.ReloadWithReport(context.WithoutCancel(ctx.Request.Context())))
}

// logRequest records who asked the process to read and check its configuration document.
func (a *ConfigAPI) logRequest(ctx *gin.Context, message string) {
	a.logger.Info(message,
		slog.String(definitions.LogKeyClientIP, ctx.ClientIP()),
		slog.String("caller", mdauth.CallerFromContext(ctx).Identity()),
	)
}

type configStatusResponse struct {
	LastReload *configReportResponse `json:"last_reload,omitempty"`
	Generation uint64                `json:"generation"`
}

// configReportResponse is one reload or validation report. Errors is absent only where the caller may not read
// the reasons; a report without reasons carries an empty list.
type configReportResponse struct {
	StartedAt       time.Time `json:"started_at"`
	Outcome         string    `json:"outcome"`
	RestartClasses  []string  `json:"restart_classes"`
	Errors          *[]string `json:"errors,omitempty"`
	DurationSeconds float64   `json:"duration_seconds"`
	Generation      uint64    `json:"generation"`
}

// newConfigReportResponse renders a report with empty lists instead of absent ones.
func newConfigReportResponse(report reloadfx.Report) configReportResponse {
	reasons := append([]string{}, report.Messages()...)

	return configReportResponse{
		StartedAt:       report.StartedAt.UTC(),
		Outcome:         string(report.Outcome),
		RestartClasses:  append([]string{}, report.RestartClasses...),
		Errors:          &reasons,
		DurationSeconds: report.Duration.Seconds(),
		Generation:      report.Generation,
	}
}

// respondConfigReport answers with the report under the status of its outcome. A process that could not judge
// the candidate has no verdict on the document and answers as unavailable.
func respondConfigReport(ctx *gin.Context, report reloadfx.Report) {
	if report.Unavailable() && !report.Published() {
		ctx.JSON(http.StatusServiceUnavailable, gin.H{apiResponseKeyError: strings.Join(report.Messages(), "; ")})

		return
	}

	ctx.JSON(configReportStatus(report.Outcome), newConfigReportResponse(report))
}

// configReportStatus maps an outcome to its status: a restart-bound change conflicts with the running process,
// any other rejection is a document the process cannot accept, and a published or valid candidate is a success
// even when a component reported an error afterwards.
func configReportStatus(outcome reloadfx.Outcome) int {
	switch outcome {
	case reloadfx.OutcomeRestartRequired:
		return http.StatusConflict
	case reloadfx.OutcomeRejected:
		return http.StatusUnprocessableEntity
	default:
		return http.StatusOK
	}
}
