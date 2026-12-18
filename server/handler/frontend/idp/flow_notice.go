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

package idp

import (
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/log/level"
	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
)

func (h *OIDCHandler) logIncomingOIDCFlowRequest(ctx *gin.Context, flow string, grantType string, clientID string) {
	if h == nil || h.deps == nil {
		return
	}

	logIncomingIDPFlowRequest(ctx, h.deps.Cfg, h.deps.Logger, "oidc", flow, clientID, "", grantType)
}

func (h *SAMLHandler) logIncomingSAMLFlowRequest(ctx *gin.Context, flow string, entityID string) {
	if h == nil || h.deps == nil {
		return
	}

	logIncomingIDPFlowRequest(ctx, h.deps.Cfg, h.deps.Logger, "saml", flow, "", entityID, "")
}

// logCompletedOIDCFlowRequest emits the completion notice of an OIDC flow; extra holds further key-value pairs
// of the flow.
func (h *OIDCHandler) logCompletedOIDCFlowRequest(ctx *gin.Context, flow string, grantType string, clientID string, extra ...any) {
	if h == nil || h.deps == nil {
		return
	}

	logCompletedIDPFlowRequest(ctx, h.deps.Cfg, h.deps.Logger, "oidc", flow, clientID, "", grantType, extra...)
}

func (h *SAMLHandler) logCompletedSAMLFlowRequest(ctx *gin.Context, flow string, entityID string) {
	if h == nil || h.deps == nil {
		return
	}

	logCompletedIDPFlowRequest(ctx, h.deps.Cfg, h.deps.Logger, "saml", flow, "", entityID, "")
}

// logIncomingIDPFlowRequest emits the start notice for an IDP protocol flow.
func logIncomingIDPFlowRequest(
	ctx *gin.Context,
	cfg config.File,
	logger *slog.Logger,
	protocol string,
	flow string,
	clientID string,
	samlEntityID string,
	grantType string,
) {
	if ctx == nil || ctx.Request == nil {
		return
	}

	keyvals := idpFlowNoticeFields(ctx, cfg, logger, protocol, flow, clientID, samlEntityID, grantType)
	keyvals = append(keyvals, definitions.LogKeyMsg, "Processing incoming request")

	_ = level.Notice(logger).WithContext(ctx).Log(keyvals...)
}

// logCompletedIDPFlowRequest emits the completion notice for an IDP protocol flow; extra holds further
// key-value pairs of the flow.
func logCompletedIDPFlowRequest(
	ctx *gin.Context,
	cfg config.File,
	logger *slog.Logger,
	protocol string,
	flow string,
	clientID string,
	samlEntityID string,
	grantType string,
	extra ...any,
) {
	if ctx == nil || ctx.Request == nil {
		return
	}

	httpStatus, result, message := idpFlowCompletionResult(ctx)

	keyvals := idpFlowNoticeFields(ctx, cfg, logger, protocol, flow, clientID, samlEntityID, grantType)
	keyvals = append(
		keyvals,
		definitions.LogKeyHTTPStatus, httpStatus,
		"result", result,
		definitions.LogKeyMsg, message,
	)

	failureReason := strings.TrimSpace(ctx.GetString(definitions.CtxFailureReasonKey))
	if failureReason != "" {
		keyvals = append(keyvals, definitions.LogKeyFailureReason, failureReason)
	}

	keyvals = append(keyvals, extra...)

	_ = level.Notice(logger).WithContext(ctx).Log(keyvals...)
}

// idpFlowNoticeFields builds shared structured fields for IDP flow notices.
func idpFlowNoticeFields(
	ctx *gin.Context,
	cfg config.File,
	logger *slog.Logger,
	protocol string,
	flow string,
	clientID string,
	samlEntityID string,
	grantType string,
) []any {
	keyvals := []any{
		definitions.LogKeyGUID, util.WithNotAvailable(ctx.GetString(definitions.CtxGUIDKey)),
		definitions.LogKeyProtocol, util.WithNotAvailable(strings.TrimSpace(protocol)),
		definitions.LogKeyMethod, util.WithNotAvailable(strings.TrimSpace(ctx.Request.Method)),
		definitions.LogKeyClientIP, util.WithNotAvailable(strings.TrimSpace(util.RequestClientIPWithConfig(ctx, cfg, logger))),
		definitions.LogKeyURIPath, util.WithNotAvailable(strings.TrimSpace(ctx.Request.URL.Path)),
		"idp_flow", util.WithNotAvailable(strings.TrimSpace(flow)),
		definitions.LogKeyOIDCCID, util.WithNotAvailable(strings.TrimSpace(clientID)),
		definitions.LogKeySAMLEntityID, util.WithNotAvailable(strings.TrimSpace(samlEntityID)),
		definitions.LogKeyMsg, "Processing incoming request",
	}

	if strings.TrimSpace(grantType) != "" {
		keyvals = append(keyvals, "grant_type", grantType)
	}

	return keyvals
}

func idpFlowCompletionResult(ctx *gin.Context) (int, string, string) {
	httpStatus := http.StatusOK
	if ctx != nil && ctx.Writer != nil && ctx.Writer.Status() > 0 {
		httpStatus = ctx.Writer.Status()
	}

	if httpStatus >= http.StatusOK && httpStatus < http.StatusBadRequest {
		return httpStatus, "ok", "IDP request was successful"
	}

	return httpStatus, "fail", "IDP request has failed"
}

func oidcTokenRequestClientID(ctx *gin.Context) string {
	if ctx == nil || ctx.Request == nil {
		return ""
	}

	clientID := strings.TrimSpace(formValue(ctx, "client_id"))
	if clientID != "" {
		return clientID
	}

	headerClientID, _, ok := ctx.Request.BasicAuth()
	if !ok {
		return ""
	}

	unescapedClientID, err := url.QueryUnescape(headerClientID)
	if err != nil {
		return strings.TrimSpace(headerClientID)
	}

	return strings.TrimSpace(unescapedClientID)
}
