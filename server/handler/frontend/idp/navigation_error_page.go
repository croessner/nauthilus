// Copyright 2025-2026 Nauthilus authors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idp

import (
	"bufio"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	// requestFailedMessage explains a page request that ended in a client error without its own page.
	requestFailedMessage = "This request could not be completed."
	// requestUnavailableMessage explains a page request that ended in a server error without its own page.
	requestUnavailableMessage = "This request could not be completed. Please try again in a moment."
	// lostFlowRestartContextKey records that a page navigation carried the restart marker of a lost-entry redirect.
	lostFlowRestartContextKey = "idp_lost_flow_restart"
)

// NavigationMiddleware prepares the page navigations of the IDP routes it is installed on. It takes the restart
// marker of a lost-entry redirect off the request URL, so no page builds links that carry it, and it makes sure a
// navigation never ends in an error status without a body: browsers offer such an answer, which has no content type,
// as a file download. Script requests pass unchanged.
func (h *FrontendHandler) NavigationMiddleware() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		if !isPageNavigation(ctx.Request) {
			ctx.Next()

			return
		}

		takeLostFlowRestart(ctx)
		h.serveWithErrorPage(ctx)
	}
}

// serveWithErrorPage runs the remaining handlers and renders a localized error page in place of an error status they
// left without a body. The header of such a status is held back until a body follows. A panic gets the server error
// page while it unwinds, so the recovery middleware outside cannot send a bare 500 either.
func (h *FrontendHandler) serveWithErrorPage(ctx *gin.Context) {
	writer := &heldErrorWriter{ResponseWriter: ctx.Writer}
	ctx.Writer = writer
	completed := false

	defer func() {
		ctx.Writer = writer.ResponseWriter

		switch {
		case writer.answered:
		case !completed:
			h.renderNavigationError(ctx, http.StatusInternalServerError)
		case writer.Status() >= http.StatusBadRequest:
			h.renderNavigationError(ctx, writer.Status())
		}
	}()

	ctx.Next()

	completed = true
}

// takeLostFlowRestart moves the restart marker of a navigation from its URL into the request context. A GET without
// a language segment keeps it in the URL as well: the language middleware redirects it to the localized URL, which
// must carry the marker on.
func takeLostFlowRestart(ctx *gin.Context) {
	if ctx.Request.URL.Query().Get(lostFlowRestartParameter) != lostFlowRestartValue {
		return
	}

	ctx.Set(lostFlowRestartContextKey, true)

	if ctx.Request.Method == http.MethodGet && ctx.Param(languageTagParam) == "" {
		return
	}

	ctx.Request.URL.RawQuery = withoutQueryParameter(ctx.Request.URL.RawQuery, lostFlowRestartParameter)
}

// withoutQueryParameter removes every pair of one parameter from a raw query and keeps the other pairs exactly as
// they were, in order and encoding, so a signature over the raw query stays valid.
func withoutQueryParameter(rawQuery string, name string) string {
	pairs := strings.Split(rawQuery, "&")
	kept := pairs[:0]

	for _, pair := range pairs {
		key, _, _ := strings.Cut(pair, "=")
		if unescaped, err := url.QueryUnescape(key); err == nil && unescaped == name {
			continue
		}

		kept = append(kept, pair)
	}

	return strings.Join(kept, "&")
}

// renderNavigationError renders the error page for an error status that a navigation got without a body. A client
// error offers a fresh start at the self-service portal; a server error asks for a retry.
func (h *FrontendHandler) renderNavigationError(ctx *gin.Context, status int) {
	h.localizeLostStep(ctx)

	page := frontendErrorPage{
		code: "request_failed", title: errorPageTitle, message: requestFailedMessage,
		actionURL: h.selfServiceStartPath(ctx), actionLabel: loginActionLabel, status: status,
	}

	if status >= http.StatusInternalServerError {
		page = frontendErrorPage{
			code: "request_unavailable", title: errorPageTitle, message: requestUnavailableMessage, status: status,
		}
	}

	h.renderLostStepPage(ctx, page)
}

// heldErrorWriter defers sending the header of an error status until the handlers answer with a body, so
// serveWithErrorPage can still render a page when none follows. It records whether the handlers answered at all: a
// writer further down, such as a compressing one, may buffer the body and report no size yet.
type heldErrorWriter struct {
	gin.ResponseWriter
	held     bool
	answered bool
}

// WriteHeaderNow sends the header unless it carries an error status the handlers have not answered yet.
func (w *heldErrorWriter) WriteHeaderNow() {
	if w.Status() >= http.StatusBadRequest && !w.answered {
		w.held = true

		return
	}

	w.ResponseWriter.WriteHeaderNow()
}

// Write records the answer and passes the body on.
func (w *heldErrorWriter) Write(data []byte) (int, error) {
	w.answered = true

	return w.ResponseWriter.Write(data)
}

// WriteString records the answer and passes the body on.
func (w *heldErrorWriter) WriteString(data string) (int, error) {
	w.answered = true

	return w.ResponseWriter.WriteString(data)
}

// Written also reports a held header, so handlers that check it do not answer twice.
func (w *heldErrorWriter) Written() bool {
	return w.held || w.answered || w.ResponseWriter.Written()
}

// Flush records the answer and sends it, held header included, because a flushed answer is final.
func (w *heldErrorWriter) Flush() {
	w.answered = true

	w.ResponseWriter.Flush()
}

// Hijack hands the connection over; the handlers answer on it themselves.
func (w *heldErrorWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.answered = true

	return w.ResponseWriter.Hijack()
}
