// Copyright (C) 2026 Christian Roessner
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

package main

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
)

// Bounded kinds of a failed source refresh. Deadlines and cancellations are classified from the error chain with
// lookupFailureClass; every other failure without a kind stays lookupStateUnavailable.
const (
	refreshFailureRequest    = "request"
	refreshFailureTransport  = "transport"
	refreshFailureHTTPStatus = "http_status"
	refreshFailureRead       = "read"
	refreshFailureSizeLimit  = "size_limit"
	refreshFailureParse      = "parse"
	// refreshFailureCache marks a privacy snapshot that was valid but could not be written to the local cache.
	refreshFailureCache = "cache"
)

// Log fields of a failed source refresh. They carry only bounded values: never the URL path, query, user info or
// raw error text, because source URLs may embed license keys or tokens.
const (
	logFieldSourceIndex         = "source_index"
	logFieldSourceHost          = "source_host"
	logFieldHTTPStatus          = "http_status"
	logFieldSourceFollowed      = "source_followed"
	logFieldConsecutiveFailures = "consecutive_failures"
	logFieldRetryIn             = "retry_in"
	// logFieldPrivacySource names a privacy source by its configured ID; "source" is the server's code location key.
	logFieldPrivacySource = "privacy_source"
)

// maxLoggedSourceHostLength is the longest host name a refresh failure record carries (the DNS name limit).
const maxLoggedSourceHostLength = 253

// sourceFailure wraps a source refresh error with the details that may be logged. followed marks a failure of the
// snapshot URL that a creation log pointed to, whose host may differ from the configured source.
type sourceFailure struct {
	err      error
	host     string
	kind     string
	index    int
	status   int
	followed bool
}

// newSourceFailure classifies err with a bounded kind; the source position is unknown until locateSourceFailure.
func newSourceFailure(kind string, status int, err error) *sourceFailure {
	return &sourceFailure{err: err, kind: kind, status: status, index: -1}
}

// Error returns the wrapped error text; it is for callers, never for log records.
func (f *sourceFailure) Error() string {
	return f.err.Error()
}

// Unwrap exposes the wrapped error so deadlines and cancellations stay detectable.
func (f *sourceFailure) Unwrap() error {
	return f.err
}

// locateSourceFailure records which configured source failed. An error without a sourceFailure gets one without a
// kind, so it keeps the unavailable class but still names its source. A host already recorded for a followed URL is
// kept; otherwise only the host of sourceURL is taken.
func locateSourceFailure(err error, index int, sourceURL string) error {
	if err == nil {
		return nil
	}

	located := copySourceFailure(err)
	if located.index < 0 {
		located.index = index
	}

	if located.host == "" {
		located.host = loggableSourceHost(sourceURL)
	}

	return located
}

// followedSourceFailure marks a failed download of the snapshot URL a creation log pointed to.
func followedSourceFailure(err error, followedURL string) error {
	if err == nil {
		return nil
	}

	followed := copySourceFailure(err)
	followed.followed = true
	followed.host = loggableSourceHost(followedURL)

	return followed
}

// copySourceFailure returns a new sourceFailure for err that keeps the details of a wrapped one.
func copySourceFailure(err error) *sourceFailure {
	located := newSourceFailure("", 0, err)

	var failure *sourceFailure
	if errors.As(err, &failure) {
		located.kind, located.status, located.index = failure.kind, failure.status, failure.index
		located.host, located.followed = failure.host, failure.followed
	}

	return located
}

// loggableSourceHost returns the host of a source URL, or nothing for a URL that carries user info: unescaped
// credentials can make the parser take part of a credential as host.
func loggableSourceHost(sourceURL string) string {
	if strings.Contains(sourceURL, "@") {
		return ""
	}

	parsed, err := url.Parse(sourceURL)
	if err != nil || parsed.User != nil {
		return ""
	}

	// A followed URL comes from downloaded content, so its host is bounded to the longest valid DNS name.
	host := parsed.Hostname()
	if len(host) > maxLoggedSourceHostLength {
		return ""
	}

	return host
}

// locateParseFailure names the source of a snapshot build failure that only knows the position of its content.
func locateParseFailure(err error, sourceURLs []string) error {
	var failure *sourceFailure
	if err == nil || !errors.As(err, &failure) || failure.index < 0 || failure.index >= len(sourceURLs) {
		return err
	}

	return locateSourceFailure(err, failure.index, sourceURLs[failure.index])
}

// parseFailureAt marks a parse error of the source content at index.
func parseFailureAt(index int, err error) error {
	failure := newSourceFailure(refreshFailureParse, 0, err)
	failure.index = index

	return failure
}

// refreshFailureClass returns the bounded class of a refresh failure: timeout, canceled, its source kind, or
// unavailable. Network timeouts that do not wrap a context deadline, such as a TLS handshake timeout, are timeouts
// of the transport; a kind outside the transport, such as a cache write, keeps its kind even when the error it
// wraps reports a timeout.
func refreshFailureClass(err error) string {
	class := lookupFailureClass(err)
	if class != lookupStateUnavailable {
		return class
	}

	var failure *sourceFailure

	kind := ""
	if errors.As(err, &failure) {
		kind = failure.kind
	}

	if kind != "" && kind != refreshFailureTransport {
		return kind
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return lookupFailureTimeout
	}

	if kind != "" {
		return kind
	}

	return lookupStateUnavailable
}

// refreshFailureFields returns the loggable details of a refresh failure: its class and, when known, the source
// position, host and HTTP status.
func refreshFailureFields(err error) []pluginapi.LogField {
	fields := []pluginapi.LogField{{Key: logFieldErrorClass, Value: refreshFailureClass(err)}}

	var failure *sourceFailure
	if !errors.As(err, &failure) {
		return fields
	}

	if failure.index >= 0 {
		fields = append(fields, pluginapi.LogField{Key: logFieldSourceIndex, Value: failure.index})
	}

	if failure.host != "" {
		fields = append(fields, pluginapi.LogField{Key: logFieldSourceHost, Value: failure.host})
	}

	if failure.followed {
		fields = append(fields, pluginapi.LogField{Key: logFieldSourceFollowed, Value: true})
	}

	if failure.status != 0 {
		fields = append(fields, pluginapi.LogField{Key: logFieldHTTPStatus, Value: failure.status})
	}

	return fields
}

// logRefreshFailure writes one refresh failure as an error with its bounded failure fields.
func (p *Plugin) logRefreshFailure(ctx context.Context, message string, err error, extra ...pluginapi.LogField) {
	p.writeRefreshFailure(ctx, false, message, err, extra...)
}

// writeRefreshFailure writes one refresh failure with its bounded failure fields, as a warning or an error.
func (p *Plugin) writeRefreshFailure(ctx context.Context, warn bool, message string, err error, extra ...pluginapi.LogField) {
	logger := p.currentLogger()
	if logger == nil {
		return
	}

	fields := append(refreshFailureFields(err), extra...)
	if warn {
		logger.Warn(ctx, message, fields...)

		return
	}

	logger.Error(ctx, message, fields...)
}

// formatRetryDelay renders a retry delay for logs: whole seconds, or milliseconds below one second.
func formatRetryDelay(delay time.Duration) string {
	if delay < time.Second {
		return delay.Round(time.Millisecond).String()
	}

	return delay.Round(time.Second).String()
}
