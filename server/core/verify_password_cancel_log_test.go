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

package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/conncause"
	nautherrors "github.com/croessner/nauthilus/v4/server/errors"
)

// TestVerifyPasswordErrorOfAnEndedRequestIsNotAnError reproduces an ERROR "Error verifying password" record for a
// JMAP request whose client went away while a backend ran: the verifier reports client disconnects at INFO, so the
// same cancellation must not be repeated as a server error. Every other verification error stays an ERROR.
func TestVerifyPasswordErrorOfAnEndedRequestIsNotAnError(t *testing.T) {
	for _, test := range verifyPasswordCancelCases(t) {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer

			ginCtx, _ := newTempFailCancelGinContext(test.requestCtx, t)
			auth := newTempFailCancelAuthState(t, ginCtx, &logs)

			auth.logVerifyPasswordError(ginCtx, test.err)

			line := logs.String()
			for _, want := range test.want {
				if !strings.Contains(line, want) {
					t.Fatalf("log line = %q, want %q", line, want)
				}
			}
		})
	}
}

type verifyPasswordCancelCase struct {
	requestCtx context.Context
	err        error
	name       string
	want       []string
}

// verifyPasswordCancelCases lists verification errors with the request state they meet and the expected record.
func verifyPasswordCancelCases(t *testing.T) []verifyPasswordCancelCase {
	t.Helper()

	const message = `msg="Error verifying password"`

	departed := endedRequestContext(conncause.ErrClientDisconnected)
	backendCancel := fmt.Errorf("LDAP search result: %w", context.Canceled)
	backendFailure := errors.New("LDAP unavailable")

	return []verifyPasswordCancelCase{
		{name: "own request ended by the client", requestCtx: departed, err: backendCancel,
			want: []string{message, "level=INFO", "cancel_source=request", `request_context_cause="client disconnected"`}},
		{name: "own request ended by a server timeout", requestCtx: endedRequestContext(conncause.ErrConnectionTimeout),
			err: backendCancel, want: []string{message, "level=ERROR", "cancel_source=request"}},
		{name: "own request closed locally", requestCtx: endedRequestContext(conncause.ErrConnectionClosedLocally),
			err: backendCancel, want: []string{message, "level=ERROR", "cancel_source=request"}},
		{name: "own request past its deadline", requestCtx: expiredRequestContext(t),
			err:  fmt.Errorf("LDAP search result: %w", context.DeadlineExceeded),
			want: []string{message, "level=ERROR", "cancel_source=request"}},
		{name: "foreign cancel", requestCtx: context.Background(), err: backendCancel,
			want: []string{message, "level=ERROR", "cancel_source=foreign"}},
		// A backend that gave up on its own deadline failed, even when the client left while it waited.
		{name: "backend deadline of a departed client", requestCtx: departed,
			err:  fmt.Errorf("LDAP search result: %w", context.DeadlineExceeded),
			want: []string{message, "level=ERROR", "cancel_source=request"}},
		// NewDetailedError holds only a message, so a backend's detailed error never wraps a cancellation.
		{name: "detailed backend error of a departed client", requestCtx: departed,
			err:  nautherrors.NewDetailedError("LDAP search result").WithDetail("backend gave up"),
			want: []string{`msg="backend gave up"`, "level=ERROR"}},
		{name: "backend failure of an ended request", requestCtx: departed, err: backendFailure,
			want: []string{message, "level=ERROR"}},
		{name: "backend failure", requestCtx: context.Background(), err: backendFailure,
			want: []string{message, "level=ERROR"}},
	}
}

// endedRequestContext returns a request context that the transport ended with cause.
func endedRequestContext(cause error) context.Context {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(cause)

	return ctx
}

// expiredRequestContext returns a request context whose deadline has passed.
func expiredRequestContext(t *testing.T) context.Context {
	t.Helper()

	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	t.Cleanup(cancel)

	return ctx
}
