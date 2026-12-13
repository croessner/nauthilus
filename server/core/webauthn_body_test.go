// Copyright (C) 2026 Christian Roessner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package core

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/croessner/nauthilus/v4/server/util"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
)

func TestParseRegistrationFinishResponseRejectsOversizedBody(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, contentLength := range []int64{util.DefaultHTTPRequestBodyLimit + 1, -1} {
		response := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(response)
		body := bytes.Repeat([]byte("a"), int(util.DefaultHTTPRequestBodyLimit+1))
		ctx.Request = httptest.NewRequest(http.MethodPost, "/webauthn/register/finish", bytes.NewReader(body))
		ctx.Request.ContentLength = contentLength

		_, parsed, err := parseRegistrationFinishResponse(ctx, protocol.SessionExtensions{})
		if err == nil || parsed != nil {
			t.Fatal("oversized WebAuthn registration response was accepted")
		}

		if response.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("response status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
		}
	}
}

// TestParseRegistrationFinishResponseLeavesRejectionsToTheCaller pins that an unparsable registration response is
// returned as a rejected registration and nothing reaches the browser, so the parser text stays in the log.
func TestParseRegistrationFinishResponseLeavesRejectionsToTheCaller(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for name, body := range map[string]string{
		"wrapped credential": `{"name":"key","credential":{"id":"x","type":"public-key"}}`,
		"bare credential":    `{"id":"x","type":"public-key","response":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			response := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(response)
			ctx.Request = httptest.NewRequest(http.MethodPost, "/webauthn/register/finish", bytes.NewBufferString(body))

			_, parsed, err := parseRegistrationFinishResponse(ctx, protocol.SessionExtensions{})
			if !errors.Is(err, ErrWebAuthnRegistrationRejected) || parsed != nil {
				t.Fatalf("parse = %v, %v; want a rejected registration", parsed, err)
			}

			if ctx.Writer.Written() || response.Body.Len() != 0 {
				t.Fatalf("browser answer = %d %q, want none", response.Code, response.Body.String())
			}
		})
	}
}
