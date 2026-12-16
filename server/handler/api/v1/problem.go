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
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	// problemContentType is the media type of RFC 9457 problem details.
	problemContentType = "application/problem+json"

	// problemTypePrefix starts the type of every problem of the management API. The types are names, not links.
	problemTypePrefix = "urn:nauthilus:problem:"

	// problemBadRequest names the problem of a request that cannot be read.
	problemBadRequest = "bad-request"

	headerRetryAfter = "Retry-After"
)

// problemField names one field of a request that broke a rule.
type problemField struct {
	Field  string `json:"field"`
	Detail string `json:"detail"`
}

// problemDetails is an RFC 9457 problem. Errors, Owner and FreeAt are extension members: the fields that broke
// a rule, the owner of a resource the caller may not change, and when an identifier becomes free.
type problemDetails struct {
	FreeAt *time.Time     `json:"free_at,omitempty"`
	Type   string         `json:"type"`
	Title  string         `json:"title"`
	Detail string         `json:"detail,omitempty"`
	Owner  string         `json:"owner,omitempty"`
	Errors []problemField `json:"errors,omitempty"`
	Status int            `json:"status"`
}

// newProblem returns a problem of a type with its status, title and detail.
func newProblem(status int, name, title, detail string) problemDetails {
	return problemDetails{Type: problemTypePrefix + name, Title: title, Detail: detail, Status: status}
}

// respond writes the problem and ends the request. The renderer keeps a content type that is already set.
func (p problemDetails) respond(ctx *gin.Context) {
	ctx.Header("Content-Type", problemContentType)
	ctx.AbortWithStatusJSON(p.Status, p)
}

// retryAfter tells the caller when a request is worth repeating, in whole seconds and at least one.
func retryAfter(ctx *gin.Context, wait time.Duration) {
	ctx.Header(headerRetryAfter, strconv.Itoa(max(1, int(wait.Round(time.Second)/time.Second))))
}

// badRequest returns the problem of a request the server could not read.
func badRequest(detail string) problemDetails {
	return newProblem(http.StatusBadRequest, problemBadRequest, "The request is malformed", detail)
}
