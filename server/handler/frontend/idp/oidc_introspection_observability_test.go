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
	"net"
	"net/http"
	"net/url"
	"syscall"
	"testing"

	"github.com/croessner/nauthilus/v4/server/config"
	"github.com/croessner/nauthilus/v4/server/definitions"
	"github.com/croessner/nauthilus/v4/server/stats"
	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
)

// introspectionReportCase is one introspection request and the notice and count it must leave.
type introspectionReportCase struct {
	prepare     func(t *testing.T)
	form        url.Values
	name        string
	clientID    string
	secret      string
	wantOutcome string
	wantCaller  string
	wantLabel   string
	wantStatus  int
}

// TestIntrospectionReportsCallerAndOutcome pins that every introspection leaves one notice that names the calling
// client and how the introspection ended, and counts it once by client and outcome, so that an operator can tell
// which resource server saw active tokens without reading token values. Managed callers share one label through
// metricClientID, which managed_clients_test.go pins.
func TestIntrospectionReportsCallerAndOutcome(t *testing.T) {
	f := newOIDCIntrospectionTest(t)
	secrets := []string{f.accessToken, f.idToken, f.privateKeyJWTAccessToken, "user123", "jwt-user"}

	for _, tc := range introspectionReportCases(f) {
		t.Run(tc.name, func(t *testing.T) {
			if tc.prepare != nil {
				tc.prepare(t)
			}

			assertIntrospectionReport(t, f.handler, tc, secrets, func() int {
				return f.postIntrospection(t, tc.form, tc.clientID, tc.secret).Code
			})
			assert.NoError(t, f.mock.ExpectationsWereMet())
		})
	}
}

// TestPrivateKeyJWTIntrospectionReportsCaller pins the notice and count of a caller that authenticates with
// private_key_jwt, for an accepted assertion and for a replayed one.
func TestPrivateKeyJWTIntrospectionReportsCaller(t *testing.T) {
	gin.SetMode(gin.TestMode)

	fixture := newPrivateKeyJWTReplayOIDCTest(t)
	audience := fixture.issuer + oidcEndpointPathIntrospect
	assertion := signTestClientAssertionWithJWTID(t, fixture.clientKey, fixture.client.ClientID, audience, "report-jti")
	replayKey := expectedOIDCClientAssertionReplayKey(fixture.client.ClientID, audience, "report-jti")
	accessToken := fixture.issuePrivateKeyJWTAccessToken(t)
	secrets := []string{accessToken, assertion, "jwt-user"}
	caller := fixture.client.ClientID

	expectOIDCClientAssertionReplayReservation(t, fixture.mock, replayKey, true)
	fixture.mock.ExpectGet(testUserTokenEpochKey("jwt-user")).RedisNil()
	expectDeniedAccessTokenLookup(fixture.mock, accessToken)

	accepted := introspectionReportCase{wantStatus: http.StatusOK, wantOutcome: "active", wantCaller: caller, wantLabel: caller}
	assertIntrospectionReport(t, fixture.handler, accepted, secrets, func() int {
		return fixture.postPrivateKeyJWTIntrospection(t, accessToken, assertion).Code
	})

	expectOIDCClientAssertionReplayReservation(t, fixture.mock, replayKey, false)

	replayed := introspectionReportCase{
		wantStatus: http.StatusUnauthorized, wantOutcome: "invalid_client", wantCaller: caller, wantLabel: definitions.NotAvailable,
	}
	assertIntrospectionReport(t, fixture.handler, replayed, secrets, func() int {
		return fixture.postPrivateKeyJWTIntrospection(t, accessToken, assertion).Code
	})
	assert.NoError(t, fixture.mock.ExpectationsWereMet())
}

// assertIntrospectionReport runs one introspection and checks that it answered with the expected status, left
// exactly one notice with the caller and outcome and nothing of the secrets, and raised exactly one count, the
// expected one.
func assertIntrospectionReport(t *testing.T, handler *OIDCHandler, tc introspectionReportCase, secrets []string, post func() int) {
	t.Helper()

	capture := &noticeCaptureHandler{}
	handler.deps.Logger = slog.New(capture)

	vector := stats.GetMetrics().GetIdpTokenIntrospectionsTotal()
	counter := vector.WithLabelValues(tc.wantLabel, tc.wantOutcome)
	before, beforeAll := testutil.ToFloat64(counter), counterSum(t, vector)

	assert.Equal(t, tc.wantStatus, post())
	assert.Equal(t, before+1, testutil.ToFloat64(counter))
	assert.Equal(t, beforeAll+1, counterSum(t, vector))

	notices := introspectionNotices(capture)
	if !assert.Len(t, notices, 1) {
		return
	}

	notice := notices[0]

	assert.Equal(t, idpFlowIntrospect, notice.attrs["idp_flow"])
	assert.Equal(t, tc.wantCaller, notice.attrs[definitions.LogKeyOIDCCID])
	assert.Equal(t, tc.wantOutcome, notice.attrs[logKeyIntrospectionOutcome])

	for _, value := range secrets {
		assert.NotContains(t, notice.message, value)

		for key, attr := range notice.attrs {
			if key != definitions.LogKeyOIDCCID {
				assert.NotContains(t, attr, value, "notice field %s", key)
			}
		}
	}
}

// introspectionReportCases returns one request for every outcome of an introspection with a client secret.
func introspectionReportCases(f *oidcIntrospectionTest) []introspectionReportCase {
	unavailableToken := definitions.OIDCTokenPrefixAccessToken + "store-unavailable"
	unknownToken := definitions.OIDCTokenPrefixAccessToken + "revoked"
	cfg := f.handler.deps.Cfg.(*mockOIDCCfg)
	own := func(name string, form url.Values, prepare func(t *testing.T), status int, outcome string) introspectionReportCase {
		return introspectionReportCase{
			name: name, form: form, prepare: prepare, clientID: "test-client", secret: "test-secret",
			wantStatus: status, wantOutcome: outcome, wantCaller: "test-client", wantLabel: "test-client",
		}
	}
	refusedAs := func(name string, prepare func(t *testing.T), secret string) introspectionReportCase {
		refused := own(name, url.Values{"token": {f.accessToken}}, prepare, http.StatusUnauthorized, "invalid_client")
		refused.secret, refused.wantLabel = secret, definitions.NotAvailable

		return refused
	}

	return []introspectionReportCase{
		own("active", url.Values{"token": {f.accessToken}}, func(*testing.T) {
			f.expectAccessTokenValidation("user123", f.accessToken, 1)
		}, http.StatusOK, "active"),
		own("missing token", url.Values{}, nil, http.StatusOK, "missing_token"),
		own("unknown token", url.Values{"token": {unknownToken}}, func(*testing.T) {
			f.mock.ExpectGet(f.staticAccessTokenLocatorKey(unknownToken)).RedisNil()
		}, http.StatusOK, "invalid_token"),
		own("id token", url.Values{"token": {f.idToken}}, nil, http.StatusOK, "not_access_token"),
		own("token of another client", url.Values{"token": {f.privateKeyJWTAccessToken}}, func(*testing.T) {
			f.expectAccessTokenValidation("jwt-user", f.privateKeyJWTAccessToken, 1)
		}, http.StatusOK, "not_permitted"),
		own("token store unavailable", url.Values{"token": {unavailableToken}}, func(*testing.T) {
			f.mock.ExpectGet(f.staticAccessTokenLocatorKey(unavailableToken)).SetErr(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET})
		}, http.StatusServiceUnavailable, "unavailable"),
		refusedAs("wrong secret", nil, "wrong-secret"),
		refusedAs("dynamic client", func(t *testing.T) {
			cfg.clients[0].Source = config.OIDCClientSourceDCR

			t.Cleanup(func() { cfg.clients[0].Source = "" })
		}, "test-secret"),
	}
}

// counterSum returns the sum of all series of a counter vector, so that a count under an unexpected label shows.
func counterSum(t *testing.T, vector *prometheus.CounterVec) float64 {
	t.Helper()

	metrics := make(chan prometheus.Metric)

	go func() {
		vector.Collect(metrics)
		close(metrics)
	}()

	var sum float64

	for metric := range metrics {
		var sample dto.Metric
		if err := metric.Write(&sample); err != nil {
			t.Fatal(err)
		}

		sum += sample.GetCounter().GetValue()
	}

	return sum
}

// introspectionNotices returns the captured notices; an introspection writes no other record at notice level.
func introspectionNotices(capture *noticeCaptureHandler) []capturedNoticeRecord {
	var found []capturedNoticeRecord

	for _, record := range capture.records {
		if record.level == slog.LevelInfo+definitions.SlogNoticeLevelOffset {
			found = append(found, record)
		}
	}

	return found
}
