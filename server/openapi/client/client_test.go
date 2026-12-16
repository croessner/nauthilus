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

package client

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/croessner/nauthilus/v4/server/definitions"
	generatedidp "github.com/croessner/nauthilus/v4/server/openapi/generated/idp"
	management "github.com/croessner/nauthilus/v4/server/openapi/generated/management"
	"github.com/croessner/nauthilus/v4/server/openapi/requesttest"
	"github.com/croessner/nauthilus/v4/server/policy/testsupport"
)

const (
	supportedClientBaseURL                = "https://nauthilus.example.test"
	supportedClientBearerToken            = "supported-client-token"
	supportedClientBasicPassword          = "supported-client-secret"
	supportedClientBasicUser              = "supported-client"
	supportedClientBruteForceListPath     = "/api/v1/bruteforce/list"
	supportedClientCacheJobID             = "job-supported-cache"
	supportedClientCacheSession           = "supported-cache-session"
	supportedClientCacheUser              = "alice@example.test"
	supportedClientConfigSession          = "supported-config-session"
	supportedClientJobFinishedAt          = "2026-05-15T10:01:03Z"
	supportedClientJobResultCount         = "2"
	supportedClientJobStartedAt           = "2026-05-15T10:01:01Z"
	supportedClientBruteForceRuleName     = "default"
	supportedClientIPAddress              = "192.0.2.42"
	supportedClientOIDCCID                = "identity-proxy"
	supportedClientOIDCSessionID          = "session-reference-id"
	supportedClientOIDCSessionReference   = "opaque-session-reference"
	supportedClientOIDCUser               = "alice"
	supportedClientDiscoveryAuthEndpoint  = "https://idp.example.test/oidc/authorize"
	supportedClientDiscoveryIssuer        = "https://idp.example.test"
	supportedClientDiscoveryJWKSURI       = "https://idp.example.test/oidc/jwks"
	supportedClientDiscoveryTokenEndpoint = "https://idp.example.test/oidc/token"
	supportedClientOpenAPIField           = "openapi"
	supportedClientOpenAPIYAMLContentType = "application/yaml; charset=utf-8"
	supportedClientOpenAPIVersion         = "3.1.0"
)

var supportedClientOIDCAuthTime = time.Date(2026, time.May, 15, 10, 2, 0, 0, time.UTC)

func TestSupportedManagementClientEnqueuesCacheFlushWithBearerAuth(t *testing.T) {
	response := callSupportedManagementCacheFlush(t, BearerToken(supportedClientBearerToken), "Bearer "+supportedClientBearerToken)

	assertSupportedCacheFlushResponse(t, response)
}

func TestSupportedManagementClientEnqueuesCacheFlushWithBasicAuth(t *testing.T) {
	auth := BasicCredentials(supportedClientBasicUser, supportedClientBasicPassword)
	header := "Basic " + base64.StdEncoding.EncodeToString([]byte(supportedClientBasicUser+":"+supportedClientBasicPassword))

	response := callSupportedManagementCacheFlush(t, auth, header)

	assertSupportedCacheFlushResponse(t, response)
}

func TestSupportedManagementClientRejectsMissingBackchannelAuth(t *testing.T) {
	t.Run("empty bearer token", func(t *testing.T) {
		_, err := NewManagementClient(supportedClientBaseURL, BearerToken(""))
		if err == nil {
			t.Fatal("expected empty bearer token to fail")
		}
	})

	t.Run("empty basic username", func(t *testing.T) {
		_, err := NewManagementClient(supportedClientBaseURL, BasicCredentials("", supportedClientBasicPassword))
		if err == nil {
			t.Fatal("expected empty basic username to fail")
		}
	})

	t.Run("empty basic password", func(t *testing.T) {
		_, err := NewManagementClient(supportedClientBaseURL, BasicCredentials(supportedClientBasicUser, ""))
		if err == nil {
			t.Fatal("expected empty basic password to fail")
		}
	})
}

func TestSupportedPolicyClientUsesDedicatedCredentials(t *testing.T) {
	request := management.EvaluatePolicyDecisionJSONRequestBody{
		Version: management.N1,
		Target:  management.PolicyTarget{Namespace: "delivery", Action: "sign-message"},
	}
	responseBody := management.PolicyDecisionResponse{
		RequestId:  "request-client",
		DecisionId: "decision-client",
		Effect:     management.Permit,
		Status:     management.PolicyStatus{Code: "permit", Message: "permitted"},
	}
	doer := requesttest.NewClientSmokeDoer(t, requesttest.ClientSmokeRoute{
		Request: request, Response: responseBody, Method: http.MethodPost, Path: "/api/v1/policy/decisions", Status: http.StatusOK,
		Headers: map[string]string{authorizationHeader: "Bearer " + supportedClientBearerToken},
	})

	client, err := NewPolicyClient(supportedClientBaseURL, PolicyBearerToken(supportedClientBearerToken), management.WithHTTPClient(doer))
	if err != nil {
		t.Fatalf("new policy client: %v", err)
	}

	response, err := client.Evaluate(context.Background(), request)
	if err != nil {
		t.Fatalf("evaluate policy: %v", err)
	}

	if response.StatusCode() != http.StatusOK || response.JSON200 == nil || response.JSON200.Effect != management.Permit {
		t.Fatalf("Policy Evaluate response = %#v, want permit", response)
	}

	if _, err := NewPolicyClient(supportedClientBaseURL, PolicyBasicCredentials("", supportedClientBasicPassword)); err == nil {
		t.Fatal("empty dedicated Policy-Basic user was accepted")
	}
}

func TestSupportedPolicyClientPreservesOrderedRecords(t *testing.T) {
	integer := "1"
	result := "pass"
	attributes := management.PolicyValueMap{
		"chain": {Records: &[]management.PolicyRecord{{Fields: []management.PolicyRecordField{
			{Name: "result", Value: management.PolicyRecordFieldValue{String: &result}},
			{Name: "sequence", Value: management.PolicyRecordFieldValue{Integer: &integer}},
		}}}},
	}
	request := management.EvaluatePolicyDecisionJSONRequestBody{
		Version: management.N1, Target: management.PolicyTarget{Namespace: "mail", Action: "submit"},
		Attributes: &attributes,
	}
	responseBody := management.PolicyDecisionResponse{
		RequestId:  "request-record-client",
		DecisionId: "decision-record-client", Effect: management.Permit,
		Status: management.PolicyStatus{Code: "permit", Message: "permitted"},
	}
	doer := requesttest.NewClientSmokeDoer(t, requesttest.ClientSmokeRoute{
		Request: request, Response: responseBody, Method: http.MethodPost, Path: "/api/v1/policy/decisions", Status: http.StatusOK,
		Headers: map[string]string{authorizationHeader: "Bearer " + supportedClientBearerToken},
	})

	client, err := NewPolicyClient(supportedClientBaseURL, PolicyBearerToken(supportedClientBearerToken), management.WithHTTPClient(doer))
	if err != nil {
		t.Fatalf("new record Policy client: %v", err)
	}

	if _, err = client.Evaluate(context.Background(), request); err != nil {
		t.Fatalf("evaluate record Policy request: %v", err)
	}
}

func TestSupportedPolicyClientCarriesRecordResourceAndEnvironment(t *testing.T) {
	t.Parallel()

	manifestSchema := "inventory.manifest.v1"
	sequence := "1"
	carrier := "carrier.example"
	dockIP := "2001:db8::25"
	resourceType := "inventory-shipment"
	service := "warehouse"
	instance := "wh01.example.net"
	protocol := "http"
	resourceAttributes := management.PolicyValueMap{
		"inventory.manifest_schema": {String: &manifestSchema},
		"inventory.legs": {Records: &[]management.PolicyRecord{{Fields: []management.PolicyRecordField{
			{Name: "sequence", Value: management.PolicyRecordFieldValue{Integer: &sequence}},
			{Name: "carrier", Value: management.PolicyRecordFieldValue{String: &carrier}},
		}}}},
	}
	environmentAttributes := management.PolicyValueMap{
		"warehouse.dock_ip": {String: &dockIP},
	}
	request := management.EvaluatePolicyDecisionJSONRequestBody{
		Version:  management.N1,
		Target:   management.PolicyTarget{Namespace: "inventory", Action: "inspect-shipment"},
		Resource: &management.PolicyEntity{Type: &resourceType, Attributes: &resourceAttributes},
		Environment: &management.PolicyEnvironment{
			Service: &service, Instance: &instance, Protocol: &protocol, Attributes: &environmentAttributes,
		},
	}
	responseBody := management.PolicyDecisionResponse{
		RequestId:  "request-inventory-inspection",
		DecisionId: "decision-inventory-inspection", Effect: management.Permit,
		Status: management.PolicyStatus{Code: "permit", Message: "permitted"},
	}
	doer := requesttest.NewClientSmokeDoer(t, requesttest.ClientSmokeRoute{
		Request: request, Response: responseBody, Method: http.MethodPost, Path: "/api/v1/policy/decisions", Status: http.StatusOK,
		Headers: map[string]string{authorizationHeader: "Basic " + base64.StdEncoding.EncodeToString([]byte(supportedClientBasicUser+":"+supportedClientBasicPassword))},
	})

	client, err := NewPolicyClient(
		supportedClientBaseURL,
		PolicyBasicCredentials(supportedClientBasicUser, supportedClientBasicPassword),
		management.WithHTTPClient(doer),
	)
	if err != nil {
		t.Fatalf("new record Policy client: %v", err)
	}

	response, err := client.Evaluate(context.Background(), request)
	if err != nil {
		t.Fatalf("evaluate record Policy request: %v", err)
	}

	if response.StatusCode() != http.StatusOK || response.JSON200 == nil || response.JSON200.Effect != management.Permit {
		t.Fatalf("record Policy response = %#v", response)
	}
}

func TestSupportedPolicyClientCarriesCompleteTrackedRecordRequestAndDirectResponse(t *testing.T) {
	request := testsupport.TrackedRecordManagementRequest(t)
	want := testsupport.ManagementPermitResponse()
	header := "Basic " + base64.StdEncoding.EncodeToString([]byte("inventory-scanner:"+supportedClientBasicPassword))
	doer := requesttest.NewClientSmokeDoer(t, requesttest.ClientSmokeRoute{
		Request: request, Response: want, Method: http.MethodPost, Path: "/api/v1/policy/decisions", Status: http.StatusOK,
		Headers: map[string]string{authorizationHeader: header},
	})

	client, err := NewPolicyClient(
		supportedClientBaseURL,
		PolicyBasicCredentials("inventory-scanner", supportedClientBasicPassword),
		management.WithHTTPClient(doer),
	)
	if err != nil {
		t.Fatalf("new tracked record Policy client: %v", err)
	}

	response, err := client.Evaluate(context.Background(), request)
	if err != nil {
		t.Fatalf("evaluate tracked record Policy request: %v", err)
	}

	if response.StatusCode() != http.StatusOK || response.JSON200 == nil {
		t.Fatalf("tracked record Policy response = %#v, want %#v", response, want)
	}

	testsupport.AssertManagementPermitResponse(t, *response.JSON200)
}

func TestSupportedPolicyClientReturnsEffectiveRequestCorrelation(t *testing.T) {
	for _, test := range []struct {
		name              string
		responseRequestID string
		supplyRequestID   bool
	}{
		{name: "supplied request ID", responseRequestID: "caller-request", supplyRequestID: true},
		{name: "omitted request ID", responseRequestID: "generated-request"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := management.EvaluatePolicyDecisionJSONRequestBody{
				Version: management.N1, Target: management.PolicyTarget{Namespace: "mail", Action: "submit"},
			}
			if test.supplyRequestID {
				request.RequestId = &test.responseRequestID
			}

			responseBody := management.PolicyDecisionResponse{
				RequestId: test.responseRequestID, DecisionId: "decision-correlation", Effect: management.Permit,
				Status: management.PolicyStatus{Code: "permit", Message: "permitted"},
			}
			doer := requesttest.NewClientSmokeDoer(t, requesttest.ClientSmokeRoute{
				Request: request, Response: responseBody, Method: http.MethodPost, Path: "/api/v1/policy/decisions", Status: http.StatusOK,
				Headers: map[string]string{authorizationHeader: "Bearer " + supportedClientBearerToken},
			})

			client, err := NewPolicyClient(
				supportedClientBaseURL,
				PolicyBearerToken(supportedClientBearerToken),
				management.WithHTTPClient(doer),
			)
			if err != nil {
				t.Fatalf("new correlation Policy client: %v", err)
			}

			response, err := client.Evaluate(context.Background(), request)
			if err != nil {
				t.Fatalf("evaluate correlation Policy request: %v", err)
			}

			if response.JSON200 == nil || response.JSON200.RequestId != test.responseRequestID {
				t.Fatalf("Policy client request_id = %#v, want %q", response.JSON200, test.responseRequestID)
			}
		})
	}
}

func TestSupportedPolicyClientUsesDedicatedBasicCredentials(t *testing.T) {
	request := management.EvaluatePolicyDecisionJSONRequestBody{
		Version: management.N1,
		Target:  management.PolicyTarget{Namespace: "delivery", Action: "sign-message"},
	}
	responseBody := management.PolicyDecisionResponse{
		RequestId:  "request-basic-client",
		DecisionId: "decision-basic-client",
		Effect:     management.Deny,
		Status:     management.PolicyStatus{Code: "policy_denied", Message: "denied"},
	}
	header := "Basic " + base64.StdEncoding.EncodeToString([]byte(supportedClientBasicUser+":"+supportedClientBasicPassword))
	doer := requesttest.NewClientSmokeDoer(t, requesttest.ClientSmokeRoute{
		Request: request, Response: responseBody, Method: http.MethodPost, Path: "/api/v1/policy/decisions", Status: http.StatusOK,
		Headers: map[string]string{authorizationHeader: header},
	})

	client, err := NewPolicyClient(supportedClientBaseURL, PolicyBasicCredentials(supportedClientBasicUser, supportedClientBasicPassword), management.WithHTTPClient(doer))
	if err != nil {
		t.Fatalf("new Policy-Basic client: %v", err)
	}

	response, err := client.Evaluate(context.Background(), request)
	if err != nil {
		t.Fatalf("evaluate Policy-Basic request: %v", err)
	}

	if response.StatusCode() != http.StatusOK || response.JSON200 == nil || response.JSON200.Effect != management.Deny {
		t.Fatalf("Policy-Basic Evaluate response = %#v, want deny", response)
	}
}

func TestSupportedManagementClientGetsAsyncJobStatus(t *testing.T) {
	responseBody := management.AsyncJobStatusResult{
		Session:   supportedClientCacheSession,
		Object:    definitions.CatCache,
		Operation: definitions.ServFlush,
		Result: management.AsyncJobStatusPayload{
			JobId:       new(supportedClientCacheJobID),
			Status:      new(management.AsyncJobStatusDone),
			Type:        new(definitions.CatCache),
			StartedAt:   new(supportedClientJobStartedAt),
			FinishedAt:  new(supportedClientJobFinishedAt),
			ResultCount: new(supportedClientJobResultCount),
		},
	}
	doer := requesttest.NewClientSmokeDoer(t, requesttest.ClientSmokeRoute{
		Response: responseBody,
		Headers: map[string]string{
			authorizationHeader: "Bearer " + supportedClientBearerToken,
		},
		Method: http.MethodGet,
		Path:   "/api/v1/async/jobs/" + supportedClientCacheJobID,
		Status: http.StatusOK,
	})

	client, err := NewManagementClient(
		supportedClientBaseURL,
		BearerToken(supportedClientBearerToken),
		management.WithHTTPClient(doer),
	)
	if err != nil {
		t.Fatalf("create supported management client: %v", err)
	}

	response, err := client.GetAsyncJobStatus(context.Background(), supportedClientCacheJobID)
	if err != nil {
		t.Fatalf("get async job status through supported client: %v", err)
	}

	assertSupportedAsyncJobStatusResponse(t, response)
}

func TestSupportedManagementClientUsesOpenAPIExports(t *testing.T) {
	t.Run("json", func(t *testing.T) {
		client := newSupportedManagementClient(t, supportedOpenAPIJSONRoute("/api/v1/openapi.json"))

		response, err := client.GetOpenAPIJSON(context.Background())
		if err != nil {
			t.Fatalf("get management OpenAPI JSON: %v", err)
		}

		requireStatusCode(t, response, http.StatusOK)
		requireOpenAPIJSONVersion(t, response.JSON200)
	})

	t.Run("yaml", func(t *testing.T) {
		client := newSupportedManagementClient(t, supportedOpenAPIYAMLRoute(
			"/api/v1/openapi.yaml",
			"Nauthilus Management API",
		))

		requireRawDocumentResponse(t, func(ctx context.Context) (*http.Response, error) {
			return client.GetOpenAPIYAML(ctx)
		}, "openapi: "+supportedClientOpenAPIVersion)
	})
}

func TestSupportedManagementClientUsesCacheOperations(t *testing.T) {
	requestBody := management.FlushUserCacheJSONRequestBody{User: supportedClientCacheUser}
	responseBody := management.CacheFlushResult{
		Session:   supportedClientCacheSession,
		Object:    definitions.CatCache,
		Operation: definitions.ServFlush,
		Result: management.CacheFlushPayload{
			Status: new("flushed"),
			User:   new(supportedClientCacheUser),
		},
	}
	client := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Request:  requestBody,
		Response: responseBody,
		Method:   http.MethodDelete,
		Path:     "/api/v1/cache/flush",
		Status:   http.StatusOK,
	})

	response, err := client.FlushUserCache(context.Background(), requestBody)
	if err != nil {
		t.Fatalf("flush user cache through supported client: %v", err)
	}

	requireCacheFlushResult(t, response)
}

func TestSupportedManagementClientListsBruteForceEntries(t *testing.T) {
	client := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Response: supportedBruteForceListResult(),
		Method:   http.MethodGet,
		Path:     supportedClientBruteForceListPath,
		Status:   http.StatusOK,
	})

	response, err := client.ListBruteForceEntries(context.Background())
	if err != nil {
		t.Fatalf("list brute-force entries through supported client: %v", err)
	}

	requireBruteForceListResult(t, response.StatusCode(), response.JSON200)
}

func TestSupportedManagementClientListsFilteredBruteForceEntries(t *testing.T) {
	requestBody := supportedBruteForceFilterRequest()
	client := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Request:  requestBody,
		Response: supportedBruteForceListResult(),
		Method:   http.MethodPost,
		Path:     supportedClientBruteForceListPath,
		Status:   http.StatusOK,
	})

	response, err := client.ListFilteredBruteForceEntries(context.Background(), requestBody)
	if err != nil {
		t.Fatalf("list filtered brute-force entries through supported client: %v", err)
	}

	requireBruteForceListResult(t, response.StatusCode(), response.JSON200)
}

func TestSupportedManagementClientFlushesBruteForceRule(t *testing.T) {
	requestBody := supportedBruteForceFlushRequest()
	client := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Request:  requestBody,
		Response: supportedBruteForceFlushResult(),
		Method:   http.MethodDelete,
		Path:     "/api/v1/bruteforce/flush",
		Status:   http.StatusOK,
	})

	response, err := client.FlushBruteForceRule(context.Background(), requestBody)
	if err != nil {
		t.Fatalf("flush brute-force rule through supported client: %v", err)
	}

	requireBruteForceFlushResult(t, response)
}

func TestSupportedManagementClientEnqueuesBruteForceRuleFlush(t *testing.T) {
	requestBody := supportedBruteForceFlushRequest()
	client := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Request:  requestBody,
		Response: supportedAsyncAccepted(definitions.CatBruteForce),
		Method:   http.MethodDelete,
		Path:     "/api/v1/bruteforce/flush/async",
		Status:   http.StatusAccepted,
	})

	response, err := client.EnqueueBruteForceRuleFlush(context.Background(), requestBody)
	if err != nil {
		t.Fatalf("enqueue brute-force flush through supported client: %v", err)
	}

	requireStatusCode(t, response, http.StatusAccepted)
}

func TestSupportedManagementClientListsOIDCSessions(t *testing.T) {
	client := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Response: management.OIDCSessions{
			Sessions: []management.OIDCSessionSummary{
				{
					Id:       supportedClientOIDCSessionID,
					Tenant:   "default",
					ClientId: supportedClientOIDCCID,
					UserId:   supportedClientOIDCUser,
					AuthTime: supportedClientOIDCAuthTime,
				},
			},
		},
		Method: http.MethodGet,
		Path:   supportedOIDCSessionsPath(),
		Status: http.StatusOK,
	})

	response, err := client.ListOIDCSessions(context.Background(), supportedClientOIDCUser, nil)
	if err != nil {
		t.Fatalf("list OIDC sessions through supported client: %v", err)
	}

	requireStatusCode(t, response, http.StatusOK)
	requireOIDCSession(t, response)
}

func TestSupportedManagementClientReadsConfigStatus(t *testing.T) {
	last := supportedConfigReport(management.ConfigReportOutcomeApplied)
	client := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Response: management.ConfigStatus{Generation: last.Generation, LastReload: &last},
		Method:   http.MethodGet,
		Path:     "/api/v1/config/status",
		Status:   http.StatusOK,
	})

	response, err := client.GetConfigStatus(context.Background())
	if err != nil {
		t.Fatalf("read the configuration status through supported client: %v", err)
	}

	requireStatusCode(t, response, http.StatusOK)

	if response.JSON200 == nil || response.JSON200.LastReload == nil ||
		response.JSON200.LastReload.Outcome != management.ConfigReportOutcomeApplied {
		t.Fatalf("configuration status = %+v, want the applied last reload", response.JSON200)
	}
}

func TestSupportedManagementClientCarriesConfigReportsOfEveryStatus(t *testing.T) {
	tests := []struct {
		outcome management.ConfigReportOutcome
		status  int
	}{
		{outcome: management.ConfigReportOutcomeApplied, status: http.StatusOK},
		{outcome: management.ConfigReportOutcomeRestartRequired, status: http.StatusConflict},
		{outcome: management.ConfigReportOutcomeRejected, status: http.StatusUnprocessableEntity},
	}

	for _, test := range tests {
		t.Run(string(test.outcome), func(t *testing.T) {
			route := requesttest.ClientSmokeRoute{
				Response: supportedConfigReport(test.outcome), Method: http.MethodPost, Status: test.status,
			}

			route.Path = "/api/v1/config/reload"

			reloaded, err := newSupportedManagementClient(t, route).ReloadConfig(context.Background())
			if err != nil {
				t.Fatalf("reload the configuration through supported client: %v", err)
			}

			route.Path = "/api/v1/config/validate"

			validated, err := newSupportedManagementClient(t, route).ValidateConfig(context.Background())
			if err != nil {
				t.Fatalf("validate the configuration through supported client: %v", err)
			}

			reports := map[int][]*management.ConfigReport{
				http.StatusOK:                  {reloaded.JSON200, validated.JSON200},
				http.StatusConflict:            {reloaded.JSON409, validated.JSON409},
				http.StatusUnprocessableEntity: {reloaded.JSON422, validated.JSON422},
			}

			for _, report := range reports[test.status] {
				if report == nil || report.Outcome != test.outcome {
					t.Fatalf("report under status %d = %+v, want outcome %q", test.status, report, test.outcome)
				}
			}
		})
	}
}

// supportedConfigReport returns a configuration report with the given outcome.
func supportedConfigReport(outcome management.ConfigReportOutcome) management.ConfigReport {
	return management.ConfigReport{
		Outcome:         outcome,
		Generation:      3,
		StartedAt:       supportedClientOIDCAuthTime,
		DurationSeconds: 0.25,
		RestartClasses:  []string{},
		Errors:          &[]string{},
	}
}

func TestSupportedManagementClientDeletesOIDCSessions(t *testing.T) {
	client := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Method: http.MethodDelete,
		Path:   supportedOIDCSessionsPath(),
		Status: http.StatusNoContent,
	})

	response, err := client.DeleteOIDCSessions(context.Background(), supportedClientOIDCUser, nil)
	if err != nil {
		t.Fatalf("delete OIDC sessions through supported client: %v", err)
	}

	requireStatusCode(t, response, http.StatusNoContent)
}

func TestSupportedManagementClientDeletesOIDCSession(t *testing.T) {
	client := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Method: http.MethodDelete,
		Path:   supportedOIDCSessionPath(),
		Status: http.StatusNoContent,
	})

	response, err := client.DeleteOIDCSession(
		context.Background(),
		supportedClientOIDCUser,
		supportedClientOIDCSessionReference,
		nil,
	)
	if err != nil {
		t.Fatalf("delete OIDC session through supported client: %v", err)
	}

	requireStatusCode(t, response, http.StatusNoContent)
}

func TestSupportedIDPDiscoveryClientGetsOIDCDiscovery(t *testing.T) {
	discovery := generatedidp.OIDCDiscovery{
		AuthorizationEndpoint: supportedClientDiscoveryAuthEndpoint,
		Issuer:                supportedClientDiscoveryIssuer,
		JwksUri:               supportedClientDiscoveryJWKSURI,
		TokenEndpoint:         supportedClientDiscoveryTokenEndpoint,
	}
	doer := requesttest.NewClientSmokeDoer(t, requesttest.ClientSmokeRoute{
		Response: discovery,
		Method:   http.MethodGet,
		Path:     "/.well-known/openid-configuration",
		Status:   http.StatusOK,
	})

	client, err := NewIDPDiscoveryClient(supportedClientBaseURL, generatedidp.WithHTTPClient(doer))
	if err != nil {
		t.Fatalf("create supported IDP discovery client: %v", err)
	}

	response, err := client.GetOIDCDiscovery(context.Background())
	if err != nil {
		t.Fatalf("get OIDC discovery through supported client: %v", err)
	}

	assertSupportedDiscoveryResponse(t, response)
}

func TestSupportedIDPDiscoveryClientUsesPublicDocuments(t *testing.T) {
	t.Run("openapi json", func(t *testing.T) {
		client := newSupportedIDPDiscoveryClient(t, supportedOpenAPIJSONRoute("/.well-known/openapi.json"))

		response, err := client.GetPublicOpenAPIJSON(context.Background())
		if err != nil {
			t.Fatalf("get public IDP OpenAPI JSON: %v", err)
		}

		requireStatusCode(t, response, http.StatusOK)
		requireOpenAPIJSONVersion(t, response.JSON200)
	})

	t.Run("openapi yaml", func(t *testing.T) {
		client := newSupportedIDPDiscoveryClient(t, supportedOpenAPIYAMLRoute(
			"/.well-known/openapi.yaml",
			"Nauthilus IdP API",
		))

		requireRawDocumentResponse(t, func(ctx context.Context) (*http.Response, error) {
			return client.GetPublicOpenAPIYAML(ctx)
		}, "Nauthilus IdP API")
	})
}

func TestSupportedIDPDiscoveryClientGetsJWKSAndSAMLMetadata(t *testing.T) {
	t.Run("jwks", func(t *testing.T) {
		client := newSupportedIDPDiscoveryClient(t, requesttest.ClientSmokeRoute{
			Response: generatedidp.JWKS{Keys: []map[string]any{{"kid": "supported-key"}}},
			Method:   http.MethodGet,
			Path:     "/oidc/jwks",
			Status:   http.StatusOK,
		})

		response, err := client.GetOIDCJWKS(context.Background())
		if err != nil {
			t.Fatalf("get OIDC JWKS through supported client: %v", err)
		}

		requireStatusCode(t, response, http.StatusOK)
		requireJWKSResponse(t, response)
	})

	t.Run("saml metadata", func(t *testing.T) {
		client := newSupportedIDPDiscoveryClient(t, supportedRawDocumentRoute(
			"/saml/metadata",
			"application/samlmetadata+xml; charset=utf-8",
			`<EntityDescriptor entityID="https://idp.example.test/saml/metadata"></EntityDescriptor>`,
		))

		requireRawDocumentResponse(t, func(ctx context.Context) (*http.Response, error) {
			return client.GetSAMLMetadata(ctx)
		}, "EntityDescriptor")
	})
}

func newSupportedManagementClient(t testing.TB, route requesttest.ClientSmokeRoute) *ManagementClient {
	t.Helper()

	if route.Headers == nil {
		route.Headers = make(map[string]string)
	}

	route.Headers[authorizationHeader] = "Bearer " + supportedClientBearerToken

	doer := requesttest.NewClientSmokeDoer(t, route)

	client, err := NewManagementClient(
		supportedClientBaseURL,
		BearerToken(supportedClientBearerToken),
		management.WithHTTPClient(doer),
	)
	if err != nil {
		t.Fatalf("create supported management client: %v", err)
	}

	return client
}

func newSupportedIDPDiscoveryClient(t testing.TB, route requesttest.ClientSmokeRoute) *IDPDiscoveryClient {
	t.Helper()

	doer := requesttest.NewClientSmokeDoer(t, route)

	client, err := NewIDPDiscoveryClient(supportedClientBaseURL, generatedidp.WithHTTPClient(doer))
	if err != nil {
		t.Fatalf("create supported IDP discovery client: %v", err)
	}

	return client
}

func supportedOpenAPIJSONRoute(path string) requesttest.ClientSmokeRoute {
	return requesttest.ClientSmokeRoute{
		Response: map[string]any{
			supportedClientOpenAPIField: supportedClientOpenAPIVersion,
		},
		Method: http.MethodGet,
		Path:   path,
		Status: http.StatusOK,
	}
}

func supportedOpenAPIYAMLRoute(path string, title string) requesttest.ClientSmokeRoute {
	body := "openapi: " + supportedClientOpenAPIVersion + "\ninfo:\n  title: " + title + "\n"

	return supportedRawDocumentRoute(path, supportedClientOpenAPIYAMLContentType, body)
}

func supportedRawDocumentRoute(path string, contentType string, body string) requesttest.ClientSmokeRoute {
	return requesttest.ClientSmokeRoute{
		ResponseBody: []byte(body),
		ContentType:  contentType,
		Method:       http.MethodGet,
		Path:         path,
		Status:       http.StatusOK,
	}
}

func supportedOIDCSessionsPath() string {
	return "/api/v1/oidc/sessions/" + supportedClientOIDCUser
}

func supportedOIDCSessionPath() string {
	return supportedOIDCSessionsPath() + "/" + supportedClientOIDCSessionReference
}

func callSupportedManagementCacheFlush(
	t testing.TB,
	auth BackchannelAuth,
	expectedAuthorizationHeader string,
) *management.EnqueueUserCacheFlushResponse {
	t.Helper()

	requestBody := management.EnqueueUserCacheFlushJSONRequestBody{User: supportedClientCacheUser}
	responseBody := supportedAsyncAccepted(definitions.CatCache)
	doer := requesttest.NewClientSmokeDoer(t, requesttest.ClientSmokeRoute{
		Request:  requestBody,
		Response: responseBody,
		Headers: map[string]string{
			authorizationHeader: expectedAuthorizationHeader,
		},
		Method: http.MethodDelete,
		Path:   "/api/v1/cache/flush/async",
		Status: http.StatusAccepted,
	})

	client, err := NewManagementClient(supportedClientBaseURL, auth, management.WithHTTPClient(doer))
	if err != nil {
		t.Fatalf("create supported management client: %v", err)
	}

	response, err := client.EnqueueUserCacheFlush(context.Background(), requestBody)
	if err != nil {
		t.Fatalf("enqueue cache flush through supported client: %v", err)
	}

	return response
}

func supportedAsyncAccepted(object string) management.AsyncAccepted {
	return management.AsyncAccepted{
		Session:   supportedClientCacheSession,
		Object:    object,
		Operation: definitions.ServFlush,
		Result: management.AsyncAcceptedPayload{
			JobId:  supportedClientCacheJobID,
			Status: management.AsyncAcceptedStatusQueued,
		},
	}
}

func supportedBruteForceFilterRequest() management.BruteForceFilterRequest {
	accounts := []string{supportedClientCacheUser}
	ipAddresses := []string{supportedClientIPAddress}

	return management.BruteForceFilterRequest{
		Accounts:    &accounts,
		IpAddresses: &ipAddresses,
	}
}

func supportedBruteForceFlushRequest() management.BruteForceFlushRequest {
	return management.BruteForceFlushRequest{
		IpAddress: supportedClientIPAddress,
		OidcCid:   new(supportedClientOIDCCID),
		Protocol:  new(definitions.ProtoOIDC),
		RuleName:  supportedClientBruteForceRuleName,
	}
}

func supportedBruteForceListResult() management.BruteForceListResult {
	return management.BruteForceListResult{
		Session:   supportedClientCacheSession,
		Object:    definitions.CatBruteForce,
		Operation: definitions.ServList,
		Result: []any{
			map[string]any{
				"account":    supportedClientCacheUser,
				"ip_address": supportedClientIPAddress,
				"rule_name":  supportedClientBruteForceRuleName,
			},
		},
	}
}

func supportedBruteForceFlushResult() management.BruteForceFlushResult {
	return management.BruteForceFlushResult{
		Session:   supportedClientCacheSession,
		Object:    definitions.CatBruteForce,
		Operation: definitions.ServFlush,
		Result: management.BruteForceFlushPayload{
			IpAddress: new(supportedClientIPAddress),
			RuleName:  new(supportedClientBruteForceRuleName),
			Status:    new("flushed"),
		},
	}
}

func assertSupportedCacheFlushResponse(t testing.TB, response *management.EnqueueUserCacheFlushResponse) {
	t.Helper()

	if response.StatusCode() != http.StatusAccepted {
		t.Fatalf("status code = %d, want %d", response.StatusCode(), http.StatusAccepted)
	}

	if response.JSON202 == nil {
		t.Fatal("JSON202 response missing")
	}

	if response.JSON202.Session != supportedClientCacheSession {
		t.Fatalf("session = %q, want %q", response.JSON202.Session, supportedClientCacheSession)
	}

	if response.JSON202.Object != definitions.CatCache {
		t.Fatalf("object = %q, want %q", response.JSON202.Object, definitions.CatCache)
	}

	if response.JSON202.Operation != definitions.ServFlush {
		t.Fatalf("operation = %q, want %q", response.JSON202.Operation, definitions.ServFlush)
	}

	if response.JSON202.Result.JobId != supportedClientCacheJobID {
		t.Fatalf("jobId = %q, want %q", response.JSON202.Result.JobId, supportedClientCacheJobID)
	}

	if response.JSON202.Result.Status != management.AsyncAcceptedStatusQueued {
		t.Fatalf("status = %q, want %q", response.JSON202.Result.Status, management.AsyncAcceptedStatusQueued)
	}
}

func assertSupportedAsyncJobStatusResponse(t testing.TB, response *management.GetAsyncJobStatusResponse) {
	t.Helper()

	if response.StatusCode() != http.StatusOK {
		t.Fatalf("status code = %d, want %d", response.StatusCode(), http.StatusOK)
	}

	if response.JSON200 == nil {
		t.Fatal("JSON200 response missing")
	}

	if response.JSON200.Session != supportedClientCacheSession {
		t.Fatalf("session = %q, want %q", response.JSON200.Session, supportedClientCacheSession)
	}

	if response.JSON200.Object != definitions.CatCache {
		t.Fatalf("object = %q, want %q", response.JSON200.Object, definitions.CatCache)
	}

	if response.JSON200.Operation != definitions.ServFlush {
		t.Fatalf("operation = %q, want %q", response.JSON200.Operation, definitions.ServFlush)
	}

	requireStringPointer(t, "jobId", response.JSON200.Result.JobId, supportedClientCacheJobID)
	requireJobStatusPointer(t, "status", response.JSON200.Result.Status, management.AsyncJobStatusDone)
	requireStringPointer(t, "result count", response.JSON200.Result.ResultCount, supportedClientJobResultCount)
}

func assertSupportedDiscoveryResponse(t testing.TB, response *generatedidp.GetOIDCDiscoveryResponse) {
	t.Helper()

	if response.StatusCode() != http.StatusOK {
		t.Fatalf("status code = %d, want %d", response.StatusCode(), http.StatusOK)
	}

	if response.JSON200 == nil {
		t.Fatal("JSON200 response missing")
	}

	if response.JSON200.Issuer != supportedClientDiscoveryIssuer {
		t.Fatalf("issuer = %q, want %q", response.JSON200.Issuer, supportedClientDiscoveryIssuer)
	}

	if response.JSON200.AuthorizationEndpoint != supportedClientDiscoveryAuthEndpoint {
		t.Fatalf("authorization endpoint = %q, want %q", response.JSON200.AuthorizationEndpoint, supportedClientDiscoveryAuthEndpoint)
	}

	if response.JSON200.TokenEndpoint != supportedClientDiscoveryTokenEndpoint {
		t.Fatalf("token endpoint = %q, want %q", response.JSON200.TokenEndpoint, supportedClientDiscoveryTokenEndpoint)
	}

	if response.JSON200.JwksUri != supportedClientDiscoveryJWKSURI {
		t.Fatalf("jwks uri = %q, want %q", response.JSON200.JwksUri, supportedClientDiscoveryJWKSURI)
	}
}

type statusCoder interface {
	StatusCode() int
}

func requireStatusCode(t testing.TB, response statusCoder, want int) {
	t.Helper()

	if response.StatusCode() != want {
		t.Fatalf("status code = %d, want %d", response.StatusCode(), want)
	}
}

func requireHTTPStatusCode(t testing.TB, response *http.Response, want int) {
	t.Helper()

	if response.StatusCode != want {
		t.Fatalf("status code = %d, want %d", response.StatusCode, want)
	}
}

func requireRawBodyContains(t testing.TB, body io.Reader, want string) {
	t.Helper()

	content, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("read raw response body: %v", err)
	}

	if !strings.Contains(string(content), want) {
		t.Fatalf("response body does not contain %q: %q", want, string(content))
	}
}

func requireRawDocumentResponse(
	t testing.TB,
	call func(context.Context) (*http.Response, error),
	want string,
) {
	t.Helper()

	response, err := call(context.Background())
	if err != nil {
		t.Fatalf("get raw document through supported client: %v", err)
	}

	defer func() { _ = response.Body.Close() }()

	requireHTTPStatusCode(t, response, http.StatusOK)
	requireRawBodyContains(t, response.Body, want)
}

func requireOpenAPIJSONVersion(t testing.TB, document *map[string]any) {
	t.Helper()

	if document == nil {
		t.Fatal("JSON200 response missing")

		return
	}

	if (*document)[supportedClientOpenAPIField] != supportedClientOpenAPIVersion {
		t.Fatalf(
			"openapi version = %#v, want %s",
			(*document)[supportedClientOpenAPIField],
			supportedClientOpenAPIVersion,
		)
	}
}

func requireBruteForceListResult(t testing.TB, statusCode int, result *management.BruteForceListResult) {
	t.Helper()

	if statusCode != http.StatusOK {
		t.Fatalf("status code = %d, want %d", statusCode, http.StatusOK)
	}

	if result == nil {
		t.Fatal("JSON200 response missing")

		return
	}

	if result.Object != definitions.CatBruteForce {
		t.Fatalf("object = %q, want %q", result.Object, definitions.CatBruteForce)
	}

	if len(result.Result) != 1 {
		t.Fatalf("result length = %d, want 1", len(result.Result))
	}
}

func requireBruteForceFlushResult(t testing.TB, response *management.FlushBruteForceRuleResponse) {
	t.Helper()

	requireStatusCode(t, response, http.StatusOK)

	if response.JSON200 == nil {
		t.Fatal("JSON200 response missing")

		return
	}

	if response.JSON200.Object != definitions.CatBruteForce {
		t.Fatalf("object = %q, want %q", response.JSON200.Object, definitions.CatBruteForce)
	}

	requireStringPointer(t, "rule name", response.JSON200.Result.RuleName, supportedClientBruteForceRuleName)
}

func requireCacheFlushResult(t testing.TB, response *management.FlushUserCacheResponse) {
	t.Helper()

	requireStatusCode(t, response, http.StatusOK)

	if response.JSON200 == nil {
		t.Fatal("JSON200 response missing")

		return
	}

	requireStringPointer(t, "cache user", response.JSON200.Result.User, supportedClientCacheUser)
}

func requireOIDCSession(t testing.TB, response *management.ListOIDCSessionsResponse) {
	t.Helper()

	if response.JSON200 == nil {
		t.Fatal("JSON200 response missing")

		return
	}

	if len(response.JSON200.Sessions) != 1 {
		t.Fatalf("sessions length = %d, want 1", len(response.JSON200.Sessions))
	}

	session := response.JSON200.Sessions[0]

	if session.Id != supportedClientOIDCSessionID {
		t.Fatalf("session id = %q, want %q", session.Id, supportedClientOIDCSessionID)
	}

	if session.ClientId != supportedClientOIDCCID {
		t.Fatalf("client id = %q, want %q", session.ClientId, supportedClientOIDCCID)
	}

	if session.UserId != supportedClientOIDCUser {
		t.Fatalf("user id = %q, want %q", session.UserId, supportedClientOIDCUser)
	}
}

func requireJWKSResponse(t testing.TB, response *generatedidp.GetOIDCJWKSResponse) {
	t.Helper()

	if response.JSON200 == nil {
		t.Fatal("JSON200 response missing")

		return
	}

	if len(response.JSON200.Keys) != 1 {
		t.Fatalf("JWKS key count = %d, want 1", len(response.JSON200.Keys))
	}
}

func requireStringPointer(t testing.TB, field string, got *string, want string) {
	t.Helper()

	if got == nil {
		t.Fatalf("%s is nil, want %q", field, want)

		return
	}

	if *got != want {
		t.Fatalf("%s = %q, want %q", field, *got, want)
	}
}

func requireJobStatusPointer(
	t testing.TB,
	field string,
	got *management.AsyncJobStatusPayloadStatus,
	want management.AsyncJobStatusPayloadStatus,
) {
	t.Helper()

	if got == nil {
		t.Fatalf("%s is nil, want %q", field, want)

		return
	}

	if *got != want {
		t.Fatalf("%s = %q, want %q", field, *got, want)
	}
}

const (
	oidcClientTestID         = "app-one"
	oidcClientTestCollection = "/api/v1/identity/oidc/clients"
	oidcClientTestPath       = oidcClientTestCollection + "/" + oidcClientTestID
	oidcClientTestTag        = `"7"`
	oidcClientTestSecret     = "generated-once"
	oidcClientTestProblem    = "urn:nauthilus:problem:revision-mismatch"
)

// oidcClientRoute returns a supported client whose server answers exactly one client operation.
func oidcClientRoute(t *testing.T, method, path string, status int, response any, headers map[string]string) *ManagementClient {
	t.Helper()

	return newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Method: method, Path: path, Status: status, Response: response, Headers: headers,
	})
}

// storedOIDCClient returns the managed test client as the server answers it, with or without a secret.
func storedOIDCClient(withSecret bool) management.OIDCClient {
	stored := management.OIDCClient{ClientId: oidcClientTestID, Source: management.OIDCClientSourceManaged}
	if withSecret {
		stored.ClientSecret = new(oidcClientTestSecret)
	}

	return stored
}

// TestSupportedManagementClientReadsOIDCClients sends the reads of the client API through the supported
// client: the paths it builds and the answers it parses.
func TestSupportedManagementClientReadsOIDCClients(t *testing.T) {
	ctx := context.Background()

	listed, err := oidcClientRoute(t, http.MethodGet, oidcClientTestCollection, http.StatusOK,
		management.OIDCClientList{Clients: []management.OIDCClient{storedOIDCClient(false)}}, nil).ListOIDCClients(ctx, nil)
	if err != nil || listed.JSON200 == nil || len(listed.JSON200.Clients) != 1 {
		t.Fatalf("list = %+v, %v", listed, err)
	}

	read, err := oidcClientRoute(t, http.MethodGet, oidcClientTestPath, http.StatusOK, storedOIDCClient(false), nil).
		GetOIDCClient(ctx, oidcClientTestID, nil)
	if err != nil || read.JSON200 == nil || read.JSON200.ClientId != oidcClientTestID {
		t.Fatalf("read = %+v, %v", read, err)
	}
}

// TestSupportedManagementClientWritesOIDCClients sends create, replace and the secret operation through the
// supported client: the If-Match header of a replace, and the secret an answer carries once.
func TestSupportedManagementClientWritesOIDCClients(t *testing.T) {
	ctx := context.Background()
	conditional := map[string]string{"If-Match": oidcClientTestTag}
	body := management.OIDCClientWrite{ClientId: new(oidcClientTestID), RedirectUris: &[]string{"https://app.example.test/callback"}}

	created, err := oidcClientRoute(t, http.MethodPost, oidcClientTestCollection, http.StatusCreated, storedOIDCClient(true), nil).
		CreateOIDCClient(ctx, nil, body)
	if err != nil || created.JSON201 == nil || created.JSON201.ClientSecret == nil || *created.JSON201.ClientSecret != oidcClientTestSecret {
		t.Fatalf("create = %+v, %v", created, err)
	}

	replaced, err := oidcClientRoute(t, http.MethodPut, oidcClientTestPath, http.StatusOK, storedOIDCClient(false), conditional).
		ReplaceOIDCClient(ctx, oidcClientTestID, &management.ReplaceOIDCClientParams{IfMatch: oidcClientTestTag}, body)
	if err != nil || replaced.JSON200 == nil {
		t.Fatalf("replace = %+v, %v", replaced, err)
	}

	rotated, err := oidcClientRoute(t, http.MethodPost, oidcClientTestPath+"/secret", http.StatusOK, storedOIDCClient(true), nil).
		SetOIDCClientSecret(ctx, oidcClientTestID, nil, management.OIDCClientSecret{})
	if err != nil || rotated.JSON200 == nil || rotated.JSON200.ClientSecret == nil {
		t.Fatalf("secret = %+v, %v", rotated, err)
	}
}

// TestSupportedManagementClientRollsBackOIDCClients reads the history of a client through the supported client
// and rolls it back to a listed revision with the If-Match header.
func TestSupportedManagementClientRollsBackOIDCClients(t *testing.T) {
	ctx := context.Background()
	conditional := map[string]string{"If-Match": oidcClientTestTag}

	history, err := oidcClientRoute(t, http.MethodGet, oidcClientTestPath+"/history", http.StatusOK, management.OIDCClientHistory{
		ClientId: oidcClientTestID,
		Versions: []management.OIDCClientVersion{{Revision: 7, Operation: management.OIDCClientVersionOperationCreate}},
	}, nil).GetOIDCClientHistory(ctx, oidcClientTestID, nil)
	if err != nil || history.JSON200 == nil || len(history.JSON200.Versions) != 1 || history.JSON200.Versions[0].Revision != 7 {
		t.Fatalf("history = %+v, %v", history, err)
	}

	rolled, err := oidcClientRoute(t, http.MethodPost, oidcClientTestPath+"/rollback", http.StatusOK, storedOIDCClient(false), conditional).
		RollbackOIDCClient(ctx, oidcClientTestID, &management.RollbackOIDCClientParams{IfMatch: oidcClientTestTag},
			management.OIDCClientRollback{Revision: 7})
	if err != nil || rolled.JSON200 == nil {
		t.Fatalf("rollback = %+v, %v", rolled, err)
	}
}

// TestSupportedManagementClientDeletesOIDCClients sends a delete through the supported client and parses both
// of its answers: the revision of the store, and the problem of a revision that is no longer current.
func TestSupportedManagementClientDeletesOIDCClients(t *testing.T) {
	ctx := context.Background()
	params := &management.DeleteOIDCClientParams{IfMatch: oidcClientTestTag}

	deleted, err := oidcClientRoute(t, http.MethodDelete, oidcClientTestPath, http.StatusOK,
		management.OIDCClientDeleted{Revision: 9}, map[string]string{"If-Match": oidcClientTestTag}).
		DeleteOIDCClient(ctx, oidcClientTestID, params)
	if err != nil || deleted.JSON200 == nil || deleted.JSON200.Revision != 9 {
		t.Fatalf("delete = %+v, %v", deleted, err)
	}

	refused, err := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Method: http.MethodDelete, Path: oidcClientTestPath, Status: http.StatusPreconditionFailed, ContentType: "application/problem+json",
		Response: management.Problem{Type: oidcClientTestProblem, Title: "The client changed", Status: http.StatusPreconditionFailed},
	}).DeleteOIDCClient(ctx, oidcClientTestID, params)
	if err != nil || refused.ApplicationproblemJSON412 == nil || refused.ApplicationproblemJSON412.Type != oidcClientTestProblem {
		t.Fatalf("problem = %+v, %v", refused, err)
	}
}

// TestSupportedManagementClientMovesOIDCClientDocuments sends an export and an import through the supported
// client and parses the document, the report, and the problem of an import that did not finish, which
// carries its report.
func TestSupportedManagementClientMovesOIDCClientDocuments(t *testing.T) {
	ctx := context.Background()
	exportPath, importPath := oidcClientTestCollection+"-export", oidcClientTestCollection+"-import"

	var document management.OIDCClientDocument

	document.Identity.Oidc.Clients = []management.OIDCClientDocumentEntry{{ClientId: oidcClientTestID}}

	exported, err := oidcClientRoute(t, http.MethodGet, exportPath, http.StatusOK, document, nil).ExportOIDCClients(ctx, nil)
	if err != nil || exported.JSON200 == nil || len(exported.JSON200.Identity.Oidc.Clients) != 1 {
		t.Fatalf("export = %+v, %v", exported, err)
	}

	report := management.OIDCClientImportReport{Complete: true, Revision: 9}
	report.Summary.Created = 1

	imported, err := oidcClientRoute(t, http.MethodPost, importPath, http.StatusOK, report, nil).
		ImportOIDCClients(ctx, &management.ImportOIDCClientsParams{Prune: new(true)}, document)
	if err != nil || imported.JSON200 == nil || imported.JSON200.Summary.Created != 1 || imported.JSON200.Revision != 9 {
		t.Fatalf("import = %+v, %v", imported, err)
	}

	incomplete := management.OIDCClientImportIncomplete{
		Type: "urn:nauthilus:problem:import-incomplete", Title: "The import is incomplete", Status: http.StatusConflict,
	}
	incomplete.Summary.Failed = 1

	stopped, err := newSupportedManagementClient(t, requesttest.ClientSmokeRoute{
		Method: http.MethodPost, Path: importPath, Status: http.StatusConflict, ContentType: "application/problem+json", Response: incomplete,
	}).ImportOIDCClients(ctx, nil, document)
	if err != nil || stopped.ApplicationproblemJSON409 == nil || stopped.ApplicationproblemJSON409.Summary.Failed != 1 ||
		stopped.ApplicationproblemJSON409.Complete {
		t.Fatalf("incomplete import = %+v, %v", stopped, err)
	}
}

const (
	samlTestEntityID   = "https://sp.example.test/saml/metadata"
	samlTestCollection = "/api/v1/identity/saml/service-providers"
	samlTestOne        = "/api/v1/identity/saml/service-provider"
)

// entityIDOf returns a request editor that records the entity_id query of the request it edits.
func entityIDOf(seen *string) management.RequestEditorFn {
	return func(_ context.Context, request *http.Request) error {
		*seen = request.URL.Query().Get("entity_id")

		return nil
	}
}

// TestSupportedManagementClientServesSAMLServiceProviders sends every operation on one service provider through
// the supported client: the entity ID goes into the query, the answers are parsed.
func TestSupportedManagementClientServesSAMLServiceProviders(t *testing.T) {
	ctx := context.Background()
	stored := management.SAMLServiceProvider{EntityId: samlTestEntityID, Source: management.SAMLServiceProviderSourceManaged}
	body := management.SAMLServiceProviderSettings{EntityId: new(samlTestEntityID), AcsUrl: new("https://sp.example.test/saml/acs")}
	conditional := map[string]string{"If-Match": oidcClientTestTag}

	var seen string

	read, err := oidcClientRoute(t, http.MethodGet, samlTestOne, http.StatusOK, stored, nil).
		GetSAMLServiceProvider(ctx, &management.GetSAMLServiceProviderParams{EntityId: samlTestEntityID}, entityIDOf(&seen))
	if err != nil || read.JSON200 == nil || seen != samlTestEntityID {
		t.Fatalf("read = %+v, %v, entity_id %q", read, err, seen)
	}

	replaced, err := oidcClientRoute(t, http.MethodPut, samlTestOne, http.StatusOK, stored, conditional).ReplaceSAMLServiceProvider(ctx,
		&management.ReplaceSAMLServiceProviderParams{EntityId: samlTestEntityID, IfMatch: oidcClientTestTag}, body)
	if err != nil || replaced.JSON200 == nil {
		t.Fatalf("replace = %+v, %v", replaced, err)
	}

	deleted, err := oidcClientRoute(t, http.MethodDelete, samlTestOne, http.StatusOK, management.OIDCClientDeleted{Revision: 9}, conditional).
		DeleteSAMLServiceProvider(ctx, &management.DeleteSAMLServiceProviderParams{EntityId: samlTestEntityID, IfMatch: oidcClientTestTag})
	if err != nil || deleted.JSON200 == nil || deleted.JSON200.Revision != 9 {
		t.Fatalf("delete = %+v, %v", deleted, err)
	}
}

// TestSupportedManagementClientRestoresSAMLServiceProviders sends the history and a rollback of one service
// provider through the supported client.
func TestSupportedManagementClientRestoresSAMLServiceProviders(t *testing.T) {
	ctx := context.Background()
	stored := management.SAMLServiceProvider{EntityId: samlTestEntityID, Source: management.SAMLServiceProviderSourceManaged}
	conditional := map[string]string{"If-Match": oidcClientTestTag}

	history, err := oidcClientRoute(t, http.MethodGet, samlTestOne+"/history", http.StatusOK, management.SAMLServiceProviderHistory{
		EntityId: samlTestEntityID,
		Versions: []management.SAMLServiceProviderVersion{{Revision: 7, Operation: management.SAMLServiceProviderVersionOperationCreate}},
	}, nil).GetSAMLServiceProviderHistory(ctx, &management.GetSAMLServiceProviderHistoryParams{EntityId: samlTestEntityID})
	if err != nil || history.JSON200 == nil || len(history.JSON200.Versions) != 1 {
		t.Fatalf("history = %+v, %v", history, err)
	}

	rolled, err := oidcClientRoute(t, http.MethodPost, samlTestOne+"/rollback", http.StatusOK, stored, conditional).RollbackSAMLServiceProvider(ctx,
		&management.RollbackSAMLServiceProviderParams{EntityId: samlTestEntityID, IfMatch: oidcClientTestTag}, management.OIDCClientRollback{Revision: 7})
	if err != nil || rolled.JSON200 == nil {
		t.Fatalf("rollback = %+v, %v", rolled, err)
	}
}

// TestSupportedManagementClientListsAndMovesSAMLServiceProviders sends list, create, export and import through
// the supported client.
func TestSupportedManagementClientListsAndMovesSAMLServiceProviders(t *testing.T) {
	ctx := context.Background()
	stored := management.SAMLServiceProvider{EntityId: samlTestEntityID, Source: management.SAMLServiceProviderSourceManaged}
	settings := management.SAMLServiceProviderSettings{EntityId: new(samlTestEntityID)}

	listed, err := oidcClientRoute(t, http.MethodGet, samlTestCollection, http.StatusOK,
		management.SAMLServiceProviderList{ServiceProviders: []management.SAMLServiceProvider{stored}}, nil).ListSAMLServiceProviders(ctx, nil)
	if err != nil || listed.JSON200 == nil || len(listed.JSON200.ServiceProviders) != 1 {
		t.Fatalf("list = %+v, %v", listed, err)
	}

	created, err := oidcClientRoute(t, http.MethodPost, samlTestCollection, http.StatusCreated, stored, nil).
		CreateSAMLServiceProvider(ctx, nil, settings)
	if err != nil || created.JSON201 == nil {
		t.Fatalf("create = %+v, %v", created, err)
	}

	var document management.SAMLServiceProviderDocument

	document.Identity.Saml.ServiceProviders = []management.SAMLServiceProviderSettings{settings}

	exported, err := oidcClientRoute(t, http.MethodGet, samlTestCollection+"-export", http.StatusOK, document, nil).ExportSAMLServiceProviders(ctx, nil)
	if err != nil || exported.JSON200 == nil || len(exported.JSON200.Identity.Saml.ServiceProviders) != 1 {
		t.Fatalf("export = %+v, %v", exported, err)
	}

	report := management.SAMLServiceProviderImportReport{Complete: true, Revision: 9}
	report.Summary.Unchanged = 1

	imported, err := oidcClientRoute(t, http.MethodPost, samlTestCollection+"-import", http.StatusOK, report, nil).
		ImportSAMLServiceProviders(ctx, nil, document)
	if err != nil || imported.JSON200 == nil || imported.JSON200.Summary.Unchanged != 1 {
		t.Fatalf("import = %+v, %v", imported, err)
	}
}

const (
	listTestName       = "vip_users"
	listTestCollection = "/api/v1/lists"
	listTestOne        = listTestCollection + "/" + listTestName
)

// storedManagedList returns the test list as the server answers it.
func storedManagedList() management.ManagedList {
	return management.ManagedList{
		Name: listTestName, Type: management.ManagedListTypeStrings, Source: management.ManagedListSourceManaged, Elements: []string{"alice"},
	}
}

// TestSupportedManagementClientServesManagedLists sends every operation on one list through the supported
// client: the name goes into the path, the answers are parsed.
func TestSupportedManagementClientServesManagedLists(t *testing.T) {
	ctx := context.Background()
	stored := storedManagedList()
	conditional := map[string]string{"If-Match": oidcClientTestTag}
	body := management.ManagedListSettings{Elements: []string{"alice", "bob"}}

	read, err := oidcClientRoute(t, http.MethodGet, listTestOne, http.StatusOK, stored, nil).GetManagedList(ctx, listTestName, nil)
	if err != nil || read.JSON200 == nil || read.JSON200.Elements[0] != "alice" {
		t.Fatalf("read = %+v, %v", read, err)
	}

	replaced, err := oidcClientRoute(t, http.MethodPut, listTestOne, http.StatusOK, stored, conditional).
		ReplaceManagedList(ctx, listTestName, &management.ReplaceManagedListParams{IfMatch: oidcClientTestTag}, body)
	if err != nil || replaced.JSON200 == nil {
		t.Fatalf("replace = %+v, %v", replaced, err)
	}

	deleted, err := oidcClientRoute(t, http.MethodDelete, listTestOne, http.StatusOK, management.OIDCClientDeleted{Revision: 9}, conditional).
		DeleteManagedList(ctx, listTestName, &management.DeleteManagedListParams{IfMatch: oidcClientTestTag})
	if err != nil || deleted.JSON200 == nil || deleted.JSON200.Revision != 9 {
		t.Fatalf("delete = %+v, %v", deleted, err)
	}
}

// TestSupportedManagementClientRestoresManagedLists sends the history and a rollback of one list through the
// supported client.
func TestSupportedManagementClientRestoresManagedLists(t *testing.T) {
	ctx := context.Background()
	conditional := map[string]string{"If-Match": oidcClientTestTag}

	history, err := oidcClientRoute(t, http.MethodGet, listTestOne+"/history", http.StatusOK, management.ManagedListHistory{
		Name: listTestName, Versions: []management.ManagedListVersion{{Revision: 7, Operation: management.ManagedListVersionOperationCreate}},
	}, nil).GetManagedListHistory(ctx, listTestName)
	if err != nil || history.JSON200 == nil || len(history.JSON200.Versions) != 1 {
		t.Fatalf("history = %+v, %v", history, err)
	}

	rolled, err := oidcClientRoute(t, http.MethodPost, listTestOne+"/rollback", http.StatusOK, storedManagedList(), conditional).
		RollbackManagedList(ctx, listTestName, &management.RollbackManagedListParams{IfMatch: oidcClientTestTag}, management.OIDCClientRollback{Revision: 7})
	if err != nil || rolled.JSON200 == nil {
		t.Fatalf("rollback = %+v, %v", rolled, err)
	}
}

// TestSupportedManagementClientListsAndMovesManagedLists sends list, create, export and import through the
// supported client.
func TestSupportedManagementClientListsAndMovesManagedLists(t *testing.T) {
	ctx := context.Background()
	settings := management.ManagedListNewSettings{
		Name: listTestName, Type: management.ManagedListNewSettingsTypeStrings, Elements: []string{"alice"},
	}
	summary := management.ManagedListSummary{Name: listTestName, Type: management.ManagedListSummaryTypeStrings, ElementCount: 1}

	listed, err := oidcClientRoute(t, http.MethodGet, listTestCollection, http.StatusOK,
		management.ManagedListPage{Lists: []management.ManagedListSummary{summary}}, nil).ListManagedLists(ctx, nil)
	if err != nil || listed.JSON200 == nil || listed.JSON200.Lists[0].ElementCount != 1 {
		t.Fatalf("list = %+v, %v", listed, err)
	}

	created, err := oidcClientRoute(t, http.MethodPost, listTestCollection, http.StatusCreated, storedManagedList(), nil).
		CreateManagedList(ctx, nil, settings)
	if err != nil || created.JSON201 == nil {
		t.Fatalf("create = %+v, %v", created, err)
	}

	document := management.ManagedListDocument{Lists: []management.ManagedListNewSettings{settings}}

	exported, err := oidcClientRoute(t, http.MethodGet, listTestCollection+"-export", http.StatusOK, document, nil).ExportManagedLists(ctx, nil)
	if err != nil || exported.JSON200 == nil || len(exported.JSON200.Lists) != 1 {
		t.Fatalf("export = %+v, %v", exported, err)
	}

	report := management.ManagedListImportReport{Complete: true, Revision: 9}
	report.Summary.Unchanged = 1

	imported, err := oidcClientRoute(t, http.MethodPost, listTestCollection+"-import", http.StatusOK, report, nil).
		ImportManagedLists(ctx, &management.ImportManagedListsParams{Prune: new(true)}, document)
	if err != nil || imported.JSON200 == nil || imported.JSON200.Summary.Unchanged != 1 {
		t.Fatalf("import = %+v, %v", imported, err)
	}
}
