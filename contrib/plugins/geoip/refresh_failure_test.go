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
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
)

const testRefreshSecret = "token=secret"

type levelRecord struct {
	fields  map[string]any
	level   string
	message string
}

// levelRecordingLogger keeps every record with its level and structured fields.
type levelRecordingLogger struct {
	records []levelRecord
	mu      sync.Mutex
}

// Debug records a debug record.
func (l *levelRecordingLogger) Debug(_ context.Context, message string, fields ...pluginapi.LogField) {
	l.record("debug", message, fields)
}

// Info records an info record.
func (l *levelRecordingLogger) Info(_ context.Context, message string, fields ...pluginapi.LogField) {
	l.record("info", message, fields)
}

// Warn records a warning record.
func (l *levelRecordingLogger) Warn(_ context.Context, message string, fields ...pluginapi.LogField) {
	l.record("warn", message, fields)
}

// Error records an error record.
func (l *levelRecordingLogger) Error(_ context.Context, message string, fields ...pluginapi.LogField) {
	l.record("error", message, fields)
}

// record stores one record under the logger lock.
func (l *levelRecordingLogger) record(level string, message string, fields []pluginapi.LogField) {
	l.mu.Lock()
	defer l.mu.Unlock()

	values := make(map[string]any, len(fields))
	for _, field := range fields {
		values[field.Key] = field.Value
	}

	l.records = append(l.records, levelRecord{level: level, message: message, fields: values})
}

// snapshot returns the records with the given message.
func (l *levelRecordingLogger) snapshot(message string) []levelRecord {
	l.mu.Lock()
	defer l.mu.Unlock()

	var matching []levelRecord

	for _, record := range l.records {
		if record.message == message {
			matching = append(matching, record)
		}
	}

	return matching
}

// failureFieldMap flattens the failure fields of one error for assertions.
func failureFieldMap(err error) map[string]any {
	values := map[string]any{}
	for _, field := range refreshFailureFields(err) {
		values[field.Key] = field.Value
	}

	return values
}

// newRegistryFailureServer serves one valid registry document and one document per failure kind. It returns the
// server and a source URL builder whose URLs carry a credential in the query, which must never be logged. URLs with
// user info are covered by TestRefreshFailureHostIgnoresUserInfo.
func newRegistryFailureServer(t *testing.T) (*httptest.Server, func(string) string) {
	t.Helper()

	valid := testRegistryARIN + "|" + testCountryUS + "|asn|64500|1|20240101|allocated\n"
	invalid := testRegistryARIN + "|" + testCountryUS + "|asn|not-a-number|1|20240101|allocated\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/slow":
			<-r.Context().Done()
		case "/garbage":
			_, _ = fmt.Fprint(w, invalid)
		default:
			_, _ = fmt.Fprint(w, valid)
		}
	}))
	t.Cleanup(server.Close)

	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	return server, func(path string) string {
		return "http://" + base.Host + path + "?" + testRefreshSecret
	}
}

// assertFailureFields checks the wanted failure fields and that no URL detail reached them.
func assertFailureFields(t *testing.T, err error, want map[string]any) {
	t.Helper()

	fields := failureFieldMap(err)
	for key, value := range want {
		if fields[key] != value {
			t.Fatalf("field %s = %v, want %v (all fields %v)", key, fields[key], value, fields)
		}
	}

	if text := fmt.Sprint(fields); strings.Contains(text, "secret") || strings.Contains(text, "/") {
		t.Fatalf("failure fields leak URL details: %s", text)
	}
}

// TestRefreshFailureFieldsNameTheSourceAndKind reproduces the refresh failures that logged only "unavailable": the
// record must name the bounded failure kind, the source position and host, and the HTTP status, never URL secrets.
func TestRefreshFailureFieldsNameTheSourceAndKind(t *testing.T) {
	server, source := newRegistryFailureServer(t)
	host := server.Listener.Addr().(*net.TCPAddr).IP.String()

	tests := []struct {
		name   string
		second string
		class  string
		status int
	}{
		{name: "http status", second: "/unavailable", class: refreshFailureHTTPStatus, status: http.StatusServiceUnavailable},
		{name: "timeout", second: "/slow", class: lookupFailureTimeout},
		{name: "parse", second: "/garbage", class: refreshFailureParse},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := fetchASNRegistrySnapshot(t.Context(), httpASNRegistryFetcher{}, []string{source("/valid"), source(test.second)}, time.Second)
			if err == nil {
				t.Fatal("refresh succeeded, want a failure")
			}

			want := map[string]any{logFieldErrorClass: test.class, logFieldSourceIndex: 1, logFieldSourceHost: host}
			if test.status != 0 {
				want[logFieldHTTPStatus] = test.status
			}

			assertFailureFields(t, err, want)
		})
	}
}

// TestRefreshFailureFieldsBoundUnknownErrors keeps unclassified errors on the old bounded class without detail.
func TestRefreshFailureFieldsBoundUnknownErrors(t *testing.T) {
	fields := failureFieldMap(errors.New("GET https://feeds.example.test/list?" + testRefreshSecret))

	if fields[logFieldErrorClass] != lookupStateUnavailable || len(fields) != 1 {
		t.Fatalf("unknown error fields = %v, want only error_class unavailable", fields)
	}

	if fields := failureFieldMap(fmt.Errorf("wrapped: %w", context.DeadlineExceeded)); fields[logFieldErrorClass] != lookupFailureTimeout {
		t.Fatalf("deadline fields = %v, want timeout", fields)
	}
}

type failingASNFetcher struct{}

// Fetch always fails, as an unreachable registry would.
func (failingASNFetcher) Fetch(context.Context, string) ([]byte, error) {
	return nil, errors.New("temporary download failure")
}

// TestASNRefreshFailuresWarnUntilTheyPersist reproduces the start-up error records of a refresh that recovers on its
// first retry: retried failures are warnings with their retry delay, and only a persisting failure becomes an error.
func TestASNRefreshFailuresWarnUntilTheyPersist(t *testing.T) {
	for _, message := range []string{asnRoutingFailureMessage, asnRegistryFailureMessage} {
		t.Run(message, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				logger := &levelRecordingLogger{}
				plugin := NewPlugin()
				plugin.logger = logger
				plugin.asnFetch, plugin.asnRouteFetch = failingASNFetcher{}, failingASNFetcher{}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				go runFailingASNLoop(ctx, plugin, message == asnRegistryFailureMessage)

				// Retries come after at most 1, 2 and 4 minutes, so three failures happen within eight minutes.
				time.Sleep(8 * time.Minute)
				synctest.Wait()
				cancel()
				synctest.Wait()

				assertEscalatingFailures(t, logger.snapshot(message))
			})
		})
	}
}

// runFailingASNLoop runs the registry or the routing loop until ctx ends.
func runFailingASNLoop(ctx context.Context, plugin *Plugin, registry bool) {
	if registry {
		_ = plugin.asnRegistryLoop(ctx, asnRegistryConfig{Enabled: true, RefreshInterval: 30 * 24 * time.Hour, Timeout: time.Second, SourceURLs: []string{testRegistrySourceURL}})

		return
	}

	_ = plugin.asnLookupLoop(ctx, asnLookupConfig{Enabled: true, RefreshInterval: 30 * 24 * time.Hour, Timeout: time.Second, SourceURLs: []string{testASNLookupSourceURL}})
}

// assertEscalatingFailures checks that consecutive failures warn until asnRefreshErrorAfter and then are errors.
func assertEscalatingFailures(t *testing.T, records []levelRecord) {
	t.Helper()

	if len(records) < asnRefreshErrorAfter {
		t.Fatalf("failure records = %d, want at least %d", len(records), asnRefreshErrorAfter)
	}

	for index, record := range records[:asnRefreshErrorAfter] {
		wantLevel := "warn"
		if index+1 >= asnRefreshErrorAfter {
			wantLevel = "error"
		}

		if record.level != wantLevel || record.fields[logFieldConsecutiveFailures] != index+1 {
			t.Fatalf("record %d = %s with %v, want %s and consecutive failure %d", index, record.level, record.fields, wantLevel, index+1)
		}

		if retry, ok := record.fields[logFieldRetryIn].(string); !ok || retry == "" || retry == "0s" {
			t.Fatalf("record %d has no retry delay: %v", index, record.fields)
		}
	}
}

type followedASNFetcher struct{}

// Fetch serves a creation log that points to an absolute snapshot URL on another host, which then fails.
func (followedASNFetcher) Fetch(_ context.Context, sourceURL string) ([]byte, error) {
	if sourceURL == testASNLookupLogURL {
		return []byte("1 1700000000 https://mirror.example.test/pfx2as/latest.pfx2as.gz?" + testRefreshSecret + "\n"), nil
	}

	return nil, newSourceFailure(refreshFailureHTTPStatus, http.StatusNotFound, errors.New("missing snapshot"))
}

// TestRefreshFailureFieldsNameTheFollowedSnapshot reproduces a failed snapshot download behind a creation log: the
// record must name the host of the followed URL and mark it as followed, not the creation log's host.
func TestRefreshFailureFieldsNameTheFollowedSnapshot(t *testing.T) {
	_, err := fetchASNLookupSnapshot(t.Context(), followedASNFetcher{}, []string{testASNLookupLogURL}, time.Second)
	if err == nil {
		t.Fatal("refresh succeeded, want a failure")
	}

	assertFailureFields(t, err, map[string]any{logFieldErrorClass: refreshFailureHTTPStatus, logFieldSourceIndex: 0,
		logFieldSourceHost: "mirror.example.test", logFieldSourceFollowed: true, logFieldHTTPStatus: http.StatusNotFound})
}

type handshakeTimeoutError struct{}

// Error mimics the transport text of a stalled TLS handshake.
func (handshakeTimeoutError) Error() string { return "net/http: TLS handshake timeout" }

// Timeout reports a network timeout like the transport's handshake error.
func (handshakeTimeoutError) Timeout() bool { return true }

// Temporary satisfies net.Error.
func (handshakeTimeoutError) Temporary() bool { return true }

// TestRefreshFailureClassCountsNetworkTimeouts reproduces a TLS handshake timeout that was reported as transport,
// because it does not wrap context.DeadlineExceeded.
func TestRefreshFailureClassCountsNetworkTimeouts(t *testing.T) {
	var err error = newSourceFailure(refreshFailureTransport, 0, fmt.Errorf("fetch ASN registry data: %w", handshakeTimeoutError{}))

	if class := refreshFailureClass(err); class != lookupFailureTimeout {
		t.Fatalf("class = %q, want timeout", class)
	}
}

// TestRefreshFailureHostIgnoresUserInfo reproduces URLs whose unescaped user info makes the URL parser take part of
// a credential as host: no host is logged for any URL that carries user info.
func TestRefreshFailureHostIgnoresUserInfo(t *testing.T) {
	for _, sourceURL := range []string{"http://tok/en@host.example.test/p", "http://user:123/abc@host.example.test/x", "http://user:pw@host.example.test/x"} {
		fields := failureFieldMap(locateSourceFailure(errors.New("failed"), 2, sourceURL))
		if _, ok := fields[logFieldSourceHost]; ok || fields[logFieldSourceIndex] != 2 {
			t.Fatalf("%s: fields = %v, want the index and no host", sourceURL, fields)
		}
	}

	fields := failureFieldMap(locateSourceFailure(errors.New("failed"), 0, "https://[2001:db8::1]:8443/stats?"+testRefreshSecret))
	if fields[logFieldSourceHost] != "2001:db8::1" {
		t.Fatalf("IPv6 host = %v, want 2001:db8::1", fields[logFieldSourceHost])
	}
}

// contextBlockingPrivacyClient blocks every request until its context ends, as a stalled download would.
type contextBlockingPrivacyClient struct{}

// Do waits for the request context and returns its error.
func (contextBlockingPrivacyClient) Do(ctx context.Context, _ pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	<-ctx.Done()

	return pluginapi.HTTPResponse{}, ctx.Err()
}

// TestPrivacyRefreshStoppedMidDownloadLogsNoFailure reproduces an ERROR record for a privacy refresh that only ended
// because Stop or Reconfigure cancelled the worker.
func TestPrivacyRefreshStoppedMidDownloadLogsNoFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logger := &levelRecordingLogger{}
		plugin := &Plugin{logger: logger}
		coordinator := newPrivacySourceCoordinator(privacySourceConfig{
			ID: "tor_exit", Kind: privacySourceKindTor, Authority: privacyAuthorityOfficial,
			URL: "https://feeds.example.test/list", MaxEntries: 10, MaxDownloadBytes: 1024,
			RefreshInterval: time.Hour, MinRefreshInterval: 30 * time.Minute, MaxRefreshBackoff: 12 * time.Hour,
		}, contextBlockingPrivacyClient{}, nil)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		go func() {
			_ = plugin.runPrivacyRefreshLoop(ctx, &privacyEngine{}, coordinator)
		}()

		// The first refresh starts after one interval and then blocks in the download.
		time.Sleep(time.Hour + time.Second)
		synctest.Wait()
		cancel()
		synctest.Wait()

		if records := logger.snapshot("geoip privacy source refresh failed"); len(records) != 0 {
			t.Fatalf("cancelled refresh logged %d failure records: %v", len(records), records)
		}
	})
}

// TestPrivacyRefreshFailureNamesKindHostAndStatus reproduces privacy refresh failures that logged only
// error_class=unavailable, and their source ID under the key "source", which the server log handler already uses for
// the code location. The record must name the failure kind, host and HTTP status, and the source under its own key.
func TestPrivacyRefreshFailureNamesKindHostAndStatus(t *testing.T) {
	for _, test := range privacyFailureCases(t) {
		t.Run(test.name, func(t *testing.T) {
			logger := &levelRecordingLogger{}
			plugin := &Plugin{logger: logger}
			coordinator := newPrivacySourceCoordinator(privacySourceConfig{
				ID: "cloud_azure", Kind: privacySourceKindNormalized, Authority: privacyAuthorityOfficial,
				URL: "https://feeds.example.test/azure.json?" + testRefreshSecret, MaxEntries: 10,
				MaxDownloadBytes: 1024, RefreshInterval: time.Hour, MinRefreshInterval: 30 * time.Minute,
				MaxRefreshBackoff: 12 * time.Hour, MaxAge: 24 * time.Hour, CachePath: test.cachePath,
			}, test.client, nil)

			err := coordinator.Refresh(t.Context())
			if err == nil {
				t.Fatal("refresh succeeded, want a failure")
			}

			plugin.logPrivacyRefreshFailure(t.Context(), coordinator.config.ID, err)
			assertPrivacyFailureRecord(t, logger, test.want)
		})
	}
}

type privacyFailureCase struct {
	client    pluginapi.HTTPClient
	want      map[string]any
	name      string
	cachePath string
}

// privacyFailureCases lists one refresh per failure kind of a privacy source.
func privacyFailureCases(t *testing.T) []privacyFailureCase {
	t.Helper()

	respond := func(response pluginapi.HTTPResponse) pluginapi.HTTPClient {
		return &sequencePrivacyHTTPClient{responses: []pluginapi.HTTPResponse{response}}
	}
	fail := func(err error) pluginapi.HTTPClient { return failingPrivacyHTTPClient{err: err} }
	valid := fmt.Sprintf(`{"schema_version":1,"source":{"id":"cloud_azure","authority":"official","generated_at":%q},`+
		`"entries":[{"network":"203.0.113.0/24","classes":["hosting"],"confidence":100}]}`,
		time.Now().UTC().Format(time.RFC3339))
	// A regular file as parent directory makes every cache write fail.
	blocked := t.TempDir() + "/file"
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	return []privacyFailureCase{
		{name: "http status", client: respond(pluginapi.HTTPResponse{StatusCode: http.StatusServiceUnavailable}),
			want: map[string]any{logFieldErrorClass: refreshFailureHTTPStatus, logFieldHTTPStatus: http.StatusServiceUnavailable}},
		{name: "not modified without a snapshot", client: respond(pluginapi.HTTPResponse{StatusCode: http.StatusNotModified}),
			want: map[string]any{logFieldErrorClass: refreshFailureHTTPStatus, logFieldHTTPStatus: http.StatusNotModified}},
		{name: "transport", client: privacyHTTPErrorClient{},
			want: map[string]any{logFieldErrorClass: refreshFailureTransport}},
		{name: "timeout", client: fail(fmt.Errorf("GET https://feeds.example.test/?%s: %w", testRefreshSecret, context.DeadlineExceeded)),
			want: map[string]any{logFieldErrorClass: lookupFailureTimeout}},
		{name: "size limit", client: fail(fmt.Errorf("body: %w", pluginapi.ErrHTTPResponseTooLarge)),
			want: map[string]any{logFieldErrorClass: refreshFailureSizeLimit}},
		{name: "invalid request", client: fail(fmt.Errorf("url: %w", pluginapi.ErrInvalidHTTPRequest)),
			want: map[string]any{logFieldErrorClass: refreshFailureRequest}},
		{name: "parse", client: respond(pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte("{")}),
			want: map[string]any{logFieldErrorClass: refreshFailureParse}},
		{name: "cache", client: respond(pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(valid)}),
			cachePath: blocked + "/cache/azure.json", want: map[string]any{logFieldErrorClass: refreshFailureCache}},
		{name: "no http client", want: map[string]any{logFieldErrorClass: lookupStateUnavailable}},
	}
}

// TestRefreshFailureClassKeepsKindsOutsideTheTransport pins that an errno timeout of a cache write stays a cache
// failure, while the same timeout on the transport is a timeout.
func TestRefreshFailureClassKeepsKindsOutsideTheTransport(t *testing.T) {
	for kind, want := range map[string]string{
		refreshFailureCache:     refreshFailureCache,
		refreshFailureParse:     refreshFailureParse,
		refreshFailureTransport: lookupFailureTimeout,
		"":                      lookupFailureTimeout,
	} {
		if got := refreshFailureClass(newSourceFailure(kind, 0, syscall.ETIMEDOUT)); got != want {
			t.Fatalf("kind %q with ETIMEDOUT = %q, want %q", kind, got, want)
		}
	}
}

// failingPrivacyHTTPClient fails every request with one error.
type failingPrivacyHTTPClient struct {
	err error
}

// Do returns the configured error.
func (c failingPrivacyHTTPClient) Do(context.Context, pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	return pluginapi.HTTPResponse{}, c.err
}

// assertPrivacyFailureRecord checks the one privacy failure record: the wanted fields plus the source host and ID,
// no use of the reserved key source, and no URL detail.
func assertPrivacyFailureRecord(t *testing.T, logger *levelRecordingLogger, extra map[string]any) {
	t.Helper()

	records := logger.snapshot("geoip privacy source refresh failed")
	if len(records) != 1 {
		t.Fatalf("got %d failure records, want 1", len(records))
	}

	fields := records[0].fields
	want := map[string]any{logFieldSourceHost: "feeds.example.test", logFieldPrivacySource: "cloud_azure"}

	for key, value := range extra {
		want[key] = value
	}

	for key, value := range want {
		if fields[key] != value {
			t.Fatalf("field %s = %v, want %v (all fields %v)", key, fields[key], value, fields)
		}
	}

	if _, ok := fields["source"]; ok {
		t.Fatalf("record uses the reserved key source: %v", fields)
	}

	if text := fmt.Sprint(fields); strings.Contains(text, "secret") || strings.Contains(text, "/") {
		t.Fatalf("failure fields leak URL details: %s", text)
	}
}
