package main

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
)

type deadlineTelemetryDatabase struct {
	*lifecycleTestDatabase
}

// Lookup waits for the lookup deadline like a stalled database read.
func (deadlineTelemetryDatabase) Lookup(ctx context.Context, _ netip.Addr) (geoRecord, bool, error) {
	<-ctx.Done()

	return geoRecord{}, false, ctx.Err()
}

// TestGeoIPLookupFailureNamesStageAndClass reproduces the production diagnosis gap: a failed request-time lookup
// reached the host only as an opaque error, so neither the failed stage nor a timeout was visible. The plugin must
// log the stage and a bounded class, and still never the queried address or raw error text.
func TestGeoIPLookupFailureNamesStageAndClass(t *testing.T) {
	tests := []struct {
		database  geoDatabase
		name      string
		wantClass string
		timeout   time.Duration
	}{
		{name: "database error", database: errorTelemetryDatabase{newLifecycleTestDatabase("DE", false)},
			wantClass: lookupStateUnavailable, timeout: time.Second},
		{name: "database timeout", database: deadlineTelemetryDatabase{newLifecycleTestDatabase("DE", false)},
			wantClass: lookupFailureTimeout, timeout: time.Millisecond},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			logger := &recordingLookupLogger{}
			plugin := &Plugin{logger: logger, config: moduleConfig{LookupTimeout: test.timeout},
				databaseOwner: newGeoDatabaseOwner(geoDatabases{primary: test.database})}

			if _, err := (geoIPLookupService{plugin: plugin}).evaluateClientIP(t.Context(), "192.0.2.8"); err == nil {
				t.Fatal("evaluateClientIP() error = nil, want a lookup failure")
			}

			logger.assertFailure(t, lookupStageDatabase, test.wantClass)
		})
	}
}

// TestGeoIPLookupWithoutDatabaseNamesConfigStage pins the stage of a lookup before any database was published.
func TestGeoIPLookupWithoutDatabaseNamesConfigStage(t *testing.T) {
	logger := &recordingLookupLogger{}

	if _, err := (geoIPLookupService{plugin: &Plugin{logger: logger}}).evaluateClientIP(t.Context(), "192.0.2.8"); err == nil {
		t.Fatal("evaluateClientIP() error = nil, want a missing database")
	}

	logger.assertFailure(t, lookupStageConfig, lookupStateUnavailable)
}

// TestGeoIPLookupFailureClass pins the bounded class of every lookup failure kind.
func TestGeoIPLookupFailureClass(t *testing.T) {
	for err, want := range map[error]string{
		context.DeadlineExceeded:   lookupFailureTimeout,
		context.Canceled:           lookupFailureCanceled,
		errors.New("token=secret"): lookupStateUnavailable,
	} {
		if got := lookupFailureClass(err); got != want {
			t.Fatalf("lookupFailureClass(%v) = %q, want %q", err, got, want)
		}
	}
}

type recordingLookupLogger struct {
	recordingPrivacyLogger
}

// Warn records warning records like errors, because lookup failures are logged as warnings.
func (l *recordingLookupLogger) Warn(ctx context.Context, message string, fields ...pluginapi.LogField) {
	l.Error(ctx, message, fields...)
}

// assertFailure checks one lookup failure record with stage and class and no raw lookup detail.
func (l *recordingLookupLogger) assertFailure(t *testing.T, stage string, class string) {
	t.Helper()

	text := strings.Join(l.values, " ")

	if !strings.Contains(text, "geoip lookup failed stage "+stage+" error_class "+class) {
		t.Fatalf("lookup failure record = %q, want stage %q and class %q", text, stage, class)
	}

	for _, secret := range []string{"192.0.2.8", "token=secret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("lookup failure record leaked %q: %s", secret, text)
		}
	}
}
