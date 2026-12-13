package main

import (
	"context"
	"errors"

	"github.com/croessner/nauthilus/v4/contrib/plugins/internal/telemetry"
	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
)

var errTelemetryLookup = errors.New("geoip lookup unavailable")

// Stages and bounded classes of a failed request-time lookup, as the plugin logs them.
const (
	lookupStageConfig     = "config"
	lookupStageDatabase   = "database"
	lookupStagePrivacy    = "privacy"
	lookupFailureTimeout  = "timeout"
	lookupFailureCanceled = "canceled"

	// lookupFailureMessage is the log message of a failed request-time lookup.
	lookupFailureMessage = "geoip lookup failed"

	// asnRoutingFailureMessage and asnRegistryFailureMessage name failed ASN refreshes in log records.
	asnRoutingFailureMessage  = "geoip ASN routing refresh failed"
	asnRegistryFailureMessage = "geoip ASN registry refresh failed"

	// logFieldErrorClass names the bounded failure class in plugin log records.
	logFieldErrorClass = "error_class"
)

// lookupFailureClass maps a lookup failure to its bounded class: a deadline, a cancellation, or unavailable.
func lookupFailureClass(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return lookupFailureTimeout
	case errors.Is(err, context.Canceled):
		return lookupFailureCanceled
	default:
		return lookupStateUnavailable
	}
}

// logLookupFailure writes one request-time lookup failure with its stage and bounded class, never the queried
// address or raw error text. The request context lets the host name the request session. A cancellation is the
// caller's own end (typically a client disconnect), so it is only a debug record.
func (p *Plugin) logLookupFailure(ctx context.Context, stage string, class string) {
	logger := p.currentLogger()
	if logger == nil {
		return
	}

	fields := []pluginapi.LogField{{Key: "stage", Value: stage}, {Key: logFieldErrorClass, Value: class}}
	if class == lookupFailureCanceled {
		logger.Debug(ctx, lookupFailureMessage, fields...)

		return
	}

	logger.Warn(ctx, lookupFailureMessage, fields...)
}

// redactedLookupError preserves cancellation while withholding raw database details from parent spans.
func redactedLookupError(err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}

	return errTelemetryLookup
}

// registerFreshnessMetric exposes only the closed source-age state, never the queried address or ASN.
func registerFreshnessMetric(metrics pluginapi.Metrics) (*telemetry.Counter, error) {
	return telemetry.RegisterCounter(metrics, "freshness_total", "GeoIP lookup freshness and availability.",
		telemetry.Dimension{Name: metricLabelState, Values: []string{lookupStateFresh, lookupStateStale, lookupStateMissing, lookupStateUnavailable}})
}

// recordFreshness isolates exporter failures from the immutable geographic result.
func (p *Plugin) recordFreshness(ctx context.Context, state string) {
	p.mu.RLock()
	counter := p.freshnessCounter
	p.mu.RUnlock()
	counter.Add(ctx, state)
}
