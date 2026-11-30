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

package pluginruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	pluginapi "github.com/croessner/nauthilus/v4/pluginapi/v1"
	policyruntime "github.com/croessner/nauthilus/v4/server/policy/runtime"
)

// TestNativeDecisionFactFailureLogsBoundedErrorClass reproduces the production diagnosis gap: a failed geoip fact
// call logged plugin_error_class "error", the same value as plugin_result, so a provider-reported failure, a contract
// rejection, a plugin-internal timeout, and a plain callback error could not be told apart. The class must name the
// host-side failure kind without exposing the raw plugin error.
func TestNativeDecisionFactFailureLogsBoundedErrorClass(t *testing.T) {
	validValue := mustPluginDecisionStringValue(t, "high")

	tests := []struct {
		err    error
		name   string
		want   string
		result pluginapi.DecisionFactResult
	}{
		{name: "raw callback error", err: errors.New("secret-value"), want: "callback_error"},
		{name: "plugin-internal timeout", err: fmt.Errorf("secret-value: %w", context.DeadlineExceeded), want: "callback_timeout"},
		{name: "plugin-internal cancellation", err: fmt.Errorf("secret-value: %w", context.Canceled), want: "callback_canceled"},
		{
			name: "reported unavailable", want: "reported_unavailable",
			result: pluginapi.DecisionFactResult{ErrorClass: pluginapi.DecisionErrorClassUnavailable},
		},
		{
			name: "contract rejection", want: "contract_rejected",
			result: pluginapi.DecisionFactResult{Facts: []pluginapi.DecisionFactOutput{{Name: "risk.undeclared", Value: validValue}}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var buf bytes.Buffer

			observer := NewOperationalObserver(slog.New(slog.NewJSONHandler(&buf, nil)), WithOperationalObserverMetrics(nil))
			provider := &recordingDecisionFactProvider{descriptor: nativeDecisionFactDescriptor(), result: test.result, err: test.err}
			prepared := mustPrepareNativeDecisionBindings(t, provider, &recordingDecisionEffectProvider{
				descriptor: nativeDecisionEffectDescriptor(),
			}, observer)

			if _, err := prepared.FactProviders()[testNativeDecisionFactProviderID].Provider.Collect(
				t.Context(), nativeDecisionFactInput(t, nativeDecisionTarget(t))); err == nil {
				t.Fatal("Collect() error = nil, want a failure")
			}

			line := buf.String()
			if !strings.Contains(line, `"plugin_error_class":"`+test.want+`"`) {
				t.Fatalf("plugin_error_class missing or wrong, want %q: %s", test.want, line)
			}

			if containsSecret(line) {
				t.Fatalf("observer log leaked raw plugin error: %s", line)
			}
		})
	}
}

// TestNativeDecisionFactCallRecordsRequestSession reproduces the second production gap: a failed policy fact call
// logged no session, so it could only be matched to the tempfail of its request by the timestamp. A request session
// bound to the evaluation context must reach the call observation.
func TestNativeDecisionFactCallRecordsRequestSession(t *testing.T) {
	observer := &recordingObserver{}
	provider := &recordingDecisionFactProvider{descriptor: nativeDecisionFactDescriptor()}
	prepared := mustPrepareNativeDecisionBindings(t, provider, &recordingDecisionEffectProvider{
		descriptor: nativeDecisionEffectDescriptor(),
	}, observer)
	ctx := policyruntime.ContextWithRequestSession(t.Context(), testCallSession)

	if _, err := prepared.FactProviders()[testNativeDecisionFactProviderID].Provider.Collect(
		ctx, nativeDecisionFactInput(t, nativeDecisionTarget(t))); err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	assertRecordedCallSession(t, observer)
}

// TestHostLoggerNamesRequestSession pins that a plugin log record written during a request names the request
// session, so plugin-owned failure logs can be matched to the host's request log.
func TestHostLoggerNamesRequestSession(t *testing.T) {
	var buf bytes.Buffer

	host := NewHost(WithLogger(slog.New(slog.NewJSONHandler(&buf, nil))))
	ctx := withPluginCallSession(t.Context(), testCallSession)

	host.moduleHost(testRuntimeModuleName).Logger(testDebugModuleLookup).Error(ctx, "plugin failure")

	if line := buf.String(); !strings.Contains(line, `"session":"`+testCallSession+`"`) {
		t.Fatalf("plugin log did not name the request session: %s", line)
	}

	buf.Reset()
	host.moduleHost(testRuntimeModuleName).Logger(testDebugModuleLookup).Error(t.Context(), "plugin failure")

	if line := buf.String(); strings.Contains(line, `"session"`) {
		t.Fatalf("plugin log outside a request named a session: %s", line)
	}
}
