// Copyright (C) 2024 Christian Rößner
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

package metrics

import (
	"context"
	"testing"

	lua "github.com/croessner/gopher-lua-jit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
)

// Helper function to run Lua code
func runLuaCode(L *lua.LState, code string) error {
	return L.DoString(code)
}

// runPrometheusLuaTest executes Lua code with the prometheus module loaded.
func runPrometheusLuaTest(t *testing.T, code string) {
	t.Helper()

	L := lua.NewState()
	defer L.Close()

	L.PreloadModule("prometheus", LoaderModPrometheus(context.TODO(), nil, nil))

	if err := runLuaCode(L, code); err != nil {
		t.Fatalf("Lua code execution failed: %v", err)
	}
}

// assertCollectorHasSamples verifies a registered collector exists and exposes samples.
func assertCollectorHasSamples(t *testing.T, collector prometheus.Collector, exists bool, label string) {
	t.Helper()

	assert.True(t, exists, "%s should exist", label)

	count := testutil.CollectAndCount(collector)
	assert.NotZero(t, count, "Expected non-zero count in %s", label)
}

func TestCreateAndUseSummaryVec(t *testing.T) {
	runPrometheusLuaTest(t, `
		local prometheus = require("prometheus")

		-- Create a SummaryVec
		prometheus.create_summary_vec("test_summary", "Test Summary", {"label1", "label2"})

		-- Start timer
		timer = prometheus.start_summary_timer("test_summary", {label1="value1", label2="value2"})

		-- Some operation...

		-- Stop timer
		prometheus.stop_timer(timer)
	`)

	summary, exists := summaries["test_summary"]
	assertCollectorHasSamples(t, summary, exists, "SummaryVec 'test_summary'")
}

func TestCreateAndUseCounterVec(t *testing.T) {
	L := lua.NewState()

	defer L.Close()

	// Register the module
	L.PreloadModule("prometheus", LoaderModPrometheus(context.TODO(), nil, nil))

	err := runLuaCode(L, `
		local prometheus = require("prometheus")
		-- Create a CounterVec

		prometheus.create_counter_vec("test_counter", "Test Counter", {"label1", "label2"})

		-- Increment counter
		prometheus.increment_counter("test_counter", {label1="value1", label2="value2"})
	`)
	if err != nil {
		t.Fatalf("Lua code execution failed: %v", err)
	}

	// Verify the counter was incremented
	counter, exists := counters["test_counter"]
	assert.True(t, exists, "CounterVec 'test_counter' should exist")

	// Test whether the counter has the expected value
	value := testutil.ToFloat64(counter.WithLabelValues("value1", "value2"))
	assert.Equal(t, float64(1), value, "Counter value should be 1")
}

func TestCreateAndUseHistogramVec(t *testing.T) {
	runPrometheusLuaTest(t, `
		local prometheus = require("prometheus")

		-- Create a HistogramVec
		prometheus.create_histogram_vec("test_histogram", "Histogram test", {"label1", "label2"})

		-- Start timer
		timer = prometheus.start_histogram_timer("test_histogram", {label1 = "value1", label2 = "value2"})

		-- Some operation...

		-- Stop timer
		prometheus.stop_timer(timer)
	`)

	histogram, exists := histograms["test_histogram"]
	assertCollectorHasSamples(t, histogram, exists, "HistogramVec 'test_histogram'")
}

func TestCreateAndUseGaugeVec(t *testing.T) {
	L := lua.NewState()

	defer L.Close()

	// Register the module
	L.PreloadModule("prometheus", LoaderModPrometheus(context.TODO(), nil, nil))

	err := runLuaCode(L, `
		local prometheus = require("prometheus")

		-- Create a GaugeVec
		prometheus.create_gauge_vec("test_gauge", "Test Gauge", {"label1", "label2"})

		-- Set gauge value
		prometheus.set_gauge("test_gauge", 5.5, {label1 = "value1", label2 = "value2"})
	`)
	if err != nil {
		t.Fatalf("Lua code execution failed: %v", err)
	}

	// Verify the gauge was set correctly
	gauge, exists := gauges["test_gauge"]
	assert.True(t, exists, "GaugeVec 'test_gauge' should exist")

	// Test whether the gauge has the expected value
	value := testutil.ToFloat64(gauge.WithLabelValues("value1", "value2"))
	assert.Equal(t, 5.5, value, "Gauge value should be 5.5")
}

func TestCreateGaugeVecReusesCompatiblePluginCollector(t *testing.T) {
	const metricName = "test_plugin_compatible_gauge"

	existing := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: metricName,
		Help: "Compatible plugin gauge",
	}, []string{"service"})
	prometheus.MustRegister(existing)
	t.Cleanup(func() {
		prometheus.Unregister(existing)
		delete(gauges, metricName)
	})

	L := lua.NewState()
	defer L.Close()

	L.PreloadModule("prometheus", LoaderModPrometheus(context.TODO(), nil, nil))

	err := runLuaCode(L, `
		local prometheus = require("prometheus")
		prometheus.create_gauge_vec(
			"test_plugin_compatible_gauge",
			"Compatible plugin gauge",
			{"service"}
		)
		prometheus.set_gauge("test_plugin_compatible_gauge", 3, {service = "rspamd"})
	`)
	if err != nil {
		t.Fatalf("Lua code execution failed: %v", err)
	}

	assert.Same(t, existing, gauges[metricName])
	assert.Equal(t, float64(3), testutil.ToFloat64(existing.WithLabelValues("rspamd")))
}
