// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package metrics

import (
	"reflect"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the metrics platformd serves under its
// default namespace. The go_* and process_* metrics are left out: the
// Prometheus library names them, and they differ between Go versions and
// operating systems.
func TestPublicNames_MatchTheFile(t *testing.T) {
	config := DefaultConfig()
	config.Enabled = true
	config.EnableRuntimeMetrics = false
	config.EnableProcessMetrics = false
	m, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	touchEveryVector(t, m)
	entries, err := publicnames.Metrics(m.Registry())
	if err != nil {
		t.Fatal(err)
	}
	publicnames.MatchFile(t, publicnames.KindMetrics, "platformd", entries)
}

// touchEveryVector gives each metric with labels one value, without which a
// registry does not return it.
func touchEveryVector(t *testing.T, m *Metrics) {
	t.Helper()
	const mostLabels = 16
	v := reflect.ValueOf(m).Elem()
	for i := 0; i < v.NumField(); i++ {
		if !v.Type().Field(i).IsExported() {
			continue
		}
		var touch func(labels ...string) error
		switch vec := v.Field(i).Interface().(type) {
		case *prometheus.CounterVec:
			touch = func(labels ...string) error { _, err := vec.GetMetricWithLabelValues(labels...); return err }
		case *prometheus.GaugeVec:
			touch = func(labels ...string) error { _, err := vec.GetMetricWithLabelValues(labels...); return err }
		case *prometheus.HistogramVec:
			touch = func(labels ...string) error { _, err := vec.GetMetricWithLabelValues(labels...); return err }
		case *prometheus.SummaryVec:
			touch = func(labels ...string) error { _, err := vec.GetMetricWithLabelValues(labels...); return err }
		default:
			continue
		}
		// The vector takes exactly as many values as it has labels.
		var err error
		for n := 1; n <= mostLabels; n++ {
			if err = touch(make([]string, n)...); err == nil {
				break
			}
		}
		if err != nil {
			t.Fatalf("%s: %v", v.Type().Field(i).Name, err)
		}
	}
}
