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

package gateway

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the metrics gatewayd serves: a
// dashboard or an alert names a metric and its labels.
func TestPublicNames_MatchTheFile(t *testing.T) {
	registry := prometheus.NewRegistry()
	if err := registry.Register(NewCollector(&staticSnapshot{snap: metricsSnapshot()})); err != nil {
		t.Fatal(err)
	}
	entries, err := publicnames.Metrics(registry)
	if err != nil {
		t.Fatal(err)
	}
	publicnames.MatchFile(t, publicnames.KindMetrics, "gatewayd", entries)
}
