// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package qemu

import (
	"context"
	"testing"
	"time"

	"github.com/digitalocean/go-qemu/qmp"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// TestMonitor_CallAfterCloseTookTheSocket covers a call that passed its
// connected check just before Close took the socket monitor: it answers
// ErrMonitorNotConnected and does not panic.
func TestMonitor_CallAfterCloseTookTheSocket(t *testing.T) {
	calls := map[string]func(m *Monitor) error{
		"command": func(m *Monitor) error {
			_, err := m.Status(context.Background())
			return err
		},
		"version": func(m *Monitor) error {
			_, err := m.Version()
			return err
		},
		"capabilities": func(m *Monitor) error {
			_, err := m.Capabilities()
			return err
		},
		"subscribe": func(m *Monitor) error {
			return m.SubscribeEvents(context.Background(), func(qmp.Event) {})
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			m := NewMonitor("unused.sock", time.Second, logging.DefaultLogger())
			m.connected.Store(true)

			var err error
			require.NotPanics(t, func() { err = call(m) })
			require.ErrorIs(t, err, ErrMonitorNotConnected{})
		})
	}
}
