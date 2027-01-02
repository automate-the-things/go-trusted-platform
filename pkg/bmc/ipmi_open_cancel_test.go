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

package bmc

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"
)

// cancelDuringOpen gives c an opener that cancels the caller's context and
// then waits for the context it was given to end.
func cancelDuringOpen(t *testing.T, c *ipmiClient) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	c.openSession = func(openCtx context.Context, _ *Config, _ *slog.Logger) (ipmiSession, error) {
		cancel()
		select {
		case <-openCtx.Done():
			return nil, openCtx.Err()
		case <-stop:
			return nil, errors.New("test ended")
		}
	}
	return ctx
}

// wantCancelled runs call and fails unless it returns at once with
// context.Canceled.
func wantCancelled(t *testing.T, call func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- call() }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want context.Canceled", err)
		}
	case <-time.After(cancelGuard):
		t.Error("the call still waits for the session after its context was cancelled")
	}
}

// Every operation of the client opens the session with its own context.
func TestIPMIClient_CancelledWhileSessionOpens(t *testing.T) {
	operations := map[string]func(*ipmiClient, context.Context) error{
		"PowerOn":     func(c *ipmiClient, ctx context.Context) error { return c.PowerOn(ctx) },
		"PowerOff":    func(c *ipmiClient, ctx context.Context) error { return c.PowerOff(ctx) },
		"PowerReset":  func(c *ipmiClient, ctx context.Context) error { return c.PowerReset(ctx) },
		"PowerCycle":  func(c *ipmiClient, ctx context.Context) error { return c.PowerCycle(ctx) },
		"PowerStatus": func(c *ipmiClient, ctx context.Context) error { _, err := c.PowerStatus(ctx); return err },
		"SetBootDevice": func(c *ipmiClient, ctx context.Context) error {
			return c.setBootDeviceOnce(ctx, BootDevicePXE, false)
		},
		"GetBootDevice":    func(c *ipmiClient, ctx context.Context) error { _, err := c.GetBootDevice(ctx); return err },
		"HardwareIdentity": func(c *ipmiClient, ctx context.Context) error { _, err := c.HardwareIdentity(ctx); return err },
		"GetSensors":       func(c *ipmiClient, ctx context.Context) error { _, err := c.GetSensors(ctx); return err },
		"GetSystemInfo":    func(c *ipmiClient, ctx context.Context) error { _, err := c.GetSystemInfo(ctx); return err },
		"GetEventLog":      func(c *ipmiClient, ctx context.Context) error { _, err := c.GetEventLog(ctx); return err },
		"Console":          func(c *ipmiClient, ctx context.Context) error { _, err := c.Console(ctx); return err },
		"HostMACAddress":   func(c *ipmiClient, ctx context.Context) error { _, err := c.hostMACAddressOnce(ctx); return err },
	}
	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			c := renewClient()
			ctx := cancelDuringOpen(t, c)
			wantCancelled(t, func() error { return operation(c, ctx) })
		})
	}
}

// The session that replaces a lost one is opened with the context of the call
// that needs it.
func TestIPMIClient_CancelledWhileSessionIsReplaced(t *testing.T) {
	lost := newRenewableFake()
	c := renewClient(lost)
	mustPowerOn(t, c)
	lost.dead.Store(true)
	ctx := cancelDuringOpen(t, c)
	wantCancelled(t, func() error { return c.PowerOn(ctx) })
}

// A call that waits for other operations to leave a lost session stops when
// its context is cancelled.
func TestIPMIClient_CancelledWhileSessionDrains(t *testing.T) {
	lost := newRenewableFake()
	c := renewClient(lost)
	mustPowerOn(t, c)
	lost.dead.Store(true)
	c.opMu.RLock() // an operation in flight
	defer c.opMu.RUnlock()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wantCancelled(t, func() error { return c.PowerOn(ctx) })
}
