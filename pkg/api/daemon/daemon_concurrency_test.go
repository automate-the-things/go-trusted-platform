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

package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// =============================================================================
// Concurrent Access Tests
// =============================================================================

func TestDaemonExtended_IsRunning_Concurrent(t *testing.T) {
	config := testConfig("/tmp/test-isrunning-conc.sock")

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	err = d.Start(ctx)
	require.NoError(t, err)

	done := make(chan bool, 100)
	for i := 0; i < 100; i++ {
		go func() {
			_ = d.IsRunning()
			done <- true
		}()
	}

	for i := 0; i < 100; i++ {
		<-done
	}

	_ = d.Stop(ctx)
}

func TestDaemonExtended_Accessors_Concurrent(t *testing.T) {
	config := testConfig("/tmp/test-accessors-conc.sock")
	config.EnableREST = true
	config.RESTListenAddr = "127.0.0.1:0"
	config.EnableMCP = true
	config.MCPConfig = &MCPConfig{
		ServerName:            "test-mcp",
		ServerVersion:         "1.0.0",
		Transport:             "http",
		HTTPAddr:              "127.0.0.1:0",
		RequestTimeout:        30 * time.Second,
		MaxConcurrentRequests: 100,
	}

	d, err := New(config)
	require.NoError(t, err)

	done := make(chan bool, 50)
	for i := 0; i < 50; i++ {
		go func() {
			_ = d.SocketPath()
			_ = d.GRPCListenAddr()
			_ = d.RESTListenAddr()
			_ = d.MCPListenAddr()
			_ = d.QUICListenAddr()
			_ = d.IsRESTEnabled()
			_ = d.IsMCPEnabled()
			_ = d.IsQUICEnabled()
			_ = d.IsGRPCTCPEnabled()
			done <- true
		}()
	}

	for i := 0; i < 50; i++ {
		<-done
	}
}

func TestDaemonExtended_SetServices_Concurrent(t *testing.T) {
	config := testConfig("/tmp/test-set-svc-conc.sock")

	d, err := New(config)
	require.NoError(t, err)

	done := make(chan bool, 20)

	for i := 0; i < 10; i++ {
		go func() {
			d.SetCAGRPCService(&CAGRPCService{})
			done <- true
		}()
	}

	for i := 0; i < 10; i++ {
		go func() {
			d.SetDeviceGRPCService(&DeviceGRPCService{})
			done <- true
		}()
	}

	for i := 0; i < 20; i++ {
		<-done
	}
}

func TestDaemonExtended_HealthRegistry_Concurrent(t *testing.T) {
	config := testConfig("/tmp/test-health-conc.sock")

	d, err := New(config)
	require.NoError(t, err)

	ctx := context.Background()
	done := make(chan bool, 30)

	for i := 0; i < 10; i++ {
		go func() {
			_, _ = d.HealthCheck(ctx)
			done <- true
		}()
	}

	for i := 0; i < 10; i++ {
		go func() {
			_, _ = d.HealthCheckComponent(ctx, "nonexistent")
			done <- true
		}()
	}

	for i := 0; i < 10; i++ {
		go func(idx int) {
			svc := newMockService("concurrent-svc-" + string(rune('a'+idx)))
			checker := NewServiceHealthChecker(svc)
			_ = d.RegisterHealthChecker(checker)
			done <- true
		}(i)
	}

	for i := 0; i < 30; i++ {
		<-done
	}
}
