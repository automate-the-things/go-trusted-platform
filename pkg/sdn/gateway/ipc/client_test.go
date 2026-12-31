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

//go:build linux

package ipc

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
)

func TestCov964_ControlCallsOnAClosedClientCarryTheTransportError(t *testing.T) {
	node := &fakeNode{state: gateway.GatewayStateRunning}
	_, client := serve(t, node, selfPolicy())
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := client.Snapshot(context.Background()); status.Code(err) != codes.Canceled {
		t.Fatalf("Snapshot err = %v, want the closed connection's Canceled", err)
	}
	if _, err := client.ApplyDesired(context.Background(), &gwstate.DesiredConfig{}); status.Code(err) != codes.Canceled {
		t.Fatalf("ApplyDesired err = %v, want the closed connection's Canceled", err)
	}
	if node.applied != nil {
		t.Fatal("ApplyDesired reached the node over a closed connection")
	}
}
