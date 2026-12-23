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

//go:build integration

package confidential_recovery

import (
	"bytes"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
)

const (
	tenantSecretName  = "confidential-recovery"
	tenantSecretValue = "written before the stop"
)

// TestColdStart_BelowQuorumStaysSealed stops and starts a node sealed under a
// quorum and hands it one share less than the threshold: the node stays sealed
// and does not serve the tenant secret.
func TestColdStart_BelowQuorumStaysSealed(t *testing.T) {
	node := coldStartedNode(t)

	for i, o := range node.officers[:quorumThreshold-1] {
		got, err := node.Unseal(t.Context(), o.share)
		if err != nil {
			t.Fatalf("share %d: %v", i+1, err)
		}
		if !got.Sealed {
			t.Fatalf("share %d of %d opened the barrier: %+v", i+1, quorumThreshold, got)
		}
		if got.SharesProvided != i+1 || got.Required != quorumThreshold {
			t.Errorf("share %d: progress %d of %d, want %d of %d",
				i+1, got.SharesProvided, got.Required, i+1, quorumThreshold)
		}
	}

	// The same share again is still one share.
	if quorumThreshold > 1 {
		got, err := node.Unseal(t.Context(), node.officers[0].share)
		if err == nil && !got.Sealed {
			t.Fatalf("a repeated share opened the barrier: %+v", got)
		}
	}

	health, err := node.State(t.Context())
	if err != nil {
		t.Fatalf("gate state below the quorum: %v", err)
	}
	if health.State == rest.PlatformStateUnsealed {
		t.Errorf("gate state is %q below the quorum", health.State)
	}
	if secret, err := node.Secrets().Get(t.Context(), tenantSecretName); err == nil {
		t.Errorf("the sealed node served the tenant secret, version %d", secret.Version)
	}
	if err := node.ProductionRefused(t.Context()); err != nil {
		t.Errorf("the sealed node serves a remote transport: %v", err)
	}
}

// TestColdStart_QuorumRestoresTenantState stops and starts a node sealed under
// a quorum and hands it the threshold of shares: the node unseals and serves
// the tenant secret written before the stop.
func TestColdStart_QuorumRestoresTenantState(t *testing.T) {
	node := coldStartedNode(t)

	var last *rest.BarrierUnsealResponse
	for i, o := range node.officers[:quorumThreshold] {
		var err error
		if last, err = node.Unseal(t.Context(), o.share); err != nil {
			t.Fatalf("share %d: %v", i+1, err)
		}
	}
	if last.Sealed {
		t.Fatalf("the barrier is still sealed after %d shares: %+v", quorumThreshold, last)
	}
	if err := node.WaitServing(t); err != nil {
		t.Fatalf("the unsealed node does not serve: %v", err)
	}

	secret, err := node.Secrets().Get(t.Context(), tenantSecretName)
	if err != nil {
		t.Fatalf("read the tenant secret after the restart: %v", err)
	}
	if !bytes.Equal(secret.Value, []byte(tenantSecretValue)) {
		t.Errorf("tenant secret after the restart = %q, want %q", secret.Value, tenantSecretValue)
	}
}

// coldStartedNode returns a node that was initialised under the quorum, holds
// the tenant secret, was stopped, and runs again sealed on the same data
// directory. Its officers hold their shares.
func coldStartedNode(t *testing.T) *Node {
	t.Helper()

	node := NewNode(t)
	if err := node.Start(t.Context(), rest.PlatformStateUninitialized); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if err := node.InitQuorum(t.Context()); err != nil {
		t.Fatalf("init under a quorum of %d of %d: %v", quorumThreshold, quorumShares, err)
	}
	if err := node.WaitServing(t); err != nil {
		t.Fatalf("the initialised node does not serve: %v", err)
	}
	if err := node.ClaimShares(t.Context()); err != nil {
		t.Fatalf("claim the shares: %v", err)
	}
	if _, err := node.Secrets().Store(t.Context(), tenantSecretName, []byte(tenantSecretValue), "", nil); err != nil {
		t.Fatalf("store the tenant secret: %v", err)
	}
	// The read after the restart proves recovery only when this one works.
	if _, err := node.Secrets().Get(t.Context(), tenantSecretName); err != nil {
		t.Fatalf("read the tenant secret before the stop: %v", err)
	}
	if err := node.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := node.Start(t.Context(), rest.PlatformStateSealed); err != nil {
		t.Fatalf("second start: %v", err)
	}
	return node
}
