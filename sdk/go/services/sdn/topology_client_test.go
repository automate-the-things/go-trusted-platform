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

package sdn

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeTopologyClient answers GetNetworkTopology with resp.
type fakeTopologyClient struct {
	platformv1.SDNServiceClient
	resp *platformv1.GetNetworkTopologyResponse
}

func (f fakeTopologyClient) GetNetworkTopology(context.Context, *platformv1.GetNetworkTopologyRequest, ...grpc.CallOption) (*platformv1.GetNetworkTopologyResponse, error) {
	return f.resp, nil
}

func TestClient_GetNetworkTopology_EmptyIsAnAnswer(t *testing.T) {
	c := NewClientFromGRPC(fakeTopologyClient{resp: &platformv1.GetNetworkTopologyResponse{Topology: &platformv1.NetworkTopology{}}})

	got, err := c.GetNetworkTopology(context.Background(), nil)
	if err != nil {
		t.Fatalf("GetNetworkTopology: %v", err)
	}
	if got == nil || len(got.GetHosts()) != 0 {
		t.Fatalf("topology = %v, want a present one without hosts", got)
	}
}

func TestClient_GetNetworkTopology_AbsentIsAnError(t *testing.T) {
	c := NewClientFromGRPC(fakeTopologyClient{resp: &platformv1.GetNetworkTopologyResponse{}})

	got, err := c.GetNetworkTopology(context.Background(), nil)
	var failed *ErrGetNetworkTopologyFailed
	if !errors.As(err, &failed) {
		t.Fatalf("err = %v, want ErrGetNetworkTopologyFailed", err)
	}
	var absent *ErrNoNetworkTopology
	if !errors.As(err, &absent) {
		t.Fatalf("err = %v, want ErrNoNetworkTopology as its cause", err)
	}
	if got != nil {
		t.Fatalf("topology = %v, want none with the error", got)
	}
}
