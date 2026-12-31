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

package idevid

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// chainServer answers GetIDevIDChain with resp, or with err when it is set.
type chainServer struct {
	platformv1.IDevIDServiceClient
	resp *platformv1.GetIDevIDChainResponse
	err  error
}

func (s *chainServer) GetIDevIDChain(context.Context, *platformv1.GetIDevIDChainRequest, ...grpc.CallOption) (*platformv1.GetIDevIDChainResponse, error) {
	return s.resp, s.err
}

func TestGetIDevIDChainDomain(t *testing.T) {
	for wire, want := range map[platformv1.IDevIDChainStatus]IDevIDChainStatus{
		platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_VALID:       IDevIDChainStatusValid,
		platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INVALID:     IDevIDChainStatusInvalid,
		platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INCOMPLETE:  IDevIDChainStatusIncomplete,
		platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_UNSPECIFIED: IDevIDChainStatusUnknown,
		99: IDevIDChainStatusUnknown,
	} {
		chain, err := NewClientFromGRPC(&chainServer{resp: &platformv1.GetIDevIDChainResponse{
			Certificates: []*platformv1.DeviceIdentityCertificate{{SubjectCn: "device-1"}, {SubjectCn: "ca"}},
			Verdict:      &platformv1.IDevIDChainVerdict{Status: wire, Position: 2, Certificate: "CN=ca", Reason: "why"},
		}}).GetIDevIDChainDomain(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := (IDevIDChainVerdict{Status: want, Position: 2, Certificate: "CN=ca", Reason: "why"}); chain.Verdict != got {
			t.Errorf("verdict of %v = %+v, want %+v", wire, chain.Verdict, got)
		}
		if len(chain.Certificates) != 2 || chain.Certificates[0].SubjectCN != "device-1" || chain.Certificates[1].SubjectCN != "ca" {
			t.Errorf("certificates = %+v", chain.Certificates)
		}
	}

	if got := IDevIDChainFromProto(&platformv1.GetIDevIDChainResponse{}).Verdict.Status; got != IDevIDChainStatusUnknown {
		t.Errorf("status of a response without a verdict = %q", got)
	}
	if got := IDevIDChainFromProto(nil); got != nil {
		t.Errorf("chain of no response = %+v", got)
	}
}

func TestGetIDevIDChainDomain_ErrorIsTyped(t *testing.T) {
	cause := errors.New("no certificate")
	_, err := NewClientFromGRPC(&chainServer{err: cause}).GetIDevIDChainDomain(context.Background())
	var failed *ErrGetIDevIDChainFailed
	if !errors.As(err, &failed) || !errors.Is(err, cause) {
		t.Fatalf("err = %v", err)
	}
}
