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

// Tenant ruling 16:35Z 2026-12-07 on plan 1989 question 3: mTLS gRPC is
// dropped from the integration suites that run on the embedded quicbaas
// transport until #2431 (the remote quicbaas transport) lands. Since #1989
// every mTLS gRPC call is decided by the IAM PEP, and the embedded SDK's PEP
// decides no Check. Delete this file and its call sites with #2431.

package helpers

import (
	"errors"
	"os"
	"testing"

	"google.golang.org/grpc"
)

// EnvGRPCMTLSDropped is set to "1" by the integration runner when platformd
// runs on the embedded quicbaas transport, whose IAM PEP cannot decide the
// per-method check every mTLS gRPC call needs (#1989).
const EnvGRPCMTLSDropped = "PLATFORM_GRPC_MTLS_DROPPED"

// ErrGRPCMTLSDropped is returned by a gRPC TCP adapter's Setup when the run
// serves no mTLS gRPC transport. RequireAdapterSetup skips on it.
var ErrGRPCMTLSDropped = errors.New("mTLS gRPC is dropped on the embedded quicbaas transport until #2431 " +
	"(Tenant ruling on #1989 question 3): the embedded IAM PEP decides no per-method check")

// GRPCMTLSDropped returns ErrGRPCMTLSDropped when EnvGRPCMTLSDropped is "1",
// else nil. Every gRPC TCP adapter calls it first in Setup.
func GRPCMTLSDropped() error {
	if os.Getenv(EnvGRPCMTLSDropped) == "1" {
		return ErrGRPCMTLSDropped
	}
	return nil
}

// AdminGRPCClient dials the gRPC channel a suite seeds its fixtures through:
// the gRPC TCP endpoint over mTLS, or, when mTLS gRPC is dropped, the
// daemon's Unix socket, which serves the same services.
func AdminGRPCClient(tcpEndpoint string, opts ...grpc.DialOption) (*grpc.ClientConn, error) {
	if GRPCMTLSDropped() != nil {
		return grpc.NewClient("unix://"+GetSocketPath(), append([]grpc.DialOption{GRPCUnixCredentials()}, opts...)...)
	}
	return grpc.NewClient(tcpEndpoint, append([]grpc.DialOption{GRPCTransportCredentials()}, opts...)...)
}

// SkipOnGRPCMTLSDropped skips t when err, from an adapter's Setup, is
// ErrGRPCMTLSDropped. Loops that fail on any other Setup error call it first.
func SkipOnGRPCMTLSDropped(t testing.TB, err error) {
	t.Helper()
	if errors.Is(err, ErrGRPCMTLSDropped) {
		t.Skip(err.Error())
	}
}

// SkipIfGRPCMTLSDropped skips t when the run serves no mTLS gRPC transport.
// Tests that drive a gRPC TCP adapter without RequireAdapterSetup call it
// before Setup.
func SkipIfGRPCMTLSDropped(t testing.TB) {
	t.Helper()
	if err := GRPCMTLSDropped(); err != nil {
		t.Skip(err.Error())
	}
}
