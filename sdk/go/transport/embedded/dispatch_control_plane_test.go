// Copyright (c) 2026 Jeremy Hahn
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

package embedded

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestBuildHandlerMap_ControlPlaneEveryMethodReachesItsServer drives every
// unary method of the attestation, compute, SDN and gateway services in the
// generated descriptors through the embedded dispatcher, so an RPC added to
// one of them without its embedded handler fails here instead of answering
// "not registered" to embedded callers.
func TestBuildHandlerMap_ControlPlaneEveryMethodReachesItsServer(t *testing.T) {
	attestation := platformv1.UnimplementedAttestationServiceServer{}
	compute := platformv1.UnimplementedComputeServiceServer{}
	sdn := platformv1.UnimplementedSDNServiceServer{}
	gateway := platformv1.UnimplementedGatewayServiceServer{}
	m := buildHandlerMap(&ServiceRegistry{
		Attestation: attestation, Compute: compute, SDN: sdn, Gateway: gateway,
	})
	services := []struct {
		desc   grpc.ServiceDesc
		server any
	}{
		{platformv1.AttestationService_ServiceDesc, attestation},
		{platformv1.ComputeService_ServiceDesc, compute},
		{platformv1.SDNService_ServiceDesc, sdn},
		{platformv1.GatewayService_ServiceDesc, gateway},
	}

	for _, svc := range services {
		for _, md := range svc.desc.Methods {
			full := "/" + svc.desc.ServiceName + "/" + md.MethodName
			t.Run(full, func(t *testing.T) {
				handler, ok := m[full]
				if !ok {
					t.Fatalf("%s is not registered", full)
				}
				_, err := handler(context.Background(), requestTypeOf(t, md, svc.server))
				st, _ := status.FromError(err)
				if st.Code() != codes.Unimplemented || !strings.Contains(st.Message(), "method "+md.MethodName+" ") {
					t.Errorf("%s reached %v, want the server's %s", full, err, md.MethodName)
				}
			})
		}
	}
}
