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

package rest

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestConflict_KeepsTheServerCode answers each call with the 409 the daemon
// writes for the given status and expects that status code back.
func TestConflict_KeepsTheServerCode(t *testing.T) {
	register := &platformv1.RegisterRequest{Fqdn: "host.example.test", Ip: "192.0.2.10"}
	tests := []struct {
		name    string
		method  string
		req     proto.Message
		resp    proto.Message
		code    codes.Code
		message string
	}{
		{
			name:    "ntp step with no reachable source",
			method:  platformv1.NTPService_Step_FullMethodName,
			req:     &platformv1.StepNTPClockRequest{},
			resp:    &platformv1.StepNTPClockResponse{},
			code:    codes.Aborted,
			message: "ntp: no reachable time source (1 configured)",
		},
		{
			name:    "ntp step refused by chronyd",
			method:  platformv1.NTPService_Step_FullMethodName,
			req:     &platformv1.StepNTPClockRequest{},
			resp:    &platformv1.StepNTPClockResponse{},
			code:    codes.Aborted,
			message: "ntp: chronyd refused the step: it does not control the system clock (500 Failure)",
		},
		{
			name:    "dns registration switched off",
			method:  platformv1.DNSService_Register_FullMethodName,
			req:     register,
			resp:    &platformv1.RegisterResponse{},
			code:    codes.FailedPrecondition,
			message: "zone registration is disallowed",
		},
		{
			name:    "dns external registration switched off",
			method:  platformv1.DNSService_Register_FullMethodName,
			req:     register,
			resp:    &platformv1.RegisterResponse{},
			code:    codes.FailedPrecondition,
			message: "external zone registration disallowed",
		},
		{
			name:    "dns internal registration switched off",
			method:  platformv1.DNSService_Register_FullMethodName,
			req:     register,
			resp:    &platformv1.RegisterResponse{},
			code:    codes.FailedPrecondition,
			message: "internal zone registration disallowed",
		},
		{
			name:    "dns name already registered",
			method:  platformv1.DNSService_Register_FullMethodName,
			req:     register,
			resp:    &platformv1.RegisterResponse{},
			code:    codes.AlreadyExists,
			message: "zone already exists",
		},
		{
			name:    "manifest signature is not checked",
			method:  platformv1.AttestationService_VerifyManifest_FullMethodName,
			req:     &platformv1.VerifyManifestRequest{Manifest: &platformv1.HostManifest{Id: "m-1"}, PublicKeyPem: []byte{1}},
			resp:    &platformv1.VerifyManifestResponse{},
			code:    codes.FailedPrecondition,
			message: "manifest signature is not checked",
		},
		{
			name:    "host quote with no connection to bind to",
			method:  platformv1.AttestationService_CollectHostAttestation_FullMethodName,
			req:     &platformv1.CollectHostAttestationRequest{Nonce: []byte{9}},
			resp:    &platformv1.CollectHostAttestationResponse{},
			code:    codes.FailedPrecondition,
			message: "channel binding is required",
		},
		{
			name:    "manifests of a node without the attestation backend",
			method:  platformv1.AttestationService_ListManifests_FullMethodName,
			req:     &platformv1.ListManifestsRequest{},
			resp:    &platformv1.ListManifestsResponse{},
			code:    codes.FailedPrecondition,
			message: "attestation service backend is not configured",
		},
		{
			name:    "device identity of a node without a TPM",
			method:  platformv1.IDevIDService_GetIDevIDInfo_FullMethodName,
			req:     &platformv1.GetIDevIDInfoRequest{},
			resp:    &platformv1.GetIDevIDInfoResponse{},
			code:    codes.FailedPrecondition,
			message: "TPM2 service not initialized",
		},
		{
			name:    "device identity chain of a node without a TPM",
			method:  platformv1.IDevIDService_GetIDevIDChain_FullMethodName,
			req:     &platformv1.GetIDevIDChainRequest{},
			resp:    &platformv1.GetIDevIDChainResponse{},
			code:    codes.FailedPrecondition,
			message: "TPM2 service not initialized",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{
				"code":    http.StatusConflict,
				"success": false,
				"error":   status.Error(tt.code, tt.message).Error(),
			})
			if err != nil {
				t.Fatalf("encode the reply: %v", err)
			}
			var connected atomic.Bool
			a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if !connected.Load() { // the health check of the connect
					_, _ = w.Write([]byte(`{"status":"ok"}`))
					return
				}
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write(body)
			})
			connected.Store(true)
			err = a.Connection().Invoke(context.Background(), tt.method, tt.req, tt.resp)
			if got := status.Code(err); got != tt.code {
				t.Fatalf("code = %s (%v), want %s", got, err, tt.code)
			}
		})
	}
}
