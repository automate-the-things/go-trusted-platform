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
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/overlay"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestOverlayService_ControllerErrorCodes checks that every overlay call
// answers a controller error with the status code that belongs to it.
func TestOverlayService_ControllerErrorCodes(t *testing.T) {
	ctx := context.Background()
	failAll := func(err error) *OverlayService {
		return NewOverlayService(WithOverlayController(&stubOverlayController{
			running: true, vtepsErr: err, vnisErr: err, addVNIErr: err, removeVNIErr: err, forgetMACErr: err,
		}))
	}
	calls := map[string]func(*OverlayService) error{
		"ListVTEPs": func(s *OverlayService) error {
			_, err := s.ListVTEPs(ctx, &platformv1.ListVTEPsRequest{})
			return err
		},
		"GetVTEP": func(s *OverlayService) error {
			_, err := s.GetVTEP(ctx, &platformv1.GetVTEPRequest{NodeId: "node-1"})
			return err
		},
		"CreateVNI": func(s *OverlayService) error {
			_, err := s.CreateVNI(ctx, &platformv1.CreateVNIRequest{Config: &platformv1.VNIConfig{Vni: 100, Vlan: 10}})
			return err
		},
		"DeleteVNI": func(s *OverlayService) error {
			_, err := s.DeleteVNI(ctx, &platformv1.DeleteVNIRequest{Vni: 100})
			return err
		},
		"ListVNIs": func(s *OverlayService) error {
			_, err := s.ListVNIs(ctx, &platformv1.ListVNIsRequest{})
			return err
		},
		"ForgetMAC": func(s *OverlayService) error {
			_, err := s.ForgetMAC(ctx, &platformv1.ForgetMACRequest{Mac: "00:11:22:33:44:55", Vni: 100})
			return err
		},
	}
	wrapped := func(cause error) error {
		return &overlay.ErrVNIOperationFailed{VNI: 100, Operation: "test", Cause: cause}
	}
	for _, tc := range []struct {
		name string
		err  error
		want codes.Code
	}{
		{"stopped", overlay.ErrControllerNotRunning, codes.Unavailable},
		{"no VTEP", overlay.ErrVTEPNotFound, codes.NotFound},
		{"no VNI", wrapped(overlay.ErrVNINotFound), codes.NotFound},
		{"no MAC", &overlay.ErrMACOperationFailed{VNI: 100, Operation: "forget", Cause: overlay.ErrMACNotFound}, codes.NotFound},
		{"VNI exists", wrapped(overlay.ErrVNIAlreadyExists), codes.AlreadyExists},
		{"VNI range", overlay.ErrVNIOutOfRange, codes.InvalidArgument},
		{"VLAN range", overlay.ErrVLANOutOfRange, codes.InvalidArgument},
		{"invalid VNI", &overlay.ErrInvalidVNI{VNI: 100, Reason: "reserved"}, codes.InvalidArgument},
		{"invalid MAC", &overlay.ErrInvalidMAC{Reason: "multicast"}, codes.InvalidArgument},
		{"other environment", overlay.ErrVNIOutsideEnvironment{VNI: 100, Environment: 2}, codes.InvalidArgument},
		{"unknown", errors.New("disk failure"), codes.Internal},
	} {
		svc := failAll(tc.err)
		for call, do := range calls {
			t.Run(tc.name+"/"+call, func(t *testing.T) {
				if got := status.Code(do(svc)); got != tc.want {
					t.Errorf("%s answered %v, want %v", call, got, tc.want)
				}
			})
		}
	}
}
