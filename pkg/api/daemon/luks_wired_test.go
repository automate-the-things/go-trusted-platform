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

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// newDaemonWithUnwiredLUKS builds the LUKS service the way NewDaemon does:
// no backend and no root checker until the setters inject them (#649).
func newDaemonWithUnwiredLUKS() *Daemon {
	logger := logging.DefaultLogger()
	return &Daemon{
		logger:      logger,
		luksService: NewLUKSGRPCService(logger, NewLUKSService(logger, nil, nil)),
	}
}

// TestDaemon_LUKSSettersWireTheRegisteredService proves the setters reach
// the service instance the transports hold: before them a read answers
// Unavailable (backend not configured); after them a read and a mutating
// call answer from the injected backend (#649).
func TestDaemon_LUKSSettersWireTheRegisteredService(t *testing.T) {
	d := newDaemonWithUnwiredLUKS()
	svc := d.luksService
	ctx := context.Background()

	_, err := svc.Status(ctx, &platformv1.LUKSStatusRequest{Device: "/dev/vda2"})
	if st, _ := status.FromError(err); st.Code() != codes.Unavailable {
		t.Fatalf("unwired Status code = %v, want Unavailable", st.Code())
	}

	d.SetLUKSBackend(&fakeLUKSBackend{})
	d.SetLUKSRootChecker(rootYes())

	got, err := svc.Status(ctx, &platformv1.LUKSStatusRequest{Device: "/dev/vda2"})
	if err != nil {
		t.Fatalf("wired Status: %v", err)
	}
	if got.GetDevice() != "/dev/vda2" || !got.GetIsLuks() {
		t.Fatalf("wired Status = %+v, want the backend's answer", got)
	}
	enr, err := svc.EnrollPassphrase(ctx, &platformv1.LUKSEnrollPassphraseRequest{
		Device:             "/dev/vda2",
		ExistingPassphrase: "old",
		NewPassphrase:      "new",
	})
	if err != nil {
		t.Fatalf("wired EnrollPassphrase: %v", err)
	}
	if enr.GetSlot() != 1 {
		t.Fatalf("wired EnrollPassphrase slot = %d, want the backend's 1", enr.GetSlot())
	}
}

// TestDaemon_LUKSRootCheckerGatesMutations proves the injected root checker
// is the one the service consults: a non-root checker refuses a mutating
// call with PermissionDenied while reads still reach the backend.
func TestDaemon_LUKSRootCheckerGatesMutations(t *testing.T) {
	d := newDaemonWithUnwiredLUKS()
	d.SetLUKSBackend(&fakeLUKSBackend{})
	d.SetLUKSRootChecker(rootFalse())
	ctx := context.Background()

	if _, err := d.luksService.Status(ctx, &platformv1.LUKSStatusRequest{Device: "/dev/vda2"}); err != nil {
		t.Fatalf("non-root Status: %v", err)
	}
	_, err := d.luksService.EnrollPassphrase(ctx, &platformv1.LUKSEnrollPassphraseRequest{
		Device:             "/dev/vda2",
		ExistingPassphrase: "old",
		NewPassphrase:      "new",
	})
	if st, _ := status.FromError(err); st.Code() != codes.PermissionDenied {
		t.Fatalf("non-root EnrollPassphrase code = %v, want PermissionDenied", st.Code())
	}
}

// TestDaemon_LUKSSettersIgnoreNil proves a nil backend or checker leaves the
// service as it was, and a daemon without the service does not panic.
func TestDaemon_LUKSSettersIgnoreNil(t *testing.T) {
	d := newDaemonWithUnwiredLUKS()
	d.SetLUKSBackend(&fakeLUKSBackend{})
	d.SetLUKSRootChecker(rootYes())
	d.SetLUKSBackend(nil)
	d.SetLUKSRootChecker(nil)

	_, err := d.luksService.EnrollPassphrase(context.Background(), &platformv1.LUKSEnrollPassphraseRequest{
		Device:             "/dev/vda2",
		ExistingPassphrase: "old",
		NewPassphrase:      "new",
	})
	if err != nil {
		t.Fatalf("EnrollPassphrase after nil setters: %v", err)
	}

	bare := &Daemon{logger: logging.DefaultLogger()}
	bare.SetLUKSBackend(&fakeLUKSBackend{})
	bare.SetLUKSRootChecker(rootYes())
}
