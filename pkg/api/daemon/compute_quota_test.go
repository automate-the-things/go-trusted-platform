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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/errclass"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/internal/computequota"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// refusingOrchestrator refuses every create with err.
type refusingOrchestrator struct {
	compute.Orchestrator
	err error
}

func (o refusingOrchestrator) Create(context.Context, *entities.DeviceProfile) (*compute.Instance, error) {
	return nil, o.err
}

func TestCompute_QuotaRefusalHasOneClass(t *testing.T) {
	for name, tt := range map[string]struct {
		err  error
		want codes.Code
		quic byte
	}{
		"at the limit": {quota.ErrQuotaExceeded{TenantID: "tenant-a", Resource: quota.ResourceVMs, Requested: 1}, codes.ResourceExhausted, quicwire.StatusResourceExhausted},
		"store down":   {quota.ErrStoreFailed{Operation: "read", Err: errors.New("down")}, codes.Unavailable, quicwire.StatusUnavailable},
		"no tenant":    {computequota.ErrNoTenant{}, codes.PermissionDenied, quicwire.StatusPermissionDenied},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			orch := refusingOrchestrator{err: tt.err}
			svc := NewComputeGRPCService(logging.DefaultLogger(), orch)

			_, vmErr := svc.CreateVM(ctx, &platformv1.CreateVMRequest{Config: &platformv1.VMConfig{Name: "vm"}})
			assert.Equal(t, tt.want, status.Code(vmErr), "gRPC VM: %v", vmErr)
			assert.Equal(t, tt.quic, errclass.QUICStatus(vmErr), "QUIC VM")

			_, ctrErr := svc.CreateContainer(ctx, &platformv1.CreateContainerRequest{Config: &platformv1.ContainerConfig{Name: "c", Image: "i"}})
			assert.Equal(t, tt.want, status.Code(ctrErr), "gRPC container: %v", ctrErr)
			assert.Equal(t, tt.quic, grpcCodeToQUICStatus(ctrErr), "QUIC container")

			mcpErr := error(ErrContainerOperationFailed{Operation: "create", Cause: tt.err})
			assert.Equal(t, tt.want, errclass.Code(mcpErr), "MCP container")
		})
	}
}

func TestComputeTenant(t *testing.T) {
	payer := func(ctx context.Context) (string, error) {
		return computequota.CallerTenant("platform")(withComputeCaller(ctx))
	}
	got, err := payer(tokenCallerContext("tenant-a"))
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", got)

	_, err = payer(tokenCallerContext(""))
	require.ErrorAs(t, err, new(computequota.ErrNoTenant), "a caller without a tenant")
	_, err = payer(context.Background())
	require.ErrorAs(t, err, new(computequota.ErrNoTenant), "a caller nobody identified")
}
