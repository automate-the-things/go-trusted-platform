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

// payingOrchestrator records the tenant each create is charged to and the
// limits a container is made with.
type payingOrchestrator struct {
	compute.Orchestrator
	payers []string
	limits computequota.ContainerLimits
}

func (o *payingOrchestrator) Create(ctx context.Context, profile *entities.DeviceProfile) (*compute.Instance, error) {
	tenantID, err := computequota.CallerTenant("platform")(ctx)
	if err != nil {
		return nil, err
	}
	o.payers = append(o.payers, tenantID)
	o.limits = computequota.ContainerLimitsOf(ctx)
	return &compute.Instance{ID: "i-1", Name: profile.Name}, nil
}

// computeClientOverMCP is an SDK client of the daemon's MCP tools over orch.
func computeClientOverMCP(t *testing.T, orch compute.Orchestrator) platformv1.ComputeServiceClient {
	t.Helper()
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{ComputeOrchestrator: orch})
	return platformv1.NewComputeServiceClient(serveMCPProvider(t, provider).Connection())
}

func TestMCP_CreateChargesTheCaller(t *testing.T) {
	orch := &payingOrchestrator{}
	client := computeClientOverMCP(t, orch)

	_, err := client.CreateVM(context.Background(), &platformv1.CreateVMRequest{Config: &platformv1.VMConfig{Name: "vm"}})
	require.NoError(t, err)
	_, err = client.CreateContainer(context.Background(), &platformv1.CreateContainerRequest{Config: &platformv1.ContainerConfig{
		Name: "c", Image: "i", Resources: &platformv1.ResourceLimits{MaxCpus: 3, MaxMemoryMb: 256}}})
	require.NoError(t, err)

	assert.Equal(t, []string{phase35MCPTenant, phase35MCPTenant}, orch.payers)
	assert.Equal(t, "3", orch.limits.CPUs)
	assert.Contains(t, orch.limits.Memory, "256")
}

func TestMCP_QuotaRefusalKeepsItsClass(t *testing.T) {
	client := computeClientOverMCP(t, refusingOrchestrator{
		err: quota.ErrQuotaExceeded{TenantID: phase35MCPTenant, Resource: quota.ResourceVMs, Requested: 1}})

	_, err := client.CreateVM(context.Background(), &platformv1.CreateVMRequest{Config: &platformv1.VMConfig{Name: "vm"}})
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "VM: %v", err)
	_, err = client.CreateContainer(context.Background(), &platformv1.CreateContainerRequest{Config: &platformv1.ContainerConfig{Name: "c", Image: "i"}})
	assert.Equal(t, codes.ResourceExhausted, status.Code(err), "container: %v", err)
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
