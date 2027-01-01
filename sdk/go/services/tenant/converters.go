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

package tenant

import (
	"fmt"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// protoStateToTenantState converts a platformv1.TenantState to the domain TenantState.
var protoStateToTenantState = map[platformv1.TenantState]TenantState{
	platformv1.TenantState_TENANT_STATE_UNSPECIFIED: StateUnspecified,
	platformv1.TenantState_TENANT_STATE_PENDING:     StatePending,
	platformv1.TenantState_TENANT_STATE_ACTIVE:      StateActive,
	platformv1.TenantState_TENANT_STATE_SUSPENDED:   StateSuspended,
	platformv1.TenantState_TENANT_STATE_DELETING:    StateDeleting,
	platformv1.TenantState_TENANT_STATE_DELETED:     StateDeleted,
}

// protoIsolationClassToIsolationClass converts a platformv1.TenantIsolationClass
// to the domain IsolationClass. A value it does not hold is no class.
var protoIsolationClassToIsolationClass = map[platformv1.TenantIsolationClass]IsolationClass{
	platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_SHARED_NETWORK:    IsolationClassSharedNetwork,
	platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER: IsolationClassDedicatedCluster,
}

// tenantFromProto converts a platformv1.Tenant to the domain Tenant type.
func tenantFromProto(p *platformv1.Tenant) *Tenant {
	if p == nil {
		return nil
	}

	state, ok := protoStateToTenantState[p.State]
	if !ok {
		state = StateUnspecified
	}

	t := &Tenant{
		ID:             p.Id,
		Name:           p.Name,
		DisplayName:    p.DisplayName,
		State:          state,
		IsolationClass: protoIsolationClassToIsolationClass[p.IsolationClass],
		Labels:         p.Labels,
		Annotations:    p.Annotations,
		CreatedAt:      timestampToTime(p.CreatedAt),
		UpdatedAt:      timestampToTime(p.UpdatedAt),
	}

	if p.Vrf != nil {
		t.VRF = &VRF{Name: p.Vrf.GetName(), L3VNI: p.Vrf.GetL3Vni()}
	}

	if p.ComputeQuota != nil {
		t.ComputeQuota = computeQuotaFromProto(p.ComputeQuota)
	}

	if p.NetworkQuota != nil {
		t.NetworkQuota = networkQuotaFromProto(p.NetworkQuota)
	}

	if p.StorageQuota != nil {
		t.StorageQuota = storageQuotaFromProto(p.StorageQuota)
	}

	return t
}

// computeQuotaFromProto converts a platformv1.ComputeQuota to the domain ComputeQuota.
func computeQuotaFromProto(p *platformv1.ComputeQuota) *ComputeQuota {
	if p == nil {
		return nil
	}
	return &ComputeQuota{
		MaxVMs:        p.MaxVms,
		MaxContainers: p.MaxContainers,
		MaxVCPUs:      p.MaxVcpus,
		MaxMemoryMB:   p.MaxMemoryMb,
	}
}

// networkQuotaFromProto converts a platformv1.NetworkQuota to the domain NetworkQuota.
func networkQuotaFromProto(p *platformv1.NetworkQuota) *NetworkQuota {
	if p == nil {
		return nil
	}
	return &NetworkQuota{
		MaxBridges:       p.MaxBridges,
		MaxPorts:         p.MaxPorts,
		MaxBandwidthMbps: p.MaxBandwidthMbps,
	}
}

// storageQuotaFromProto converts a platformv1.StorageQuota to the domain StorageQuota.
func storageQuotaFromProto(p *platformv1.StorageQuota) *StorageQuota {
	if p == nil {
		return nil
	}
	return &StorageQuota{
		MaxVolumesGB: p.MaxVolumesGb,
		MaxSnapshots: p.MaxSnapshots,
	}
}

// errUnknownIsolationClass is returned when a creation asks for an isolation
// class that names none. Its message starts as the server's refusal does.
type errUnknownIsolationClass struct {
	class IsolationClass
}

func (e errUnknownIsolationClass) Error() string {
	return fmt.Sprintf("%s: %q (want %s or %s)", invalidIsolationClass,
		string(e.class), IsolationClassSharedNetwork, IsolationClassDedicatedCluster)
}

// isolationClassToProto converts an IsolationClass to its platformv1 value. A
// word that names no class has none, and is an error.
func isolationClassToProto(class IsolationClass) (platformv1.TenantIsolationClass, error) {
	if class == "" {
		return platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED, nil
	}
	for value, known := range protoIsolationClassToIsolationClass {
		if class == known {
			return value, nil
		}
	}
	return platformv1.TenantIsolationClass_TENANT_ISOLATION_CLASS_UNSPECIFIED, errUnknownIsolationClass{class: class}
}

// createParamsToProto converts CreateParams to a platformv1.CreateTenantRequest.
func createParamsToProto(params *CreateParams) (*platformv1.CreateTenantRequest, error) {
	class, err := isolationClassToProto(params.IsolationClass)
	if err != nil {
		return nil, err
	}
	req := &platformv1.CreateTenantRequest{
		Name:           params.Name,
		DisplayName:    params.DisplayName,
		IsolationClass: class,
	}

	if params.ComputeQuota != nil {
		req.ComputeQuota = computeQuotaToProto(params.ComputeQuota)
	}

	if params.NetworkQuota != nil {
		req.NetworkQuota = networkQuotaToProto(params.NetworkQuota)
	}

	if params.StorageQuota != nil {
		req.StorageQuota = storageQuotaToProto(params.StorageQuota)
	}

	return req, nil
}

// updateQuotasParamsToProto converts UpdateQuotasParams to a platformv1.UpdateQuotasRequest.
func updateQuotasParamsToProto(params *UpdateQuotasParams) *platformv1.UpdateQuotasRequest {
	req := &platformv1.UpdateQuotasRequest{
		TenantId: params.TenantID,
	}

	if params.ComputeQuota != nil {
		req.Compute = computeQuotaToProto(params.ComputeQuota)
	}

	if params.NetworkQuota != nil {
		req.Network = networkQuotaToProto(params.NetworkQuota)
	}

	if params.StorageQuota != nil {
		req.Storage = storageQuotaToProto(params.StorageQuota)
	}

	return req
}

// computeQuotaToProto converts a domain ComputeQuota to platformv1.ComputeQuota.
func computeQuotaToProto(q *ComputeQuota) *platformv1.ComputeQuota {
	if q == nil {
		return nil
	}
	return &platformv1.ComputeQuota{
		MaxVms:        q.MaxVMs,
		MaxContainers: q.MaxContainers,
		MaxVcpus:      q.MaxVCPUs,
		MaxMemoryMb:   q.MaxMemoryMB,
	}
}

// networkQuotaToProto converts a domain NetworkQuota to platformv1.NetworkQuota.
func networkQuotaToProto(q *NetworkQuota) *platformv1.NetworkQuota {
	if q == nil {
		return nil
	}
	return &platformv1.NetworkQuota{
		MaxBridges:       q.MaxBridges,
		MaxPorts:         q.MaxPorts,
		MaxBandwidthMbps: q.MaxBandwidthMbps,
	}
}

// storageQuotaToProto converts a domain StorageQuota to platformv1.StorageQuota.
func storageQuotaToProto(q *StorageQuota) *platformv1.StorageQuota {
	if q == nil {
		return nil
	}
	return &platformv1.StorageQuota{
		MaxVolumesGb: q.MaxVolumesGB,
		MaxSnapshots: q.MaxSnapshots,
	}
}

// timestampToTime converts a protobuf Timestamp to time.Time.
func timestampToTime(ts *timestamppb.Timestamp) time.Time {
	if ts == nil {
		return time.Time{}
	}
	return ts.AsTime()
}
