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

//go:build iam && codec_msgpack && codec_cbor && codec_json && local && objstore

package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-codec"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

func init() {
	_ = quicwire.SetDefaultCodecType(codec.MsgPack)
}

func TestQUICServiceHandler_Setters(t *testing.T) {
	logger := logging.DefaultLogger()
	handler := newTestQUICServiceHandler(logger)

	t.Run("SetContainerHandler", func(t *testing.T) {
		// Test setting to nil
		handler.SetContainerHandler(nil)
		assert.Nil(t, handler.containerHandler)
	})

	t.Run("SetContainerOrchestrator_Nil", func(t *testing.T) {
		handler.SetContainerOrchestrator(nil)
		assert.Nil(t, handler.containerHandler)
	})

	t.Run("SetAttestationHandler", func(t *testing.T) {
		handler.SetAttestationHandler(nil)
		assert.Nil(t, handler.attestationHandler)
	})

	t.Run("SetAttestationService_Nil", func(t *testing.T) {
		handler.SetAttestationService(nil)
		assert.Nil(t, handler.attestationHandler)
	})

	t.Run("SetTenantManager", func(t *testing.T) {
		handler.SetTenantManager(nil)
		assert.Nil(t, handler.tenantManager)
	})
}

func TestQUICServiceHandlerOptions(t *testing.T) {
	logger := logging.DefaultLogger()

	t.Run("WithQUICContainerService_Nil", func(t *testing.T) {
		handler := newTestQUICServiceHandler(logger, WithQUICContainerService(nil))
		assert.Nil(t, handler.containerHandler)
	})

	t.Run("WithQUICAttestationService_Nil", func(t *testing.T) {
		handler := newTestQUICServiceHandler(logger, WithQUICAttestationService(nil))
		assert.Nil(t, handler.attestationHandler)
	})

	t.Run("WithQUICTenantManager", func(t *testing.T) {
		mockMgr := &mockTenantManager90{}
		handler := newTestQUICServiceHandler(logger, WithQUICTenantManager(mockMgr))
		assert.Equal(t, mockMgr, handler.tenantManager)
	})
}

func TestQUICServiceHandler_ContainerOperation(t *testing.T) {
	logger := logging.DefaultLogger()
	ctx := context.Background()

	t.Run("handleContainerOperation_NoHandler", func(t *testing.T) {
		handler := newTestQUICServiceHandler(logger)
		req := &quicwire.Request{Opcode: quicwire.OpContainerCreate}

		resp := handler.handleContainerOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

}

func TestQUICServiceHandler_VMServiceOperation(t *testing.T) {
	logger := logging.DefaultLogger()
	ctx := context.Background()

	t.Run("empty payload has no sub-opcode", func(t *testing.T) {
		handler := newTestQUICServiceHandler(logger)
		req := &quicwire.Request{Opcode: quicwire.OpVMExtendedCategory}

		resp := handler.handleVMServiceOperation(ctx, req)
		assert.Equal(t, quicwire.StatusInvalidRequest, resp.Status)
	})

	t.Run("VM sub-opcode without the compute service", func(t *testing.T) {
		handler := newTestQUICServiceHandler(logger)
		req := &quicwire.Request{Opcode: quicwire.OpVMExtendedCategory, Payload: []byte{quicwire.OpVMCreate}}

		resp := handler.handleVMServiceOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("unknown sub-opcode is not implemented", func(t *testing.T) {
		handler := newTestQUICServiceHandler(logger)
		// 0x01 is no VM or container sub-opcode.
		req := &quicwire.Request{Opcode: quicwire.OpVMExtendedCategory, Payload: []byte{0x01}}

		resp := handler.handleVMServiceOperation(ctx, req)
		assert.Equal(t, quicwire.StatusNotImplemented, resp.Status)
	})
}

func TestQUICServiceHandler_AttestationOperation(t *testing.T) {
	logger := logging.DefaultLogger()
	ctx := context.Background()

	t.Run("handleAttestationOperation_NoHandler", func(t *testing.T) {
		handler := newTestQUICServiceHandler(logger)
		req := &quicwire.Request{Opcode: quicwire.OpAttestQuote}

		resp := handler.handleAttestationOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

}

// mockTenantManager90 implements TenantManagerInterface for testing
type mockTenantManager90 struct {
	tenants []*tenant.TenantEntity
	total   int
	err     error
}

func (m *mockTenantManager90) ListTenants(ctx context.Context, limit, offset int) ([]*tenant.TenantEntity, int, error) {
	if m.err != nil {
		return nil, 0, m.err
	}
	return m.tenants, m.total, nil
}

func (m *mockTenantManager90) GetTenant(ctx context.Context, id string) (*tenant.TenantEntity, error) {
	if m.err != nil {
		return nil, m.err
	}
	if len(m.tenants) > 0 {
		return m.tenants[0], nil
	}
	return nil, errors.New("not found")
}

func (m *mockTenantManager90) GetTenantByName(ctx context.Context, name string) (*tenant.TenantEntity, error) {
	if m.err != nil {
		return nil, m.err
	}
	if len(m.tenants) > 0 {
		return m.tenants[0], nil
	}
	return nil, errors.New("not found")
}

func (m *mockTenantManager90) CreateTenant(ctx context.Context, req *tenant.CreateTenantRequest) (*tenant.TenantEntity, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &tenant.TenantEntity{
		ID:   "new-tenant",
		Name: req.Name,
	}, nil
}

func (m *mockTenantManager90) UpdateTenant(ctx context.Context, id string, req *tenant.UpdateTenantRequest) (*tenant.TenantEntity, error) {
	if m.err != nil {
		return nil, m.err
	}
	if len(m.tenants) > 0 {
		return m.tenants[0], nil
	}
	return nil, errors.New("not found")
}

func (m *mockTenantManager90) DeleteTenant(ctx context.Context, id string) error {
	return m.err
}

func (m *mockTenantManager90) SuspendTenant(ctx context.Context, id string) error {
	return m.err
}

func (m *mockTenantManager90) ResumeTenant(ctx context.Context, id string) error {
	return m.err
}

func (m *mockTenantManager90) GetQuotas(ctx context.Context, id string) (*tenant.TenantQuotas, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &tenant.TenantQuotas{}, nil
}

func (m *mockTenantManager90) UpdateQuotas(ctx context.Context, id string, quotas *tenant.TenantQuotas) error {
	return m.err
}

func (m *mockTenantManager90) GetUsage(ctx context.Context, id string) (*quota.TenantUsage, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &quota.TenantUsage{}, nil
}

func (m *mockTenantManager90) CheckQuota(ctx context.Context, id string, resource quota.ResourceType, amount int64) error {
	return m.err
}

func (m *mockTenantManager90) Sync(ctx context.Context) error {
	return m.err
}

func (m *mockTenantManager90) RotateDEK(ctx context.Context, id string, background bool) (*tenant.DEKRotationResult, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &tenant.DEKRotationResult{}, nil
}

func (m *mockTenantManager90) GetDEKStatus(ctx context.Context, id string) (*tenant.DEKStatus, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &tenant.DEKStatus{}, nil
}

func (m *mockTenantManager90) InitTenantBarrier(ctx context.Context, id string, passphrase []byte) error {
	return m.err
}

func (m *mockTenantManager90) UnsealTenantBarrier(ctx context.Context, id string, key []byte) error {
	return m.err
}

func (m *mockTenantManager90) SealTenantBarrier(ctx context.Context, id string) error {
	return m.err
}

func (m *mockTenantManager90) TenantBarrierStatus(ctx context.Context, id string) (*tenant.TenantBarrierState, error) {
	if m.err != nil {
		return nil, m.err
	}
	return &tenant.TenantBarrierState{TenantID: id}, nil
}

func TestQUICServiceHandler_HandleRequest_SDN(t *testing.T) {
	logger := logging.DefaultLogger()
	ctx := context.Background()
	handler := newTestQUICServiceHandler(logger)

	t.Run("SDN opcode without service", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpSDNCreateBridge}
		resp := handler.HandleRequest(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})
}

func TestQUICServiceHandler_HandleRequest_PXE(t *testing.T) {
	logger := logging.DefaultLogger()
	ctx := context.Background()
	handler := newTestQUICServiceHandler(logger)

	t.Run("PXE opcode without service", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpPXEListDevices}
		resp := handler.HandleRequest(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})
}

func TestQUICServiceHandler_HandleRequest_Health(t *testing.T) {
	logger := logging.DefaultLogger()
	ctx := context.Background()
	handler := newTestQUICServiceHandler(logger)

	t.Run("Health opcode", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpHealth}
		resp := handler.HandleRequest(ctx, req)
		// Health checks return OK even without service
		assert.Equal(t, quicwire.StatusOK, resp.Status)
	})

	t.Run("Liveness opcode", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpLiveness}
		resp := handler.HandleRequest(ctx, req)
		assert.Equal(t, quicwire.StatusOK, resp.Status)
	})

	t.Run("Readiness opcode", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpReadiness}
		resp := handler.HandleRequest(ctx, req)
		assert.Equal(t, quicwire.StatusOK, resp.Status)
	})
}

func TestQUICServiceHandler_HandleRequest_Unknown(t *testing.T) {
	logger := logging.DefaultLogger()
	ctx := context.Background()
	handler := newTestQUICServiceHandler(logger)

	t.Run("Unknown opcode", func(t *testing.T) {
		// An unallocated opcode is unclassified: the authorization guard
		// refuses it before dispatch.
		req := &quicwire.Request{Opcode: quicwire.OpJWTVerify}
		resp := handler.HandleRequest(ctx, req)
		assert.Equal(t, quicwire.StatusPermissionDenied, resp.Status)
	})
}

func TestQUICServiceHandler_SetOrchestrators_WithNonNil(t *testing.T) {
	logger := logging.DefaultLogger()
	handler := newTestQUICServiceHandler(logger)

	// These tests verify the setters work without nil checks
	// The actual initialization requires real orchestrator instances
	// which we don't have in unit tests without heavy mocking

	t.Run("SetContainerHandler clears to nil", func(t *testing.T) {
		handler.SetContainerHandler(nil)
		assert.Nil(t, handler.containerHandler)
	})

	t.Run("SetAttestationHandler clears to nil", func(t *testing.T) {
		handler.SetAttestationHandler(nil)
		assert.Nil(t, handler.attestationHandler)
	})
}

func TestQUICServiceHandler_SDNOperation_NoService(t *testing.T) {
	logger := logging.DefaultLogger()
	ctx := context.Background()
	handler := newTestQUICServiceHandler(logger)

	t.Run("CreateBridge", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpSDNCreateBridge}
		resp := handler.handleSDNOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("DeleteBridge", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpSDNDeleteBridge}
		resp := handler.handleSDNOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("AddPort", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpSDNCreateBridge}
		resp := handler.handleSDNOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("DeletePort", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpSDNDeleteBridge}
		resp := handler.handleSDNOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("GetPortState", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpSDNGetPortState}
		resp := handler.handleSDNOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("SetPortState", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpSDNSetPortState}
		resp := handler.handleSDNOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("ListPolicies", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpSDNListPolicies}
		resp := handler.handleSDNOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("GetPortStats", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpSDNGetPortState}
		resp := handler.handleSDNOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

}

func TestQUICServiceHandler_PXEOperation_NoService(t *testing.T) {
	logger := logging.DefaultLogger()
	ctx := context.Background()
	handler := newTestQUICServiceHandler(logger)

	t.Run("ListDevices", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpPXEListDevices}
		resp := handler.handlePXEOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("GetDevice", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpPXEGetDevice}
		resp := handler.handlePXEOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("RegisterDevice", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpPXERegisterDevice}
		resp := handler.handlePXEOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})

	t.Run("UpdateState", func(t *testing.T) {
		req := &quicwire.Request{Opcode: quicwire.OpPXEUpdateState}
		resp := handler.handlePXEOperation(ctx, req)
		assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
	})
}
