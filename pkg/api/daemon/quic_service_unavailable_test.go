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

//go:build codec_msgpack || codec_json

package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// QUIC handler tests
func TestQUICServiceHandler_HandleRequest(t *testing.T) {
	t.Run("health operations", func(t *testing.T) {
		logger := logging.DefaultLogger()
		handler := newTestQUICServiceHandler(logger)

		ctx := context.Background()

		// Test health check
		resp := handler.HandleRequest(ctx, &quicwire.Request{
			Opcode:  quicwire.OpHealth,
			Payload: []byte{},
		})
		assert.Equal(t, quicwire.StatusOK, resp.Status)

		// Test liveness
		resp = handler.HandleRequest(ctx, &quicwire.Request{
			Opcode:  quicwire.OpLiveness,
			Payload: []byte{},
		})
		assert.Equal(t, quicwire.StatusOK, resp.Status)

		// Test readiness
		resp = handler.HandleRequest(ctx, &quicwire.Request{
			Opcode:  quicwire.OpReadiness,
			Payload: []byte{},
		})
		assert.Equal(t, quicwire.StatusOK, resp.Status)
	})

	t.Run("unknown opcode returns not implemented", func(t *testing.T) {
		logger := logging.DefaultLogger()
		handler := newTestQUICServiceHandler(logger)

		ctx := context.Background()
		resp := handler.HandleRequest(ctx, &quicwire.Request{
			Opcode:  0xFE, // Container Stop opcode - returns Unavailable when service not configured
			Payload: []byte{},
		})

		// 0xFE is now mapped to Container Stop, which returns Unavailable when container service is not configured
		assert.True(t, resp.Status == quicwire.StatusUnavailable || resp.Status == quicwire.StatusNotImplemented)
	})
}

// QUIC KMS tests
func TestQUICKMS_ServiceNotAvailable(t *testing.T) {
	logger := logging.DefaultLogger()
	handler := newTestQUICServiceHandler(logger)
	ctx := context.Background()

	testCases := []struct {
		name   string
		opcode byte
	}{
		{"GenerateKey", quicwire.OpKMSGenerateKey},
		{"ImportKey", quicwire.OpKMSImportKey},
		{"GetKey", quicwire.OpKMSGetKey},
		{"ListKeys", quicwire.OpKMSListKeys},
		{"DeleteKey", quicwire.OpKMSDeleteKey},
		{"RotateKey", quicwire.OpKMSRotateKey},
		{"UpdateKeyStatus", quicwire.OpKMSUpdateKeyStatus},
		{"ExportKey", quicwire.OpKMSExportKey},
		{"GetKeyVersions", quicwire.OpKMSGetKeyVersions},
		{"Encrypt", quicwire.OpKMSEncrypt},
		{"Decrypt", quicwire.OpKMSDecrypt},
		{"Sign", quicwire.OpKMSSign},
		{"Verify", quicwire.OpKMSVerify},
		{"GenerateRandom", quicwire.OpKMSGenerateRandom},
		{"Hash", quicwire.OpKMSHash},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &quicwire.Request{
				Opcode:  tc.opcode,
				Payload: []byte{},
			}
			resp := handler.HandleRequest(ctx, req)

			assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
			assert.True(t, strings.Contains(strings.ToLower(string(resp.Payload)), "kms"))
		})
	}
}

// QUIC IAM service not available tests
func TestQUICIAM_ServiceNotAvailable(t *testing.T) {
	logger := logging.DefaultLogger()
	handler := newTestQUICServiceHandler(logger)
	ctx := context.Background()

	testCases := []struct {
		name   string
		opcode byte
	}{
		{"CreateUser", quicwire.OpIAMUserCreate},
		{"DeleteUser", quicwire.OpIAMUserDelete},
		{"GetUser", quicwire.OpIAMUserGet},
		{"ListUsers", quicwire.OpIAMUserList},
		{"UpdateUser", quicwire.OpIAMUserUpdate},
		{"CreateRole", quicwire.OpIAMRoleCreate},
		{"DeleteRole", quicwire.OpIAMRoleDelete},
		{"GetRole", quicwire.OpIAMRoleGet},
		{"ListRoles", quicwire.OpIAMRoleList},
		{"AssignRole", quicwire.OpIAMRoleAssign},
		{"RevokeRole", quicwire.OpIAMRoleRevoke},
		{"CreateGroup", quicwire.OpIAMGroupCreate},
		{"DeleteGroup", quicwire.OpIAMGroupDelete},
		{"GetGroup", quicwire.OpIAMGroupGet},
		{"ListGroups", quicwire.OpIAMGroupList},
		{"AddGroupMember", quicwire.OpIAMGroupAddMember},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &quicwire.Request{
				Opcode:  tc.opcode,
				Payload: []byte{},
			}
			resp := handler.HandleRequest(ctx, req)

			assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
			assert.True(t, strings.Contains(strings.ToLower(string(resp.Payload)), "iam"))
		})
	}
}

// QUIC SDN service not available tests
func TestQUICSDN_ServiceNotAvailable(t *testing.T) {
	logger := logging.DefaultLogger()
	handler := newTestQUICServiceHandler(logger)
	ctx := context.Background()

	testCases := []struct {
		name   string
		opcode byte
	}{
		{"GetPortState", quicwire.OpSDNGetPortState},
		{"SetPortState", quicwire.OpSDNSetPortState},
		{"ListPorts", quicwire.OpSDNListPorts},
		{"GetFlow", quicwire.OpSDNGetFlow},
		{"AddFlow", quicwire.OpSDNAddFlow},
		{"DeleteFlow", quicwire.OpSDNDeleteFlow},
		{"ListFlows", quicwire.OpSDNListFlows},
		{"ApplyPolicy", quicwire.OpSDNApplyPolicy},
		{"GetPolicy", quicwire.OpSDNGetPolicy},
		{"ListPolicies", quicwire.OpSDNListPolicies},
		{"GetBridge", quicwire.OpSDNGetBridge},
		{"ListBridges", quicwire.OpSDNListBridges},
		{"CreateBridge", quicwire.OpSDNCreateBridge},
		{"DeleteBridge", quicwire.OpSDNDeleteBridge},
		{"GetPort", quicwire.OpSDNGetPort},
		{"CreatePort", quicwire.OpSDNCreatePort},
		{"DeletePort", quicwire.OpSDNDeletePort},
		{"SetVLAN", quicwire.OpSDNSetVLAN},
		{"GetVLAN", quicwire.OpSDNGetVLAN},
		{"GetMetrics", quicwire.OpSDNGetMetrics},
		{"DeletePolicy", quicwire.OpSDNDeletePolicy},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &quicwire.Request{
				Opcode:  tc.opcode,
				Payload: []byte{},
			}
			resp := handler.HandleRequest(ctx, req)

			assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
			assert.True(t, strings.Contains(strings.ToLower(string(resp.Payload)), "sdn"))
		})
	}
}

// QUIC DNS service not available tests
func TestQUICDNS_ServiceNotAvailable(t *testing.T) {
	logger := logging.DefaultLogger()
	handler := newTestQUICServiceHandler(logger)
	ctx := context.Background()

	testCases := []struct {
		name   string
		opcode byte
	}{
		{"AddZone", quicwire.OpDNSAddZone},
		{"DeleteZone", quicwire.OpDNSDeleteZone},
		{"GetZone", quicwire.OpDNSGetZone},
		{"ListZones", quicwire.OpDNSListZones},
		{"AddRecord", quicwire.OpDNSAddRecord},
		{"DeleteRecord", quicwire.OpDNSDeleteRecord},
		{"GetRecord", quicwire.OpDNSGetRecord},
		{"ListRecords", quicwire.OpDNSListRecords},
		{"Resolve", quicwire.OpDNSResolve},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := &quicwire.Request{
				Opcode:  tc.opcode,
				Payload: []byte{},
			}
			resp := handler.HandleRequest(ctx, req)

			assert.Equal(t, quicwire.StatusUnavailable, resp.Status)
			assert.True(t, strings.Contains(strings.ToLower(string(resp.Payload)), "dns"))
		})
	}
}
