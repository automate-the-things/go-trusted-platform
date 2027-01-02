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

package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newNumberRecordingRegistry returns a registry whose service reports the
// number each call of the vTPM, DNS, VLAN, CA and container tools carries.
func newNumberRecordingRegistry(record func(value interface{})) *ToolRegistry {
	p := newMockServiceProvider()
	p.vtpmQuoteFunc = func(_ context.Context, _ string, _ []byte, pcrs []int) (interface{}, error) {
		record(pcrs)
		return map[string]interface{}{}, nil
	}
	p.vtpmSealFunc = func(_ context.Context, _ string, _ []byte, pcrs []int, _ string) ([]byte, error) {
		record(pcrs)
		return nil, nil
	}
	p.vtpmExtendPCRFunc = func(_ context.Context, _ string, pcr int, _ []byte) error {
		record(pcr)
		return nil
	}
	p.vtpmReadPCRFunc = func(_ context.Context, _ string, pcr int) ([]byte, error) {
		record(pcr)
		return nil, nil
	}
	p.dnsAddRecordFunc = func(_ context.Context, _, _, _ string, ttl int) error {
		record(ttl)
		return nil
	}
	p.sdnCreateVLANFunc = func(_ context.Context, _ string, vlanID int, _ string) (interface{}, error) {
		record(vlanID)
		return map[string]interface{}{}, nil
	}
	p.sdnDeleteVLANFunc = func(_ context.Context, _ string, vlanID int) error {
		record(vlanID)
		return nil
	}
	p.caSignCSRFunc = func(_ context.Context, req *CASignCSRRequest) (interface{}, error) {
		record(req.ValidDays)
		return map[string]interface{}{}, nil
	}
	p.caRevokeFunc = func(_ context.Context, _ string, reason int, _ bool) (interface{}, error) {
		record(reason)
		return map[string]interface{}{}, nil
	}
	p.caRenewFunc = func(_ context.Context, _ string, extendDays int, _ bool) (interface{}, error) {
		record(extendDays)
		return map[string]interface{}{}, nil
	}
	p.containerStopFunc = func(_ context.Context, _ string, timeout uint32) error {
		record(timeout)
		return nil
	}
	p.containerListFunc = func(_ context.Context, _ bool, _ map[string][]string, limit int) ([]interface{}, error) {
		record(limit)
		return nil, nil
	}
	return NewToolRegistry(p, newTestLogger())
}

// newCAIssueRecordingRegistry reports one number of each ca_issue request.
func newCAIssueRecordingRegistry(number func(req *CAIssueRequest) int) func(record func(value interface{})) *ToolRegistry {
	return func(record func(value interface{})) *ToolRegistry {
		p := newMockServiceProvider()
		p.caIssueFunc = func(_ context.Context, req *CAIssueRequest) (interface{}, error) {
			record(number(req))
			return map[string]interface{}{}, nil
		}
		return NewToolRegistry(p, newTestLogger())
	}
}

func TestExecToolsNumberArguments(t *testing.T) {
	const aboveInt32 = float64(math.MaxInt32 + 1)
	onePCR := func(args map[string]interface{}, value interface{}) {
		args["pcrs"] = []interface{}{float64(0), value}
	}
	container := map[string]interface{}{"id": "c-7"}

	runNumberArgCases(t, newNumberRecordingRegistry, []numberArgCase{
		{tool: "vtpm_quote", arg: "pcrs", put: onePCR, above: float64(24), decimal: "[0 7]", missing: "[]"},
		{tool: "vtpm_bundle_quote", arg: "pcrs", put: onePCR, above: float64(24), decimal: "[0 7]", missing: "[]"},
		{tool: "vtpm_seal", arg: "pcrs", put: onePCR, above: float64(24), decimal: "[0 7]", missing: "[]"},
		{tool: "vtpm_bundle_seal", arg: "pcrs", put: onePCR, above: float64(24), decimal: "[0 7]", missing: "[]"},
		{tool: "vtpm_extend_pcr", arg: "pcr", above: float64(24), missing: "0"},
		{tool: "vtpm_bundle_pcr_extend", arg: "pcr_index", above: float64(24), missing: "0"},
		{tool: "vtpm_read_pcr", arg: "pcr", above: float64(24), missing: "0"},
		{tool: "vtpm_bundle_pcr_read", arg: "pcr_index", above: float64(24), missing: "0"},
		{tool: "dns_add_record", arg: "ttl", above: aboveInt32, missing: "300"},
		{tool: "sdn_create_vlan", arg: "vlan_id", above: float64(4096), missing: "0"},
		{tool: "sdn_delete_vlan", arg: "vlan_id", above: float64(4096), missing: "0"},
		{tool: "ca_sign_csr", arg: "valid_days", above: aboveInt32, missing: "0"},
		{tool: "ca_revoke", arg: "reason", above: float64(11), digits: "4", missing: "0"},
		{tool: "ca_renew", arg: "extend_days", above: aboveInt32, missing: "365"},
		{tool: "container_stop", arg: "timeout", args: container, above: float64(math.MaxUint32 + 1), missing: "10"},
		{tool: "container_list", arg: "limit", above: float64(math.MaxInt), missing: "50"},
	})
	runNumberArgCases(t, newCAIssueRecordingRegistry(func(req *CAIssueRequest) int { return req.ValidDays }),
		[]numberArgCase{{tool: "ca_issue", arg: "valid_days", above: aboveInt32, missing: "365"}})
	runNumberArgCases(t, newCAIssueRecordingRegistry(func(req *CAIssueRequest) int { return req.MaxPathLen }),
		[]numberArgCase{{tool: "ca_issue", arg: "max_path_len", above: aboveInt32, missing: "0"}})
}

// TestExecToolsTakeTheLargestNumbers checks that the upper end of each
// service's own range reaches the service unchanged.
func TestExecToolsTakeTheLargestNumbers(t *testing.T) {
	for _, tc := range []struct {
		tool, arg string
		want      string
	}{
		{"sdn_create_vlan", "vlan_id", "4095"},
		{"sdn_delete_vlan", "vlan_id", "4095"},
		{"container_stop", "timeout", "2147483648"},
		{"container_stop", "timeout", "4294967295"},
		{"container_list", "limit", strconv.Itoa(math.MaxInt)},
	} {
		t.Run(tc.tool+"/"+tc.want, func(t *testing.T) {
			received, rpcErr := callRaw(t, newNumberRecordingRegistry, tc.tool,
				map[string]interface{}{"id": "c-7", tc.arg: json.Number(tc.want)})
			require.Nil(t, rpcErr)
			assert.Equal(t, []string{tc.want}, received)
		})
	}
}

// TestSDNVLANToolsRefuseVLANZero checks that a VLAN ID of 0 the caller sent is
// refused before the service is asked.
func TestSDNVLANToolsRefuseVLANZero(t *testing.T) {
	for _, tool := range []string{"sdn_create_vlan", "sdn_delete_vlan"} {
		for _, vlanID := range []interface{}{float64(0), "0", json.Number("0.0")} {
			received, rpcErr := callRaw(t, newNumberRecordingRegistry, tool, map[string]interface{}{"vlan_id": vlanID})
			require.NotNilf(t, rpcErr, "%s vlan_id %v", tool, vlanID)
			assert.Contains(t, rpcErr.Message, "vlan_id must be between 1 and 4095")
			assert.Emptyf(t, received, "%s vlan_id %v must not reach the service", tool, vlanID)
		}
	}
}

// TestCARevokeRefusesTheUnassignedReason checks that 7, the one value inside
// the range RFC 5280 assigns no reason to, is refused.
func TestCARevokeRefusesTheUnassignedReason(t *testing.T) {
	var received []interface{}
	registry := newNumberRecordingRegistry(func(value interface{}) { received = append(received, value) })
	_, err := registry.ExecuteTool(context.Background(), "ca_revoke", map[string]interface{}{"reason": float64(7)})
	require.ErrorContains(t, err, "reason")
	assert.Empty(t, received, "the service must not be called")
}

// TestVTPMToolsRefusePCRsThatAreNoList checks that a PCR selection the tool
// cannot read is refused, not taken as no selection.
func TestVTPMToolsRefusePCRsThatAreNoList(t *testing.T) {
	data := base64.StdEncoding.EncodeToString([]byte("sealed data"))
	for _, tool := range []string{"vtpm_quote", "vtpm_bundle_quote", "vtpm_seal", "vtpm_bundle_seal"} {
		for _, pcrs := range []interface{}{nil, float64(7), "7", []interface{}{nil}} {
			var received []interface{}
			registry := newNumberRecordingRegistry(func(value interface{}) { received = append(received, value) })
			_, err := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"data": data, "pcrs": pcrs})
			assert.ErrorContainsf(t, err, "pcrs", "%s pcrs %v", tool, pcrs)
			assert.Emptyf(t, received, "%s pcrs %v must not reach the service", tool, pcrs)
		}
	}
}
