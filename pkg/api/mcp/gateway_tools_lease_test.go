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
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// leaseRecorder records the lease time each pool call is given.
type leaseRecorder struct {
	mockServiceProvider
	leases []int64
}

func (r *leaseRecorder) GatewayIPAMPoolCreate(_ context.Context, req *IPAMPoolCreateRequest) (interface{}, error) {
	r.leases = append(r.leases, req.LeaseDurationSeconds)
	return map[string]interface{}{}, nil
}

func (r *leaseRecorder) GatewayIPAMPoolUpdate(_ context.Context, _ string, req *IPAMPoolUpdateRequest) (interface{}, error) {
	var lease int64
	if req.LeaseDurationSeconds != nil {
		lease = *req.LeaseDurationSeconds
	}
	r.leases = append(r.leases, lease)
	return map[string]interface{}{}, nil
}

// poolArgs are the arguments of each pool tool without a lease time.
func poolArgs() map[string]map[string]interface{} {
	return map[string]map[string]interface{}{
		"gateway_ipam_pool_create": {"name": "lab", "cidr": "198.18.9.0/24"},
		"gateway_ipam_pool_update": {"pool_id": "lab"},
	}
}

// TestIPAMPoolTools_LeaseTimeRefused refuses a lease time that is no whole
// number of seconds, is negative or does not fit a duration, with the argument
// and the value in the error, and never calls the service.
func TestIPAMPoolTools_LeaseTimeRefused(t *testing.T) {
	values := []struct {
		value any
		named string
	}{
		{1.5, "1.5"},
		{json.Number("1.5"), "1.5"},
		{"1.5", "1.5"},
		{"an hour", "an hour"},
		{"", `""`},
		{true, "true"},
		{[]interface{}{float64(60)}, "60"},
		{float64(-1), "-1"},
		{json.Number("-1"), "-1"},
		{json.Number("-1e-400"), "-1e-400"},
		{json.Number("1e-400"), "1e-400"},
		{json.Number("59.99999999999999999999"), "59.99999999999999999999"},
		{json.Number("12.5e0"), "12.5e0"},
		{json.Number("1e10"), "1e10"},
		{json.Number("1e99999999999"), "1e99999999999"},
		{json.Number("-1e99999999999"), "-1e99999999999"},
		{json.Number("36e"), "36e"},
		{json.Number(""), "whole number"},
		{"-60", "-60"},
		{math.Inf(1), "Inf"},
		{math.NaN(), "NaN"},
		{float64(1e30), "1e+30"},
		{"18446744073709551615", "18446744073709551615"},
		{float64(9223372037), "9223372037"},
	}
	for tool := range poolArgs() {
		for _, tc := range values {
			t.Run(fmt.Sprintf("%s %T %v", tool, tc.value, tc.value), func(t *testing.T) {
				svc := &leaseRecorder{}
				r := NewToolRegistry(svc, logging.NewLogger(slog.LevelError, io.Discard))
				args := poolArgs()[tool]
				args["lease_duration_seconds"] = tc.value

				_, err := r.ExecuteTool(context.Background(), tool, args)

				require.ErrorContains(t, err, "lease_duration_seconds")
				assert.ErrorContains(t, err, tc.named)
				assert.Equal(t, codes.InvalidArgument, status.Code(err))
				assert.Empty(t, svc.leases, "the service is not called")
			})
		}
	}
}

// TestIPAMPoolTools_LeaseTimePassedOn passes on a whole number of seconds in
// each form a client sends it, and for an argument that is not given 0 on a
// create and no lease time on an update.
func TestIPAMPoolTools_LeaseTimePassedOn(t *testing.T) {
	values := []struct {
		value any
		want  int64
	}{
		{nil, 0},
		{float64(0), 0},
		{float64(3600), 3600},
		{json.Number("3600"), 3600},
		{json.Number("3600.0"), 3600},
		{json.Number("3.6e3"), 3600},
		{json.Number("36E+2"), 3600},
		{json.Number("36000e-1"), 3600},
		{json.Number("0.0"), 0},
		{json.Number("0e99999999999"), 0},
		{"3600", 3600},
		{int(3600), 3600},
		{int64(9223372036), 9223372036},
	}
	for tool := range poolArgs() {
		for _, tc := range values {
			svc := &leaseRecorder{}
			r := NewToolRegistry(svc, logging.NewLogger(slog.LevelError, io.Discard))
			args := poolArgs()[tool]
			args["lease_duration_seconds"] = tc.value

			_, err := r.ExecuteTool(context.Background(), tool, args)

			require.NoError(t, err, "%s %v", tool, tc.value)
			assert.Equal(t, []int64{tc.want}, svc.leases, "%s %v", tool, tc.value)
		}
		svc := &leaseRecorder{}
		r := NewToolRegistry(svc, logging.NewLogger(slog.LevelError, io.Discard))
		_, err := r.ExecuteTool(context.Background(), tool, poolArgs()[tool])
		require.NoError(t, err, tool)
		assert.Equal(t, []int64{0}, svc.leases, tool)
	}
}

// TestIPAMPoolUpdate_LeaseTimeSchema advertises the null that keeps the pool's
// lease time, so that a client that checks its call against the schema sends it.
func TestIPAMPoolUpdate_LeaseTimeSchema(t *testing.T) {
	r := NewToolRegistry(&mockServiceProvider{}, logging.NewLogger(slog.LevelError, io.Discard))
	for _, tool := range r.ListTools() {
		if tool.Name != "gateway_ipam_pool_update" {
			continue
		}
		properties, ok := tool.InputSchema["properties"].(map[string]interface{})
		require.True(t, ok)
		lease, ok := properties["lease_duration_seconds"].(map[string]interface{})
		require.True(t, ok)
		assert.ElementsMatch(t, []string{"integer", "null"}, lease["type"])
		assert.Contains(t, lease["description"], "0 = never expire")
		assert.Contains(t, lease["description"], "null")
		return
	}
	t.Fatal("gateway_ipam_pool_update is not registered")
}

// TestZoneTools_ArgumentOfAnotherKindRefused refuses a zone offset that is no
// whole number and a switch that is no boolean, with the argument and the value
// in the error, and never calls the service.
func TestZoneTools_ArgumentOfAnotherKindRefused(t *testing.T) {
	values := []struct {
		key   string
		value any
		named string
	}{
		{"offset", 9.5, "9.5"},
		{"offset", "nine", "nine"},
		{"offset", true, "true"},
		{"internet_ingress", "false", "false"},
		{"internet_ingress", float64(1), "1"},
		{"isolate", "true", "true"},
		{"isolate", float64(1), "1"},
		{"oob", "yes", "yes"},
	}
	for _, tool := range []string{"gateway_zone_create", "gateway_zone_update"} {
		for _, tc := range values {
			t.Run(fmt.Sprintf("%s %s %v", tool, tc.key, tc.value), func(t *testing.T) {
				svc := &mockServiceProvider{}
				r := NewToolRegistry(svc, logging.NewLogger(slog.LevelError, io.Discard))
				args := map[string]interface{}{"name": "lab", "offset": float64(9)}
				args[tc.key] = tc.value

				_, err := r.ExecuteTool(context.Background(), tool, args)

				require.ErrorContains(t, err, tc.key)
				assert.ErrorContains(t, err, tc.named)
				assert.Equal(t, codes.InvalidArgument, status.Code(err))
				assert.Nil(t, svc.lastZoneCreate)
				assert.Nil(t, svc.lastZoneUpdate)
			})
		}
	}
}

// TestZoneTools_SwitchesPassedOn passes on each switch of a zone, and false for
// one that is not given or is null.
func TestZoneTools_SwitchesPassedOn(t *testing.T) {
	svc := &mockServiceProvider{}
	r := NewToolRegistry(svc, logging.NewLogger(slog.LevelError, io.Discard))

	_, err := r.ExecuteTool(context.Background(), "gateway_zone_create", map[string]interface{}{
		"name": "lab", "offset": "9", "internet_ingress": true, "isolate": nil,
	})
	require.NoError(t, err)
	assert.Equal(t, uint8(9), svc.lastZoneCreate.Offset)
	assert.True(t, svc.lastZoneCreate.InternetIngress)
	assert.False(t, svc.lastZoneCreate.Isolate)
	assert.False(t, svc.lastZoneCreate.OOB)

	_, err = r.ExecuteTool(context.Background(), "gateway_zone_update", map[string]interface{}{
		"name": "lab", "isolate": true, "oob": true, "internet_ingress": false,
	})
	require.NoError(t, err)
	assert.Equal(t, uint8(0), svc.lastZoneUpdate.Offset)
	assert.False(t, svc.lastZoneUpdate.InternetIngress)
	assert.True(t, svc.lastZoneUpdate.Isolate)
	assert.True(t, svc.lastZoneUpdate.OOB)
}
