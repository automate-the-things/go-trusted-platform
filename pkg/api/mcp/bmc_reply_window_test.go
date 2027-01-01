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
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// slowDiscoveryRequestTimeout is the server's RequestTimeout in the
// discovery window tests.
const slowDiscoveryRequestTimeout = 50 * time.Millisecond

// slowMCPBMC answers a discovery or a power status after delay, or with the
// context's error when that ends first.
type slowMCPBMC struct {
	platformv1.UnimplementedBMCServiceServer
	delay time.Duration
}

func (f *slowMCPBMC) wait(ctx context.Context) error {
	select {
	case <-time.After(f.delay):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *slowMCPBMC) DiscoverMACs(ctx context.Context, _ *platformv1.BMCDiscoverMACsRequest) (*platformv1.BMCDiscoverMACsResponse, error) {
	if err := f.wait(ctx); err != nil {
		return nil, err
	}
	return &platformv1.BMCDiscoverMACsResponse{Macs: []string{"00:25:90:aa:bb:01"}}, nil
}

func (f *slowMCPBMC) PowerStatus(ctx context.Context, _ *platformv1.BMCPowerStatusRequest) (*platformv1.BMCPowerStatusResponse, error) {
	if err := f.wait(ctx); err != nil {
		return nil, err
	}
	return &platformv1.BMCPowerStatusResponse{State: platformv1.BMCPowerState_BMC_POWER_STATE_ON}, nil
}

func newSlowBMCServer(delay time.Duration) *Server {
	provider := bmcTestProvider{mockServiceProvider: newMockServiceProvider(), server: &slowMCPBMC{delay: delay}}
	server := NewServer(provider, &Config{RequestTimeout: slowDiscoveryRequestTimeout}, newTestLogger())
	server.SetAuthorizationService(nil, &claimsAuthManagerStub{authCtx: &platformtoken.AuthorizedContext{
		Subject: "u", TenantID: "t", Scopes: []string{"bmc:read"},
	}})
	return server
}

// stdioCall sends one tools/call for profile 7 over stdio and returns the
// line the server answers.
func stdioCall(server *Server, tool string) string {
	var out bytes.Buffer
	server.handleStdioRequests(strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","_token":"test-token","arguments":{"profile_id":"7"}}}`+"\n"), &out)
	return out.String()
}

// A discovery that answers after the RequestTimeout still arrives over stdio.
func TestStdioBMCDiscoverMACs_ReplySlowerThanTheRequestTimeoutArrives(t *testing.T) {
	answer := stdioCall(newSlowBMCServer(4*slowDiscoveryRequestTimeout), "platform_bmc_discover_macs")

	assert.Contains(t, answer, "00:25:90:aa:bb:01")
}

// A BMC tool without a window still ends at the RequestTimeout.
func TestStdioBMCPowerStatus_EndsAtTheRequestTimeout(t *testing.T) {
	answer := stdioCall(newSlowBMCServer(time.Minute), "platform_bmc_power_status")

	assert.Contains(t, answer, context.DeadlineExceeded.Error())
}

// The caller's own deadline ends a discovery before its window does.
func TestBMCDiscoverMACs_CallerDeadlineEndsTheCall(t *testing.T) {
	server := newSlowBMCServer(time.Minute)
	req := toolCall(map[string]interface{}{
		"name": "platform_bmc_discover_macs", "_token": "test-token", "arguments": map[string]interface{}{"profile_id": "7"},
	})
	ctx, cancel := context.WithTimeout(context.Background(), slowDiscoveryRequestTimeout)
	defer cancel()

	start := time.Now()
	resp := server.handleRequest(ctx, req)

	require.NotNil(t, resp)
	require.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 30*time.Second)
	assert.NotNil(t, resp.Error)
}
