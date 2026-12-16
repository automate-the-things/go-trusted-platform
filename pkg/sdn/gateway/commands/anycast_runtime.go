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

package commands

import (
	"context"
	"fmt"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
	sdkattestation "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/attestation"
)

// runsAnycast reports whether this gatewayd runs the transit speaker with
// an anycast: section, so it is the process that needs the verdicts.
func runsAnycast(gwCfg *gateway.GatewayConfig) bool {
	return runs(gwCfg, gwCfg.BGP != nil && gwCfg.Anycast != nil, gateway.ServiceTransit)
}

// wireAnycastRuntime dials platformd for this gateway's own attestation
// verdict, which gates the anycast prefix, only in the gatewayd that runs
// the transit speaker with an anycast: section.
func wireAnycastRuntime(ctx context.Context, cfg *ServeConfig, anchor *trust.Anchor, host *gateway.HostRuntime) error {
	if host == nil || cfg == nil || cfg.Gateway == nil || !runsAnycast(cfg.Gateway) {
		return nil
	}
	client, err := dialPlatformd(ctx, overlayPlatformdConfig(cfg), anchor)
	if err != nil {
		return fmt.Errorf("anycast: dial platformd for verdicts: %w", err)
	}
	host.AnycastVerdicts = &overlayRuntimeVerdicts{client: sdkattestation.NewClientFromGRPC(client.Attestation())}
	host.AnycastPlatform = client
	return nil
}
