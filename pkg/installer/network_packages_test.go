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

package installer

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestNetworkPackages_Bridges checks that a bridge gets the package its
// interfaces stanza needs; a bridge without a type is written as an OVS one.
func TestNetworkPackages_Bridges(t *testing.T) {
	ovs := networkPackages(&NetworkConfig{Bridges: []BridgeConfig{{Name: "br0"}, {Name: "br1", Type: BridgeTypeOVS}}})
	assert.Equal(t, []string{"ifupdown-ng", "openvswitch"}, ovs)

	linux := networkPackages(&NetworkConfig{Bridges: []BridgeConfig{{Name: "br0", Type: BridgeTypeLinux}}})
	assert.Equal(t, []string{"ifupdown-ng", "bridge"}, linux)
}
