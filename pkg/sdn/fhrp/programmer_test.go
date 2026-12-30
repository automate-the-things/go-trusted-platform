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

package fhrp

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNetlinkProgrammer_RefusesAnInvalidPrefix(t *testing.T) {
	p := NewNetlinkProgrammer()
	ops := map[string]func(string, netip.Prefix, net.HardwareAddr) error{
		"add":    p.AddAddress,
		"delete": p.DeleteAddress,
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			// lo always exists; the zero prefix fails parsing before netlink
			// is asked to change anything.
			require.Error(t, op("lo", netip.Prefix{}, nil))
		})
	}
}
