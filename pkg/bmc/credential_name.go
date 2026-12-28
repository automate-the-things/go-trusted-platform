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

package bmc

import (
	"net"
	"strconv"
)

// CredentialName returns the CredentialStore name of the account of the BMC
// at address and port. Every reader and writer of a stored account uses it,
// so two controllers behind one host on different ports never share an
// account. Port 0 (not set), 443 (Redfish) and 623 (IPMI) are the standard
// ports of one controller, whose protocols share its accounts: the name is
// the address alone. Any other port is part of the name, as net.JoinHostPort
// writes it, so an IPv6 address keeps its own colons apart from the port's.
func CredentialName(address string, port int) string {
	switch port {
	case 0, 443, ipmiBMCPort:
		return address
	}
	return net.JoinHostPort(address, strconv.Itoa(port))
}
