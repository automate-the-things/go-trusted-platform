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
	"fmt"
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
	if standardPort(port) {
		return address
	}
	return net.JoinHostPort(address, strconv.Itoa(port))
}

// standardPort reports whether port is one of the standard ports of the one
// controller at an address: 0 (not set), 443 (Redfish) or 623 (IPMI).
func standardPort(port int) bool {
	return port == 0 || port == 443 || port == ipmiBMCPort
}

// checkAlternatePort refuses to send cfg's account to another port of
// cfg.Address unless both ports are known to be the same controller's. Only
// the standard ports are: on any other port the service at alternate can be a
// different controller, which must not receive this one's password.
func checkAlternatePort(cfg *Config, alternate int) error {
	if cfg.Port == alternate || standardPort(cfg.Port) {
		return nil
	}
	return ErrInvalidConfig{
		Field: "port",
		Reason: fmt.Sprintf("the account of the controller on port %d is not sent to port %d: "+
			"the two ports are not known to be one controller", cfg.Port, alternate),
	}
}
