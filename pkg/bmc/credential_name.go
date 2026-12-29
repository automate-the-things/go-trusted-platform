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
// account. A caller with a Config uses ConfigCredentialName, which also tells
// Redfish on port 623 and IPMI on a port of its own apart. Port 0 (not set),
// 443 (Redfish) and 623 (IPMI) are the standard ports of one controller, whose
// protocols share its accounts: the name is the address alone. Any other port
// is part of the name, as net.JoinHostPort writes it, so an IPv6 address keeps
// its own colons apart from the port's.
func CredentialName(address string, port int) string {
	if standardPort(port) {
		return address
	}
	return net.JoinHostPort(address, strconv.Itoa(port))
}

// ConfigCredentialName returns the CredentialStore name of the account of
// the controller cfg connects to. It is CredentialName of cfg's address and
// port, with two exceptions. Redfish on port 623 is an HTTPS service on TCP
// 623, not the IPMI service on UDP 623 whose controller has its HTTPS on 443,
// so it is a controller of its own and the port is part of its name. IPMI on
// a port other than 623 is a UDP service, which the HTTPS service on the TCP
// port of the same number is not known to belong to: its name has "udp-"
// before the port.
func ConfigCredentialName(cfg *Config) string {
	if IPMIOnOwnPort(cfg) {
		return net.JoinHostPort(cfg.Address, "udp-"+strconv.Itoa(cfg.Port))
	}
	if redfishOnIPMIPort(cfg) {
		return net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port))
	}
	return CredentialName(cfg.Address, cfg.Port)
}

// IPMIOnOwnPort reports whether cfg connects to an IPMI service on a UDP
// port other than the standard 623. No HTTPS port is known to belong to such
// a controller, not even the TCP port of the same number.
func IPMIOnOwnPort(cfg *Config) bool {
	return cfg.Protocol == ProtocolIPMI && cfg.Port != 0 && cfg.Port != ipmiBMCPort
}

// webConfig returns a copy of cfg for the HTTPS service of its controller:
// the port is the one HTTPSEndpoint gives, so the service that gets the
// account is the one whose certificate is trusted. An IPMI service on a port
// of its own has no known HTTPS service and is refused.
func webConfig(cfg *Config) (*Config, error) {
	if IPMIOnOwnPort(cfg) {
		return nil, ErrInvalidConfig{
			Field: "port",
			Reason: fmt.Sprintf("the HTTPS port of the IPMI controller on port %d is not known; "+
				"use a Redfish configuration of that controller", cfg.Port),
		}
	}
	web := *cfg
	if !redfishOnIPMIPort(cfg) && standardPort(cfg.Port) {
		web.Port = redfishHTTPSPort
	}
	web.Protocol = ProtocolRedfish
	return &web, nil
}

// redfishHTTPSPort is the standard HTTPS port of a controller.
const redfishHTTPSPort = 443

// redfishOnIPMIPort reports whether cfg connects to a Redfish service on TCP
// port 623. The IPMI service on UDP 623 is not known to be the same
// controller.
func redfishOnIPMIPort(cfg *Config) bool {
	return cfg.Port == ipmiBMCPort && cfg.Protocol == ProtocolRedfish
}

// standardPort reports whether port is one of the standard ports of the one
// controller at an address: 0 (not set), 443 (Redfish) or 623 (IPMI).
func standardPort(port int) bool {
	return port == 0 || port == redfishHTTPSPort || port == ipmiBMCPort
}

// checkAlternatePort refuses to send cfg's account to another port of
// cfg.Address unless both ports are known to be the same controller's. Only
// the standard ports are: on any other port the service at alternate can be a
// different controller, which must not receive this one's password. Redfish on
// port 623 is such another port, also when alternate is the IPMI port 623. So
// is any port for an IPMI service on a port of its own.
func checkAlternatePort(cfg *Config, alternate int) error {
	if !redfishOnIPMIPort(cfg) && !IPMIOnOwnPort(cfg) && (cfg.Port == alternate || standardPort(cfg.Port)) {
		return nil
	}
	return ErrInvalidConfig{
		Field: "port",
		Reason: fmt.Sprintf("the account of the controller on port %d is not sent to port %d: "+
			"the two ports are not known to be one controller", cfg.Port, alternate),
	}
}
