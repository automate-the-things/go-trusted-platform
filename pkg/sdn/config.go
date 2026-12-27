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

// Package sdn provides software-defined networking configuration and
// orchestration for the trusted platform.
//
// The sdn section declares an environment (sdn.environment); every VLAN,
// subnet, IPAM pool and port-class VLAN list of the built-in zones is derived
// from it by package netplan. Validate builds that plan. The section declares
// no zone and no pool: an operator's zones and pools are objects of the API
// (SPEC row platform-writer-class).
package sdn

import (
	"fmt"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/fabric"
	ipsecconfig "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipsec/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
)

// ErrInvalidConfig indicates the SDN configuration is nil or invalid.
type ErrInvalidConfig struct{}

// Error implements the error interface.
func (ErrInvalidConfig) Error() string { return "sdn: invalid configuration" }

// ErrInvalidOVSSocket indicates the OVS socket path is empty.
type ErrInvalidOVSSocket struct{}

// Error implements the error interface.
func (ErrInvalidOVSSocket) Error() string { return "sdn: ovs socket path is required" }

// ErrInvalidBridge indicates the OVS bridge name is empty.
type ErrInvalidBridge struct{}

// Error implements the error interface.
func (ErrInvalidBridge) Error() string { return "sdn: ovs bridge name is required" }

// ErrEnvironmentRequired indicates an enabled SDN section has no
// environment: nothing can be numbered without one.
type ErrEnvironmentRequired struct{}

// Error implements the error interface.
func (ErrEnvironmentRequired) Error() string {
	return "sdn: sdn.environment is required when sdn is enabled (the environment number E numbers every zone)"
}

// ErrIPAMBackendUnconfigured indicates the "quicbaas" backend was requested
// but no QuicBaaS SDK client is available.
type ErrIPAMBackendUnconfigured struct {
	// Backend is the requested backend name.
	Backend string
}

// Error implements the error interface.
func (e ErrIPAMBackendUnconfigured) Error() string {
	return fmt.Sprintf("sdn: ipam backend %q requires a configured quicbaas client", e.Backend)
}

// ErrIPAMBackendUnknown indicates an unrecognised IPAM backend name.
type ErrIPAMBackendUnknown struct {
	// Backend is the unrecognised backend name.
	Backend string
}

// Error implements the error interface.
func (e ErrIPAMBackendUnknown) Error() string {
	return fmt.Sprintf("sdn: unknown ipam backend %q", e.Backend)
}

// ErrManagementVPNUnknownZone indicates the management VPN allow_to list
// references a zone that is not declared in the resolved zone set.
type ErrManagementVPNUnknownZone struct {
	// Zone is the undeclared zone name.
	Zone string
}

// Error implements the error interface.
func (e ErrManagementVPNUnknownZone) Error() string {
	return fmt.Sprintf("sdn: management_vpn allow_to references undeclared zone %q", e.Zone)
}

// Config is the top-level SDN configuration.
type Config struct {
	// Enabled controls whether SDN functionality is active.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`

	// Controller enables this node as an SDN controller.
	Controller bool `yaml:"controller" json:"controller" mapstructure:"controller"`

	// Environment is the environment this node belongs to: its number, the
	// IPv4 base, the deployment ULA and any explicit numbering overrides.
	// Required when Enabled; every VLAN, subnet and pool is derived from it.
	Environment *netplan.Environment `yaml:"environment,omitempty" json:"environment,omitempty" mapstructure:"environment"`

	// OVS configures the Open vSwitch connection.
	OVS *OVSConfig `yaml:"ovs,omitempty" json:"ovs,omitempty" mapstructure:"ovs"`

	// IPAM configures IP address management. The plan's pools (one per
	// zone, plus the IPAM ranges) are created automatically and are
	// read-only; every other pool is made through the API.
	IPAM *IPAMConfig `yaml:"ipam,omitempty" json:"ipam,omitempty" mapstructure:"ipam"`

	// DHCP configures the DHCP server.
	DHCP *DHCPConfig `yaml:"dhcp,omitempty" json:"dhcp,omitempty" mapstructure:"dhcp"`

	// Overlay configures VXLAN overlay networking.
	Overlay *OverlayConfig `yaml:"overlay,omitempty" json:"overlay,omitempty" mapstructure:"overlay"`

	// Gateway configures the SDN gateway node.
	Gateway *GatewayConfig `yaml:"gateway,omitempty" json:"gateway,omitempty" mapstructure:"gateway"`

	// Fabric configures the physical switch fabric: the switches, their
	// peer links and LAGs, and the class of every platform port.
	Fabric *fabric.FabricConfig `yaml:"fabric,omitempty" json:"fabric,omitempty" mapstructure:"fabric"`

	// Identity controls device-identity issuance behaviour (e.g. whether the
	// network zone is encoded into IDevID / ACME device-enrollment certificates).
	Identity *IdentityConfig `yaml:"identity,omitempty" json:"identity,omitempty" mapstructure:"identity"`

	// ManagementVPN configures the admin VPN that provides authenticated
	// operator access to management endpoints on the gateway.
	ManagementVPN *ManagementVPNConfig `yaml:"management_vpn,omitempty" json:"management_vpn,omitempty" mapstructure:"management_vpn"`

	// resolvedZones and plan are populated by Validate. They are unexported
	// so only callers that successfully validated the config reach them.
	resolvedZones []zone.ZoneConfig
	plan          *netplan.Plan
}

// ResolvedZones returns the merged zone set produced during Validate. It
// returns nil when Validate has not been called or failed.
func (c *Config) ResolvedZones() []zone.ZoneConfig {
	if c == nil {
		return nil
	}
	return c.resolvedZones
}

// Plan returns the network plan derived during Validate, or nil when
// Validate has not been called, failed, or SDN is disabled.
func (c *Config) Plan() *netplan.Plan {
	if c == nil {
		return nil
	}
	return c.plan
}

// ZoneIndex returns a map from zone name to ZoneConfig built from the
// resolved zone set. It returns an empty map when Validate has not been
// called or failed.
func (c *Config) ZoneIndex() map[zone.Zone]zone.ZoneConfig {
	if c == nil {
		return map[zone.Zone]zone.ZoneConfig{}
	}
	idx := make(map[zone.Zone]zone.ZoneConfig, len(c.resolvedZones))
	for _, z := range c.resolvedZones {
		idx[z.Name] = z
	}
	return idx
}

// GatewayDatapathSocket returns the gateway section's datapath-socket, or
// empty when the SDN config, the gateway section or the socket is unset.
// It is safe on a nil *Config.
func (c *Config) GatewayDatapathSocket() string {
	if c == nil || c.Gateway == nil {
		return ""
	}
	return c.Gateway.DatapathSocket
}

// Validate checks the SDN configuration for internal consistency and derives
// the network plan. On success ResolvedZones() and Plan() are populated.
func (c *Config) Validate() error {
	if c == nil {
		return ErrInvalidConfig{}
	}
	if !c.Enabled {
		return nil
	}
	// The backend name comes first: an OVS error is runtime-deferrable to
	// a caller, and it must not hide a removed backend (#3352).
	if c.IPAM != nil {
		if err := validateIPAMBackend(c.IPAM.Backend); err != nil {
			return err
		}
	}
	if c.OVS != nil {
		if err := c.OVS.Validate(); err != nil {
			return err
		}
	}
	if c.IPAM != nil {
		if err := c.IPAM.Validate(); err != nil {
			return err
		}
	}
	if c.Environment == nil {
		return ErrEnvironmentRequired{}
	}

	resolved, err := zone.Resolve(nil)
	if err != nil {
		return err
	}
	if err := zone.Validate(resolved); err != nil {
		return err
	}
	plan, err := netplan.New(*c.Environment, resolved)
	if err != nil {
		return err
	}

	if c.Fabric != nil {
		if err := c.Fabric.Validate(); err != nil {
			return err
		}
	}

	if c.ManagementVPN != nil {
		if err := c.ManagementVPN.validate(resolved); err != nil {
			return err
		}
	}

	if c.Overlay != nil {
		if err := c.Overlay.IPsec.Validate(); err != nil {
			return err
		}
	}

	c.resolvedZones = resolved
	c.plan = plan
	return nil
}

// OVSConfig configures the Open vSwitch connection.
type OVSConfig struct {
	// Socket is the path to the OVSDB Unix socket.
	Socket string `yaml:"socket" json:"socket" mapstructure:"socket"`

	// Bridge is the OVS bridge name.
	Bridge string `yaml:"bridge" json:"bridge" mapstructure:"bridge"`

	// Datapath is the OVS datapath type (e.g., "system", "netdev").
	Datapath string `yaml:"datapath" json:"datapath" mapstructure:"datapath"`

	// Protocols is the list of OpenFlow protocol versions to enable.
	Protocols []string `yaml:"protocols,omitempty" json:"protocols,omitempty" mapstructure:"protocols"`

	// HWOffload enables hardware flow offload (tc-flower) in
	// ovs-vswitchd via the Open_vSwitch other_config:hw-offload key.
	// Changing this value requires an ovs-vswitchd restart to take effect.
	HWOffload bool `yaml:"hw-offload,omitempty" json:"hw_offload,omitempty" mapstructure:"hw-offload"`

	// TCPolicy selects the tc offload policy ("none", "skip_sw",
	// "skip_hw"). Only meaningful when HWOffload is enabled.
	TCPolicy string `yaml:"tc-policy,omitempty" json:"tc_policy,omitempty" mapstructure:"tc-policy"`

	// DPDK configures the DPDK userspace datapath. Requires
	// Datapath == "netdev".
	DPDK *DPDKConfig `yaml:"dpdk,omitempty" json:"dpdk,omitempty" mapstructure:"dpdk"`
}

// DPDKConfig configures DPDK initialization for the OVS userspace
// ("netdev") datapath. The keys map onto Open_vSwitch
// other_config:dpdk-* entries.
type DPDKConfig struct {
	// Init enables DPDK initialization (other_config:dpdk-init).
	// Changing this value requires an ovs-vswitchd restart to take effect.
	Init bool `yaml:"init" json:"init" mapstructure:"init"`

	// SocketMem is the hugepage memory to preallocate per NUMA socket,
	// in MB (other_config:dpdk-socket-mem, e.g. "1024,1024").
	SocketMem string `yaml:"socket-mem,omitempty" json:"socket_mem,omitempty" mapstructure:"socket-mem"`

	// LCoreMask is the CPU core bitmask for DPDK lcore threads
	// (other_config:dpdk-lcore-mask, e.g. "0x1").
	LCoreMask string `yaml:"lcore-mask,omitempty" json:"lcore_mask,omitempty" mapstructure:"lcore-mask"`

	// PMDCPUMask is the CPU core bitmask for DPDK poll-mode-driver
	// threads (other_config:pmd-cpu-mask, e.g. "0x6").
	PMDCPUMask string `yaml:"pmd-cpu-mask,omitempty" json:"pmd_cpu_mask,omitempty" mapstructure:"pmd-cpu-mask"`

	// NRxq is the number of receive queues for DPDK ports. Applied
	// per-interface (options:n_rxq) when DPDK ports are created.
	NRxq int `yaml:"n-rxq,omitempty" json:"n_rxq,omitempty" mapstructure:"n-rxq"`

	// Extra holds additional Open_vSwitch other_config keys merged
	// verbatim after the derived dpdk-* keys.
	Extra map[string]string `yaml:"extra,omitempty" json:"extra,omitempty" mapstructure:"extra"`
}

// Validate checks the OVS configuration.
func (c *OVSConfig) Validate() error {
	if c == nil {
		return nil
	}
	if c.Socket == "" {
		return ErrInvalidOVSSocket{}
	}
	if c.Bridge == "" {
		return ErrInvalidBridge{}
	}
	switch c.TCPolicy {
	case "", "none", "skip_sw", "skip_hw":
	default:
		return ErrInvalidTCPolicy{Policy: c.TCPolicy}
	}
	if c.TCPolicy != "" && !c.HWOffload {
		return ErrTCPolicyWithoutHWOffload{}
	}
	if c.DPDK != nil && c.Datapath != "netdev" {
		return ErrDPDKRequiresNetdev{Datapath: c.Datapath}
	}
	return nil
}

// IPAMConfig configures IP address management.
type IPAMConfig struct {
	// Backend is the IPAM storage backend ("memory" or "quicbaas").
	// Defaults to "memory" when empty.
	// "quicbaas" requires the platform QuicBaaS SDK client to be configured.
	Backend string `yaml:"backend" json:"backend" mapstructure:"backend"`

	// ASN is the Autonomous System Number for this platform. Used by BGP
	// and public subnet announcements.
	ASN uint32 `yaml:"asn,omitempty" json:"asn,omitempty" mapstructure:"asn"`
}

// Validate checks the IPAM configuration for correctness.
func (c *IPAMConfig) Validate() error {
	if c == nil {
		return nil
	}
	return validateIPAMBackend(c.Backend)
}

// validateIPAMBackend accepts only the backends platformd builds. Any other
// name, including "dht" (removed by the p2p-legacy-removal row), is a
// configuration error, never a silent fall back to memory.
func validateIPAMBackend(name string) error {
	switch name {
	case "", "memory", "quicbaas":
		return nil
	default:
		return ErrIPAMBackendUnknown{Backend: name}
	}
}

// DHCPConfig configures the DHCP server.
type DHCPConfig struct {
	// Enabled controls whether the DHCP server is active.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`

	// Interface is the network interface to bind the DHCP server to.
	Interface string `yaml:"interface" json:"interface" mapstructure:"interface"`
}

// OverlayConfig configures VXLAN overlay networking.
type OverlayConfig struct {
	// Enabled controls whether overlay networking is active.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`

	// VXLANPort is the UDP port for VXLAN encapsulation.
	VXLANPort uint16 `yaml:"vxlan-port,omitempty" json:"vxlan_port,omitempty" mapstructure:"vxlan-port"`

	// UnderlayInterface is the network interface VXLAN underlay traffic leaves
	// by (e.g. "eth0", "bond0"; "lo" for a loopback VTEP). Required without
	// IPsec: there is no default, and an enabled overlay without it refuses to
	// start. With IPsec it may be unset or name the fabric interface.
	UnderlayInterface string `yaml:"underlay-interface,omitempty" json:"underlay_interface,omitempty" mapstructure:"underlay-interface"`

	// VTEPAddress is the address this node registers as its VTEP and sources
	// VXLAN from when IPsec is off. Empty uses the platform public-ipv4 key
	// (docs/daemon/configuration.md#public-addresses);
	// with neither, an enabled overlay refuses to start. A single-node or test
	// overlay sets 127.0.0.1 explicitly. With IPsec the VTEP is always
	// ipsec.local-address and this field is ignored.
	VTEPAddress string `yaml:"vtep-address,omitempty" json:"vtep_address,omitempty" mapstructure:"vtep-address"`

	// IPsec protects the underlay with host-to-host transport SAs between
	// VTEPs and fails closed without them (docs/sdn/overlay/).
	IPsec *ipsecconfig.Config `yaml:"ipsec,omitempty" json:"ipsec,omitempty" mapstructure:"ipsec"`
}

// GatewayConfig configures the SDN gateway node.
type GatewayConfig struct {
	// Enabled controls whether gateway functionality is active.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`

	// DatapathSocket is the control socket of gatewayd's datapath child
	// (`<process.runtime-dir>/datapath.sock`, normally
	// /run/gatewayd/datapath.sock). platformd serves the load-balancer,
	// NAT64 and perf verbs from it over live IPC (#660). Empty leaves the
	// load-balancer and NAT64 verbs unavailable and perf on platformd's
	// local OVS connection.
	DatapathSocket string `yaml:"datapath-socket,omitempty" json:"datapath_socket,omitempty" mapstructure:"datapath-socket"`
}

// ManagementVPNConfig configures the admin VPN on the gateway.
// Admins access management/control endpoints through this authenticated tunnel;
// operator workstations are never dual-homed onto a data zone.
//
// Doc reference: docs/architecture/reference-network.md §Management access
// YAML form:
//
//	management_vpn: {enabled: true, type: wireguard, allow_to: [management]}
type ManagementVPNConfig struct {
	// Enabled controls whether the management VPN is active.
	// Gateways SHOULD expose this by default.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`

	// Type is the VPN protocol. Currently only "wireguard" is defined by the
	// reference architecture. The field is included for future extensibility.
	Type string `yaml:"type,omitempty" json:"type,omitempty" mapstructure:"type"`

	// AllowTo lists the zone names that this VPN admin subnet is permitted to
	// reach. The reference architecture restricts this to ["management"].
	// Each name must resolve to a declared zone.
	AllowTo []string `yaml:"allow_to,omitempty" json:"allow_to,omitempty" mapstructure:"allow_to"`
}

// validate checks the management VPN configuration against the resolved zone
// set. All zone names in AllowTo must be declared.
func (c *ManagementVPNConfig) validate(resolved []zone.ZoneConfig) error {
	if c == nil || !c.Enabled {
		return nil
	}
	zoneSet := make(map[string]struct{}, len(resolved))
	for _, z := range resolved {
		zoneSet[string(z.Name)] = struct{}{}
	}
	for _, name := range c.AllowTo {
		if _, ok := zoneSet[name]; !ok {
			return ErrManagementVPNUnknownZone{Zone: name}
		}
	}
	return nil
}

// IdentityConfig controls device-identity certificate issuance behaviour.
type IdentityConfig struct {
	// EncodeZoneInCert, when true, instructs the IDevID issuance and ACME
	// device-enrollment paths to embed the network zone in the issued
	// certificate using the OIDTPNetworkZone extension
	// (1.3.6.1.4.1.29377.101.21). The zone value is taken from the device
	// profile's post-enrollment NetworkPhaseConfig.Zone, falling back to
	// DeviceProfile.Zone. For the platform's own self-IDevID, PlatformZone
	// is used. Certificate issuance fails with a typed error when this flag
	// is true and no zone can be resolved.
	EncodeZoneInCert bool `yaml:"encode_zone_in_cert" json:"encode_zone_in_cert" mapstructure:"encode_zone_in_cert"`

	// PlatformZone is the zone name embedded in the platform's own self-IDevID
	// certificate when EncodeZoneInCert is true. Defaults to "control-plane"
	// when empty and EncodeZoneInCert is true: the platform lives in the
	// control-plane zone, and management carries BMCs only.
	PlatformZone string `yaml:"platform_zone,omitempty" json:"platform_zone,omitempty" mapstructure:"platform_zone"`
}

// ResolvedPlatformZone returns the effective platform zone, applying the
// "control-plane" default when PlatformZone is empty.
func (c *IdentityConfig) ResolvedPlatformZone() string {
	if c == nil {
		return ""
	}
	if c.PlatformZone != "" {
		return c.PlatformZone
	}
	return string(zone.ZoneControlPlane)
}
