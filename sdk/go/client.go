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

package platform

import (
	"context"
	"errors"
	"os"
	"sync"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	dekpb "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen/dekpb"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport"
)

// Client represents a connection to the platform daemon.
// It provides access to all service clients and manages the underlying connection.
//
// All services are exposed as platform services. Implementation details like
// the underlying data stores are abstracted away. Services are accessed through
// the platform's gRPC API.
//
// In addition to platformd service clients, the platform SDK Client
// also exposes a separate connection to the QuicBaaS daemon
// (quicbaasd) via QuicBaaS(). platformd and quicbaasd are independent
// processes and the two connections are independent. Constructing a
// Client without WithQuicBaaSAddr is supported; QuicBaaS() then returns
// ErrQuicBaaSNotConfigured.
type Client interface {
	// Core Platform Services
	Daemon() platformv1.PlatformDaemonClient
	TPM() platformv1.TPMServiceClient
	CA() platformv1.CAServiceClient
	Device() platformv1.DeviceServiceClient
	VTPM() platformv1.VTPMServiceClient
	SDN() platformv1.SDNServiceClient
	Compute() platformv1.ComputeServiceClient
	BMC() platformv1.BMCServiceClient
	IDevID() platformv1.IDevIDServiceClient
	Attestation() platformv1.AttestationServiceClient
	Tenant() platformv1.TenantServiceClient
	PXE() platformv1.PXEServiceClient
	DNS() platformv1.DNSServiceClient
	NTP() platformv1.NTPServiceClient
	VPN() platformv1.VPNServiceClient
	Gateway() platformv1.GatewayServiceClient
	Proxy() platformv1.ProxyServiceClient
	Overlay() platformv1.OverlayServiceClient
	Registry() platformv1.RegistryServiceClient
	Cluster() platformv1.ClusterServiceClient
	PIV() platformv1.PIVServiceClient
	FIDO2() platformv1.FIDO2ServiceClient
	Ceremony() platformv1.CeremonyServiceClient
	LUKS() platformv1.LUKSServiceClient
	Switch() platformv1.SwitchServiceClient

	// ConfigDelivery returns the config-delivery provisioning client
	// (nonce issuance, pre-enrollment config fetch, remote Secure Boot
	// digest signing, provisioning session management).
	ConfigDelivery() platformv1.ConfigDeliveryServiceClient

	// Cache, Scheduler, Messaging and ObjectStorage return the clients of the application
	// services platformd serves over the composed go-quicbaas SDK.
	Cache() platformv1.CacheServiceClient
	Scheduler() platformv1.SchedulerServiceClient
	Messaging() platformv1.MessagingServiceClient
	ObjectStorage() platformv1.ObjectStorageServiceClient

	// Security Platform Services
	IAM() platformv1.PlatformIAMServiceClient
	KMS() platformv1.KeyManagementServiceClient
	Barrier() platformv1.BarrierServiceClient

	// DEK returns the quicbaas.kms.v1 DEKManagement client platformd
	// registers beside its own services, carried by this client's transport.
	DEK() dekpb.DEKManagementClient

	// Invitation returns the tenant invitation client; EAB returns the ACME
	// External Account Binding client.
	Invitation() platformv1.InvitationServiceClient
	EAB() platformv1.EABServiceClient

	// QuicBaaS returns the QuicBaaS SDK client used to reach quicbaasd.
	// Returns ErrQuicBaaSNotConfigured when no QuicBaaS address was
	// supplied at construction time, and ErrQuicBaaSInitFailed when
	// construction was attempted but failed.
	QuicBaaS() (quicbaassdk.Client, error)

	// Connection management
	Close() error
	IsConnected() bool
	Protocol() Protocol

	// Health check
	Ping(ctx context.Context) error

	// Capabilities returns the list the server serves at
	// GET /api/v1/capabilities, unchanged: every service and every
	// operation, the disabled ones included with their reason. The server
	// serves the list over REST only; on any other transport the call
	// returns ErrCapabilitiesUnsupported.
	Capabilities(ctx context.Context) ([]Capability, error)
}

// ServiceClients holds all the gRPC service client interfaces.
// This is used internally by client implementations to initialize service clients.
type ServiceClients struct {
	Daemon      platformv1.PlatformDaemonClient
	TPM         platformv1.TPMServiceClient
	CA          platformv1.CAServiceClient
	Device      platformv1.DeviceServiceClient
	VTPM        platformv1.VTPMServiceClient
	IAM         platformv1.PlatformIAMServiceClient
	KMS         platformv1.KeyManagementServiceClient
	Barrier     platformv1.BarrierServiceClient
	DEK         dekpb.DEKManagementClient
	SDN         platformv1.SDNServiceClient
	Compute     platformv1.ComputeServiceClient
	BMC         platformv1.BMCServiceClient
	IDevID      platformv1.IDevIDServiceClient
	Attestation platformv1.AttestationServiceClient
	Tenant      platformv1.TenantServiceClient
	PXE         platformv1.PXEServiceClient
	DNS         platformv1.DNSServiceClient
	NTP         platformv1.NTPServiceClient
	VPN         platformv1.VPNServiceClient
	Gateway     platformv1.GatewayServiceClient
	Proxy       platformv1.ProxyServiceClient
	Overlay     platformv1.OverlayServiceClient
	Registry    platformv1.RegistryServiceClient
	Cluster     platformv1.ClusterServiceClient
	PIV         platformv1.PIVServiceClient
	FIDO2       platformv1.FIDO2ServiceClient
	Ceremony    platformv1.CeremonyServiceClient
	LUKS        platformv1.LUKSServiceClient
	Switch      platformv1.SwitchServiceClient

	// ConfigDelivery is the config-delivery provisioning service client.
	ConfigDelivery platformv1.ConfigDeliveryServiceClient

	Invitation platformv1.InvitationServiceClient
	EAB        platformv1.EABServiceClient

	// Application services served over the composed go-quicbaas SDK.
	Cache         platformv1.CacheServiceClient
	Scheduler     platformv1.SchedulerServiceClient
	Messaging     platformv1.MessagingServiceClient
	ObjectStorage platformv1.ObjectStorageServiceClient
}

// ConnectFunc is a function type for protocol-specific connection establishment.
type ConnectFunc func(ctx context.Context, opts *Options) (transport.Adapter, error)

// protocolConnectors maps protocols to their connection functions for O(1) dispatch.
var protocolConnectors = map[Protocol]ConnectFunc{}

// RegisterProtocol registers a connection function for a protocol.
// This is called by transport packages during init to register their adapters.
func RegisterProtocol(proto Protocol, fn ConnectFunc) {
	protocolConnectors[proto] = fn
}

// NewClient creates a new client using the Connect function with the provided options.
func NewClient(ctx context.Context, opts ...Option) (Client, error) {
	options := NewOptions(opts...)
	return Connect(ctx, options)
}

// Connect attempts to connect to the daemon using available protocols.
// It tries protocols in priority order: Unix socket > gRPC > REST > QUIC > MCP > Embedded.
// Embedded is tried only when EmbeddedServices is set.
// If OnlyProtocol is set, only that protocol is attempted.
// If PreferredProtocol is set, that protocol is tried first.
func Connect(ctx context.Context, opts *Options) (Client, error) {
	if opts == nil {
		opts = NewOptions()
	}

	if err := opts.Validate(); err != nil {
		return nil, err
	}

	// If a specific protocol is required, only try that one
	if opts.OnlyProtocol != ProtocolUnknown {
		return connectWithProtocol(ctx, opts, opts.OnlyProtocol)
	}

	// Build the protocol order based on preferences
	protocols := buildProtocolOrder(opts)

	// Try each protocol in order
	var attempted []Protocol
	var lastErr error

	for _, proto := range protocols {
		attempted = append(attempted, proto)
		client, err := connectWithProtocol(ctx, opts, proto)
		if err == nil {
			return client, nil
		}
		lastErr = err
	}

	return nil, ErrDaemonUnavailable{
		Attempted: attempted,
		LastErr:   lastErr,
	}
}

// ConnectUnix connects to the daemon via Unix socket only.
func ConnectUnix(ctx context.Context, opts *Options) (Client, error) {
	if opts == nil {
		opts = NewOptions()
	}
	return connectWithProtocol(ctx, opts, ProtocolUnix)
}

// ConnectGRPC connects to the daemon via gRPC only.
func ConnectGRPC(ctx context.Context, opts *Options) (Client, error) {
	if opts == nil {
		opts = NewOptions()
	}
	return connectWithProtocol(ctx, opts, ProtocolGRPC)
}

// buildProtocolOrder builds the list of protocols to try based on options.
func buildProtocolOrder(opts *Options) []Protocol {
	// Default order: Unix (if root) > gRPC > REST > QUIC > MCP > Embedded
	var protocols []Protocol

	// If preferred protocol is set, try it first
	if opts.PreferredProtocol != ProtocolUnknown {
		protocols = append(protocols, opts.PreferredProtocol)
	}

	// Add Unix socket if running as root and socket is configured
	if isRootUser() && opts.HasUnixSocket() {
		if !containsProtocol(protocols, ProtocolUnix) {
			protocols = append(protocols, ProtocolUnix)
		}
	}

	// Add gRPC if configured
	if opts.HasGRPCAddr() {
		if !containsProtocol(protocols, ProtocolGRPC) {
			protocols = append(protocols, ProtocolGRPC)
		}
	}

	// Add REST if configured
	if opts.HasRESTAddr() {
		if !containsProtocol(protocols, ProtocolREST) {
			protocols = append(protocols, ProtocolREST)
		}
	}

	// Add QUIC if configured
	if opts.HasQUICAddr() {
		if !containsProtocol(protocols, ProtocolQUIC) {
			protocols = append(protocols, ProtocolQUIC)
		}
	}

	// Add MCP if configured
	if opts.HasMCPAddr() {
		if !containsProtocol(protocols, ProtocolMCP) {
			protocols = append(protocols, ProtocolMCP)
		}
	}

	// Add embedded if services are configured
	if opts.HasEmbeddedServices() {
		if !containsProtocol(protocols, ProtocolEmbedded) {
			protocols = append(protocols, ProtocolEmbedded)
		}
	}

	// If no protocols are configured, try defaults
	if len(protocols) == 0 {
		if isRootUser() {
			protocols = append(protocols, ProtocolUnix)
		}
	}

	return protocols
}

// connectWithProtocol attempts to connect using a specific protocol.
// Uses map-based dispatch for O(1) lookup.
func connectWithProtocol(ctx context.Context, opts *Options, proto Protocol) (Client, error) {
	connector, ok := protocolConnectors[proto]
	if !ok {
		return nil, ErrProtocolNotImplemented{Protocol: proto}
	}

	adapter, err := connector(ctx, opts)
	if err != nil {
		return nil, err
	}

	return newClientFromAdapter(adapter, proto, opts), nil
}

// containsProtocol checks if a protocol is in the list.
func containsProtocol(protocols []Protocol, p Protocol) bool {
	for _, proto := range protocols {
		if proto == p {
			return true
		}
	}
	return false
}

// isRootUser checks if the current process is running as root.
func isRootUser() bool {
	return os.Geteuid() == 0
}

// platformClient is the concrete implementation of the Client interface.
//
// It is safe for concurrent use: a service accessor racing Close returns
// either a working service client, whose calls then fail with the closed
// connection's error, or nil.
type platformClient struct {
	adapter  transport.Adapter
	protocol Protocol

	// closeMu lets one Close run at a time. It is separate from mu so an
	// accessor never waits for the connection to tear down.
	closeMu sync.Mutex

	// mu guards services and quicbaas, which Close clears.
	mu       sync.RWMutex
	services *ServiceClients

	// quicbaas is the QuicBaaS SDK client used to reach quicbaasd.
	// It is constructed lazily by newClientFromAdapter when the
	// supplied Options carry a QuicBaaSAddr. nil means the operator
	// did not configure a QuicBaaS connection.
	quicbaas quicbaassdk.Client

	// quicbaasInitErr captures a failure to construct the QuicBaaS
	// client. Returning the error from QuicBaaS() (rather than panicking
	// at construction time) means a Client without a working QuicBaaS
	// connection still works for platformd-only verbs.
	quicbaasInitErr error
}

// newClientFromAdapter creates a new client from a transport adapter.
func newClientFromAdapter(adapter transport.Adapter, proto Protocol, opts *Options) *platformClient {
	c := &platformClient{
		adapter:  adapter,
		protocol: proto,
	}
	c.initServiceClients()
	c.initQuicBaaSClient(opts)
	return c
}

// initServiceClients initializes all service clients from the adapter's connection.
func (c *platformClient) initServiceClients() {
	conn := c.adapter.Connection()
	if conn == nil {
		return
	}

	c.services = &ServiceClients{
		Daemon:      platformv1.NewPlatformDaemonClient(conn),
		TPM:         platformv1.NewTPMServiceClient(conn),
		CA:          platformv1.NewCAServiceClient(conn),
		Device:      platformv1.NewDeviceServiceClient(conn),
		VTPM:        platformv1.NewVTPMServiceClient(conn),
		IAM:         platformv1.NewPlatformIAMServiceClient(conn),
		KMS:         platformv1.NewKeyManagementServiceClient(conn),
		Barrier:     platformv1.NewBarrierServiceClient(conn),
		DEK:         dekpb.NewDEKManagementClient(conn),
		SDN:         platformv1.NewSDNServiceClient(conn),
		Compute:     platformv1.NewComputeServiceClient(conn),
		BMC:         platformv1.NewBMCServiceClient(conn),
		IDevID:      platformv1.NewIDevIDServiceClient(conn),
		Attestation: platformv1.NewAttestationServiceClient(conn),
		Tenant:      platformv1.NewTenantServiceClient(conn),
		PXE:         platformv1.NewPXEServiceClient(conn),
		DNS:         platformv1.NewDNSServiceClient(conn),
		NTP:         platformv1.NewNTPServiceClient(conn),
		VPN:         platformv1.NewVPNServiceClient(conn),
		Gateway:     platformv1.NewGatewayServiceClient(conn),
		Proxy:       platformv1.NewProxyServiceClient(conn),
		Overlay:     platformv1.NewOverlayServiceClient(conn),
		Registry:    platformv1.NewRegistryServiceClient(conn),
		Cluster:     platformv1.NewClusterServiceClient(conn),
		PIV:         platformv1.NewPIVServiceClient(conn),
		FIDO2:       platformv1.NewFIDO2ServiceClient(conn),
		Ceremony:    platformv1.NewCeremonyServiceClient(conn),
		LUKS:        platformv1.NewLUKSServiceClient(conn),
		Switch:      platformv1.NewSwitchServiceClient(conn),

		ConfigDelivery: platformv1.NewConfigDeliveryServiceClient(conn),

		Invitation: platformv1.NewInvitationServiceClient(conn),
		EAB:        platformv1.NewEABServiceClient(conn),

		Cache:         platformv1.NewCacheServiceClient(conn),
		Scheduler:     platformv1.NewSchedulerServiceClient(conn),
		Messaging:     platformv1.NewMessagingServiceClient(conn),
		ObjectStorage: platformv1.NewObjectStorageServiceClient(conn),
	}
}

// quicbaasTransports maps each transport name the QuicBaaS side-client
// accepts to its go-quicbaas SDK options. gRPC is the SDK default, so it
// maps to nil and lets auto-detection still pick Unix for a .sock path.
//
// Note: WithUnix is the only option that takes the socket path; every
// other transport reads the path from the NewClient address argument.
var quicbaasTransports = map[string]func(addr string) []quicbaassdk.Option{
	"unix": func(addr string) []quicbaassdk.Option { return []quicbaassdk.Option{quicbaassdk.WithUnix(addr)} },
	"rest": func(string) []quicbaassdk.Option { return []quicbaassdk.Option{quicbaassdk.WithREST()} },
	"quic": func(string) []quicbaassdk.Option { return []quicbaassdk.Option{quicbaassdk.WithQUIC()} },
	"mcp":  func(string) []quicbaassdk.Option { return []quicbaassdk.Option{quicbaassdk.WithMCP()} },
	"grpc": func(string) []quicbaassdk.Option { return nil },
}

// quicbaasTransportOptions maps a CLI/context transport string to the
// corresponding go-quicbaas SDK options. An empty name returns nil so the
// SDK auto-detects (HTTP URL -> REST, .sock path -> Unix, otherwise gRPC);
// any other unknown name is ErrProtocolNotSupported, so a typo is not
// silently dialled over a different transport.
func quicbaasTransportOptions(addr, transport string) ([]quicbaassdk.Option, error) {
	if transport == "" {
		return nil, nil
	}
	options, ok := quicbaasTransports[transport]
	if !ok {
		return nil, ErrProtocolNotSupported{Transport: transport}
	}
	return options(addr), nil
}

// initQuicBaaSClient constructs the QuicBaaS SDK client when the
// supplied Options carry a QuicBaaSAddr. Failures are recorded on the
// client (not returned) so platformd-only verbs continue to function.
func (c *platformClient) initQuicBaaSClient(opts *Options) {
	if opts == nil || opts.QuicBaaSAddr == "" {
		return
	}
	qOpts, err := quicbaasTransportOptions(opts.QuicBaaSAddr, opts.QuicBaaSTransport)
	if err == nil && opts.QuicBaaSTLSConfig == nil {
		err = ErrQuicBaaSTLSNotConfigured{}
	}
	var sdk quicbaassdk.Client
	if err == nil {
		qOpts = append(qOpts, quicbaassdk.WithTLSConfig(opts.QuicBaaSTLSConfig))
		sdk, err = quicbaassdk.NewClient(opts.QuicBaaSAddr, qOpts...)
	}
	if err != nil {
		c.quicbaasInitErr = ErrQuicBaaSInitFailed{
			Addr:      opts.QuicBaaSAddr,
			Transport: opts.QuicBaaSTransport,
			Err:       err,
		}
		return
	}
	c.quicbaas = sdk
}

// loadServices returns the service clients, or nil when the client has no
// connection or has been closed.
func (c *platformClient) loadServices() *ServiceClients {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.services
}

// loadQuicBaaS returns the QuicBaaS SDK client, or nil when none was
// configured or it has been closed.
func (c *platformClient) loadQuicBaaS() quicbaassdk.Client {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.quicbaas
}

// Daemon returns the platform daemon service client.
func (c *platformClient) Daemon() platformv1.PlatformDaemonClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Daemon
}

// TPM returns the TPM service client.
func (c *platformClient) TPM() platformv1.TPMServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.TPM
}

// CA returns the CA service client.
func (c *platformClient) CA() platformv1.CAServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.CA
}

// Device returns the device service client.
func (c *platformClient) Device() platformv1.DeviceServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Device
}

// VTPM returns the virtual TPM service client.
func (c *platformClient) VTPM() platformv1.VTPMServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.VTPM
}

// IAM returns the IAM service client.
func (c *platformClient) IAM() platformv1.PlatformIAMServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.IAM
}

// KMS returns the KMS service client.
func (c *platformClient) KMS() platformv1.KeyManagementServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.KMS
}

func (c *platformClient) DEK() dekpb.DEKManagementClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.DEK
}

// Barrier returns the barrier service client.
//
// NOTE: With the canonical 9-verb barrier tree migrated to the
// QuicBaaS-backed quicbaasd surface, platformctl barrier verbs go
// through QuicBaaS().Security().Barrier() instead. This accessor stays
// on the interface for legacy non-CLI callers that still talk to
// platformd's local BarrierServiceClient.
func (c *platformClient) Barrier() platformv1.BarrierServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Barrier
}

// SDN returns the SDN service client.
func (c *platformClient) SDN() platformv1.SDNServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.SDN
}

// Compute returns the compute service client.
func (c *platformClient) Compute() platformv1.ComputeServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Compute
}

// BMC returns the BMC service client.
func (c *platformClient) BMC() platformv1.BMCServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.BMC
}

// IDevID returns the IDevID service client.
func (c *platformClient) IDevID() platformv1.IDevIDServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.IDevID
}

// Attestation returns the attestation service client.
func (c *platformClient) Attestation() platformv1.AttestationServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Attestation
}

// Tenant returns the tenant service client.
func (c *platformClient) Tenant() platformv1.TenantServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Tenant
}

// PXE returns the PXE service client.
func (c *platformClient) PXE() platformv1.PXEServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.PXE
}

// DNS returns the DNS service client.
func (c *platformClient) DNS() platformv1.DNSServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.DNS
}

// NTP returns the time-synchronization service client.
func (c *platformClient) NTP() platformv1.NTPServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.NTP
}

// VPN returns the management-VPN control-plane service client.
func (c *platformClient) VPN() platformv1.VPNServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.VPN
}

// Gateway returns the Gateway service client.
func (c *platformClient) Gateway() platformv1.GatewayServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Gateway
}

// Proxy returns the Proxy service client.
func (c *platformClient) Proxy() platformv1.ProxyServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Proxy
}

// Overlay returns the Overlay service client.
func (c *platformClient) Overlay() platformv1.OverlayServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Overlay
}

// Registry returns the Registry service client.
func (c *platformClient) Registry() platformv1.RegistryServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Registry
}

// Cluster returns the Cluster service client.
func (c *platformClient) Cluster() platformv1.ClusterServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Cluster
}

// PIV returns the PIV smartcard service client.
func (c *platformClient) PIV() platformv1.PIVServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.PIV
}

// FIDO2 returns the FIDO2 authenticator service client.
func (c *platformClient) FIDO2() platformv1.FIDO2ServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.FIDO2
}

// Ceremony returns the ceremony service client.
func (c *platformClient) Ceremony() platformv1.CeremonyServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Ceremony
}

// LUKS returns the LUKS volume service client.
func (c *platformClient) LUKS() platformv1.LUKSServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.LUKS
}

// Invitation returns the tenant invitation service client.
func (c *platformClient) Invitation() platformv1.InvitationServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Invitation
}

// EAB returns the ACME External Account Binding service client.
func (c *platformClient) EAB() platformv1.EABServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.EAB
}

// Switch returns the physical switch port service client.
func (c *platformClient) Switch() platformv1.SwitchServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Switch
}

// ConfigDelivery returns the config-delivery provisioning service client.
func (c *platformClient) ConfigDelivery() platformv1.ConfigDeliveryServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.ConfigDelivery
}

// Cache returns the cache service client.
func (c *platformClient) Cache() platformv1.CacheServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Cache
}

// Scheduler returns the scheduler service client.
func (c *platformClient) Scheduler() platformv1.SchedulerServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Scheduler
}

// Messaging returns the messaging service client.
func (c *platformClient) Messaging() platformv1.MessagingServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.Messaging
}

// ObjectStorage returns the object storage service client.
func (c *platformClient) ObjectStorage() platformv1.ObjectStorageServiceClient {
	services := c.loadServices()
	if services == nil {
		return nil
	}
	return services.ObjectStorage
}

// QuicBaaS returns the QuicBaaS SDK client used to reach quicbaasd.
//
// Returns ErrQuicBaaSInitFailed when the platform SDK Client was
// constructed with a QuicBaaSAddr that the go-quicbaas SDK rejected
// (e.g. malformed address). Returns ErrQuicBaaSNotConfigured when the
// Client was constructed without a QuicBaaSAddr — in that case the
// caller must construct a quicbaas client directly or set the
// platform.WithQuicBaaSAddr option.
func (c *platformClient) QuicBaaS() (quicbaassdk.Client, error) {
	if c.quicbaasInitErr != nil {
		return nil, c.quicbaasInitErr
	}
	quicbaas := c.loadQuicBaaS()
	if quicbaas == nil {
		return nil, ErrQuicBaaSNotConfigured{}
	}
	return quicbaas, nil
}

// Close closes the client connection, including the QuicBaaS SDK
// connection when one was constructed. It may be called while other
// goroutines use the client. Both connections are closed even when one of
// them fails, and the returned ErrCloseFailed carries every failure.
func (c *platformClient) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()

	var qErr, adapterErr error

	// Close the QuicBaaS client first so its in-flight RPCs cancel
	// before the platform adapter tears down.
	if quicbaas := c.loadQuicBaaS(); quicbaas != nil {
		qErr = quicbaas.Close()
		c.mu.Lock()
		c.quicbaas = nil
		c.mu.Unlock()
	}

	// Close platform adapter
	if c.adapter != nil {
		adapterErr = c.adapter.Close()
	}
	c.mu.Lock()
	c.services = nil
	c.mu.Unlock()

	// Wrap with the platform protocol so consumers can match the close
	// error with errors.As(ErrCloseFailed{}).
	if err := errors.Join(qErr, adapterErr); err != nil {
		return ErrCloseFailed{Protocol: c.protocol, Err: err}
	}
	return nil
}

// IsConnected returns true if the client is connected.
func (c *platformClient) IsConnected() bool {
	if c.adapter == nil {
		return false
	}
	return c.adapter.IsConnected()
}

// Protocol returns the protocol used by this client.
func (c *platformClient) Protocol() Protocol {
	return c.protocol
}

// Ping tests the connection to the daemon.
func (c *platformClient) Ping(ctx context.Context) error {
	if !c.IsConnected() {
		return ErrNotConnected
	}

	services := c.loadServices()
	if services == nil || services.Daemon == nil {
		return ErrServiceUnavailable{Service: "daemon"}
	}

	// Use GetVersion as a simple ping
	_, err := services.Daemon.GetVersion(ctx, &platformv1.GetVersionRequest{})
	if err != nil {
		return ErrConnectionFailed{
			Protocol: c.protocol,
			Target:   c.adapter.Target(),
			Err:      err,
		}
	}

	return nil
}

// Ensure platformClient implements Client interface.
var _ Client = (*platformClient)(nil)
