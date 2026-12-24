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

package daemon

import (
	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	bmcwebsvc "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	wsdevice "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	restgateway "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/gateway"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// RESTRoutes is every route group the daemon's REST server can carry, each
// with the service it serves. MountRESTRoutes is the one place a group is
// mounted: the daemon constructor (the Core groups, config delivery and
// BMC), the switch and gateway control-plane wiring that runs later, and the
// route golden (TestDaemonREST_EveryRouteStillExists) all go through it, so
// the golden sees what production mounts.
//
// A nil service skips its group. Core nil skips every core group, which is
// how a later call mounts one late group alone.
type RESTRoutes struct {
	// SystemTenantID is the platform's system tenant: the DNS backend
	// tenant, and the tenant an IAM, tenant or BMC bearer caller must
	// belong to.
	SystemTenantID string
	// Core holds the groups the daemon constructor mounts.
	Core *RESTCoreRoutes
	// ConfigDelivery serves the unauthenticated boot-time provisioning
	// routes.
	ConfigDelivery configdelivery.RestHandler
	// BMC serves the bare-metal management routes.
	BMC bmcwebsvc.RestHandler
	// Switch serves the switch port routes.
	Switch wsdevice.SwitchServiceProvider
	// GatewayControlPlane serves the gatewayd-facing control-plane routes.
	GatewayControlPlane *restgateway.ControlPlane
}

// RESTCoreRoutes are the route groups the daemon constructor mounts, in the
// order MountRESTRoutes mounts them. VPN, the application services, the
// service-control routes, attestation, DNS, PXE, the CA, TPM and cluster
// groups mount whatever their service (their setter answers a nil service);
// every other group is skipped when its service is nil.
type RESTCoreRoutes struct {
	Logger *logging.Logger

	NTP         platformv1.NTPServiceServer
	VPN         platformv1.VPNServiceServer
	AppServices restapi.AppServiceServers
	Compute     platformv1.ComputeServiceServer
	Registry    grpcapi.RegistryService

	Attestation platformv1.AttestationServiceServer
	Reporting   ReportingHandles

	// DeviceService and DeviceProfiles gate the device group: it mounts
	// when either is set. Devices and Profiles are the same services as
	// the device facade sees them; DeviceAttest is the in-process
	// DeviceService that verifies quotes (nil leaves the attest route
	// unmounted).
	DeviceService   device.DeviceService
	DeviceProfiles  device.DeviceProfileService
	DeviceTemplates device.DeviceTemplateService
	Devices         restapi.DeviceServiceInterface
	Profiles        restapi.ProfileServiceInterface
	DeviceAttest    platformv1.DeviceServiceServer

	DNS platformv1.DNSServiceServer
	PXE platformv1.PXEServiceServer

	// AuthFactorPEP decides certificate issuance and AuthFactorUsers looks
	// up the account it is issued to; without either the route refuses.
	CA              *CAHolder
	AuthFactorPEP   restapi.AuthFactorPEP
	AuthFactorUsers restapi.AuthFactorUsers
	CALifecycle     platformv1.CAServiceServer
	TPM             platformv1.TPMServiceServer

	// KMSClients serve the docs/kms/api.md routes (key name in the path,
	// /deks, /secrets) the SDK REST transport calls. They mount before KMS,
	// whose bare-path handlers serve what that router does not (#646).
	KMSClients *RESTKMSClients
	KMS        restapi.KMSService

	// IAM gates the IAM group; IAMTokens and IAMPEP ride with it.
	IAM       restiam.IAMClient
	IAMPEP    restiam.PEPClient
	IAMTokens *IAMTokenService

	TenantManager restapi.TenantManagerInterface
	TenantOptions []restapi.TenantHandlersOption

	SDN     *SDNService
	Zones   gateway.ZoneService
	Overlay restapi.OverlayServiceInterface
	Gateway *GatewayService

	VTPM     vtpm.VTPMService
	Proxy    restapi.ProxyServiceBackend
	Ceremony *CeremonyService
	PIV      *PIVService
	LUKS     *LUKSService
	FIDO2    *FIDO2Service
	Cluster  platformv1.ClusterServiceServer
}

// RESTKMSClients are the SDK clients behind the KMS router; a nil client
// answers its routes 503.
type RESTKMSClients struct {
	KMS     kmsclient.Client
	Crypto  cryptoclient.Client
	DEKs    dekclient.Client
	Secrets secretsclient.Client
}

// MountRESTRoutes mounts on server every group routes carries, behind
// guard. The first group whose mount is refused stops it and its error is
// returned: a route must not be left unserved or unguarded.
func MountRESTRoutes(server *RESTServer, routes RESTRoutes, guard *restapi.ScopeGuard) error {
	if routes.Core != nil {
		if err := mountRESTCoreRoutes(server, routes.Core, guard, routes.SystemTenantID); err != nil {
			return err
		}
	}
	if routes.ConfigDelivery != nil {
		server.SetConfigDeliveryHandler(routes.ConfigDelivery)
	}
	if routes.BMC != nil {
		server.SetBMCHandler(routes.BMC, guard, routes.SystemTenantID)
	}
	if routes.Switch != nil {
		if err := server.SetSwitchHandlers(routes.Switch, guard); err != nil {
			return err
		}
	}
	if routes.GatewayControlPlane != nil {
		server.SetGatewayControlPlane(routes.GatewayControlPlane)
	}
	return nil
}

// mountRESTCoreRoutes mounts the core groups in the order the daemon has
// always mounted them: the attestation and device routers before the
// device facade (the first matching route wins), SDN before zones, the
// gateway IPAM routes before the services wired into them.
func mountRESTCoreRoutes(server *RESTServer, c *RESTCoreRoutes, guard *restapi.ScopeGuard, systemTenantID string) error {
	if c.NTP != nil {
		server.SetNTPHandlers(c.NTP, guard)
	}
	server.SetVPNHandlers(c.VPN, guard)
	server.SetAppServiceHandlers(c.AppServices, guard)
	if err := server.SetServiceControlHandlers(guard); err != nil {
		return err
	}
	if c.Compute != nil {
		server.SetComputeHandlers(c.Compute, guard)
	}
	if c.Registry != nil {
		server.SetRegistryHandlers(c.Registry, guard)
	}

	if err := server.SetAttestationRouterHandlers(c.Logger, c.Attestation, c.Reporting, guard); err != nil {
		return err
	}
	if c.DeviceService != nil || c.DeviceProfiles != nil {
		if err := server.SetDeviceRouterHandlers(c.Logger, c.DeviceService, c.DeviceProfiles, c.DeviceTemplates, c.DeviceAttest, guard); err != nil {
			return err
		}
		if err := server.SetDeviceHandlers(c.Devices, c.Profiles, c.DeviceAttest, guard); err != nil {
			return err
		}
	}

	if err := server.SetDNSRouterHandlers(c.Logger, c.DNS, guard, systemTenantID); err != nil {
		return err
	}
	if err := server.SetPXERouterHandlers(c.Logger, c.PXE, guard); err != nil {
		return err
	}

	if c.AuthFactorPEP != nil {
		server.SetAuthFactorPEP(c.AuthFactorPEP)
	}
	if c.AuthFactorUsers != nil {
		server.SetAuthFactorUsers(c.AuthFactorUsers)
	}
	server.SetCAHolder(c.CA, guard)
	server.SetCALifecycle(c.CALifecycle, guard)
	server.SetTPMHandlers(c.TPM, guard)
	if k := c.KMSClients; k != nil {
		server.SetKMSRouter(k.KMS, k.Crypto, k.DEKs, k.Secrets, guard)
	}
	if c.KMS != nil {
		server.SetKMSHandlers(c.KMS, guard)
	}

	if c.IAM != nil {
		server.SetIAMTokenService(c.IAMTokens)
		if err := server.SetIAMHandlers(c.Logger, c.IAM, c.IAMPEP, guard, systemTenantID); err != nil {
			return err
		}
	}
	if c.TenantManager != nil {
		server.SetTenantHandlers(c.TenantManager, guard, systemTenantID, c.TenantOptions...)
	}

	if c.SDN != nil {
		if err := server.SetSDNService(c.SDN, guard); err != nil {
			return err
		}
	}
	if c.Zones != nil {
		server.SetZoneService(c.Zones)
	}
	if c.Overlay != nil {
		if err := server.SetOverlayHandlers(c.Overlay, guard); err != nil {
			return err
		}
	}
	if c.Gateway != nil {
		if err := mountRESTGatewayRoutes(server, c.Gateway, guard); err != nil {
			return err
		}
	}

	if c.VTPM != nil {
		if err := server.SetVTPMService(c.VTPM, guard); err != nil {
			return err
		}
	}
	if c.Proxy != nil {
		if err := server.SetProxyService(c.Proxy, guard); err != nil {
			return err
		}
	}
	if c.Ceremony != nil {
		if err := server.SetCeremonyService(c.Ceremony, guard); err != nil {
			return err
		}
	}
	if c.PIV != nil {
		if err := server.SetPIVService(c.PIV, guard); err != nil {
			return err
		}
	}
	if c.LUKS != nil {
		if err := server.SetLUKSService(c.LUKS, guard); err != nil {
			return err
		}
	}
	if c.FIDO2 != nil {
		if err := server.SetFIDO2Service(c.FIDO2, guard); err != nil {
			return err
		}
	}
	// Cluster REST always mounts; with no coordinator its handlers answer
	// 503 with a "not configured" body rather than 404.
	return server.SetClusterService(c.Cluster, guard)
}

// mountRESTGatewayRoutes mounts the gateway IPAM and status routes on gw's
// allocator, then wires gw's snapshot reader, BGP controller and backends
// into them, so REST and gRPC share one state.
func mountRESTGatewayRoutes(server *RESTServer, gw *GatewayService, guard *restapi.ScopeGuard) error {
	if err := server.SetGatewayIPAMService(gw.IPAMAllocator(), gw, guard); err != nil {
		return err
	}
	if err := server.SetGatewaySnapshotService(gw); err != nil {
		return err
	}
	if err := server.SetGatewayBGPService(gw); err != nil {
		return err
	}
	return server.SetGatewayBackends(gw)
}
