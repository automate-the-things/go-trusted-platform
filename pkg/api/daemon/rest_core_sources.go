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
	grpccreds "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// restCoreSources are the services the daemon constructor has when it
// mounts its REST core groups. newRESTCoreRoutes turns them into
// RESTCoreRoutes; New and the route golden both call it, so the golden
// mounts what the constructor assembles.
//
// A gated group's source keeps its concrete pointer type: the nil check runs
// on the pointer, before it becomes an interface, because a nil pointer in an
// interface field would mount the group.
type restCoreSources struct {
	Logger *logging.Logger

	VPN         platformv1.VPNServiceServer
	AppServices restapi.AppServiceServers
	Registry    grpccreds.RegistryService
	Attestation platformv1.AttestationServiceServer

	// DeviceService and DeviceProfiles serve both the device group and the
	// device facade (Devices and Profiles).
	DeviceService   device.DeviceService
	DeviceProfiles  device.DeviceProfileService
	DeviceTemplates device.DeviceTemplateService

	DNS         platformv1.DNSServiceServer
	PXE         platformv1.PXEServiceServer
	CA          *CAHolder
	CALifecycle platformv1.CAServiceServer
	TPM         platformv1.TPMServiceServer
	SDN         *SDNService
	Zones       gateway.ZoneService
	Gateway     *GatewayService
	VTPM        vtpm.VTPMService
	Cluster     platformv1.ClusterServiceServer

	NTP       *NTPGRPCService
	Compute   *ComputeGRPCService
	Reporting *ReportingHandles
	// DeviceAttest is the in-process DeviceService gRPC implementation.
	DeviceAttest  *DeviceGRPCService
	AuthFactorPEP restapi.AuthFactorPEP
	KMS           *PlatformKMSBackend

	// IAM is the adapted IAM client, nil when the IAM service is disabled;
	// IAMPEP, IAMTokens and AuthFactorDirectory ride with it.
	IAM       restiam.IAMClient
	IAMPEP    restiam.PEPClient
	IAMTokens *IAMTokenService
	// AuthFactorDirectory is the IAM directory auth-factor issuance for
	// another user is checked against.
	AuthFactorDirectory restapi.AuthFactorDirectory

	TenantManager *tenant.Manager
	// TenantServer is the tenant gRPC server whose owner-invitation RPC the
	// REST route runs; nil leaves that route's option unset.
	TenantServer *TenantGRPCServer

	Overlay  OverlayControllerInterface
	Proxy    *grpccreds.ProxyGRPCService
	Ceremony *CeremonyGRPCService
	PIV      *PIVGRPCService
	LUKS     *LUKSGRPCService
	FIDO2    *FIDO2GRPCService
}

// newRESTCoreRoutes assembles the daemon's REST core groups from src. A
// gated group's field is set only from a non-nil source.
func newRESTCoreRoutes(src restCoreSources) *RESTCoreRoutes {
	core := &RESTCoreRoutes{
		Logger:          src.Logger,
		VPN:             src.VPN,
		AppServices:     src.AppServices,
		Registry:        src.Registry,
		Attestation:     src.Attestation,
		DeviceService:   src.DeviceService,
		DeviceProfiles:  src.DeviceProfiles,
		DeviceTemplates: src.DeviceTemplates,
		Devices:         src.DeviceService,
		Profiles:        src.DeviceProfiles,
		DNS:             src.DNS,
		PXE:             src.PXE,
		CA:              src.CA,
		CALifecycle:     src.CALifecycle,
		TPM:             src.TPM,
		SDN:             src.SDN,
		Zones:           src.Zones,
		Gateway:         src.Gateway,
		VTPM:            src.VTPM,
		Cluster:         src.Cluster,
	}
	// A gated group's field is set only from a non-nil service: a nil
	// pointer in an interface field would mount the group.
	if src.NTP != nil {
		core.NTP = src.NTP
	}
	if src.Compute != nil {
		core.Compute = src.Compute
	}
	if src.Reporting != nil {
		core.Reporting = *src.Reporting
	}
	// DeviceAttest is the in-process DeviceService gRPC implementation; it
	// carries the DeviceQuoteVerifier that every other transport attests
	// through. A nil one (no DeviceService configured) leaves the attest
	// route unmounted rather than mounted and unverifying.
	if src.DeviceAttest != nil {
		core.DeviceAttest = src.DeviceAttest
	}
	// Auth-factor certificate issuance is decided by the IAM PEP (#1987);
	// without one it is refused.
	if src.AuthFactorPEP != nil {
		core.AuthFactorPEP = src.AuthFactorPEP
	}
	if src.KMS != nil {
		core.KMS = NewPlatformKMSRESTFacade(src.KMS)
	}
	// /api/v1/iam is the webservice IAM router authorized by the platform
	// ScopeGuard (#997).
	if src.IAM != nil {
		core.IAM = src.IAM
		if src.IAMPEP != nil {
			core.IAMPEP = src.IAMPEP
		}
		core.IAMTokens = src.IAMTokens
		if src.AuthFactorDirectory != nil {
			core.AuthFactorDirectory = src.AuthFactorDirectory
		}
	}
	// The tenant routes share the manager every transport uses. The
	// owner-invitation route runs the tenant gRPC server's RPC, so REST
	// shares its system-tenant check and inviter identity; the tenant server
	// exists without a gRPC listener, so REST-only daemons serve owner
	// invitations too.
	if src.TenantManager != nil {
		core.TenantManager = src.TenantManager
		if src.TenantServer != nil {
			core.TenantOptions = append(core.TenantOptions, restapi.WithTenantInitialAdmin(newTenantRESTInitialAdmin(src.TenantServer)))
		}
	}
	if src.Overlay != nil {
		core.Overlay = newOverlayControllerRESTAdapter(src.Overlay)
	}
	if src.Proxy != nil {
		core.Proxy = src.Proxy
	}
	if src.Ceremony != nil {
		core.Ceremony = src.Ceremony.service
	}
	if src.PIV != nil {
		core.PIV = src.PIV.service
	}
	if src.LUKS != nil {
		core.LUKS = src.LUKS.service
	}
	if src.FIDO2 != nil {
		core.FIDO2 = src.FIDO2.service
	}
	return core
}
